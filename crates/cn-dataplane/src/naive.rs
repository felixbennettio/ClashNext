//! NaiveProxy padded HTTP/2 CONNECT over verified TLS.
use crate::{
    grpc::open_naive_connect,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{parse_node_endpoint, BoxStream, CompiledTls, UpstreamEndpoint},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use cn_ir::model::{OutboundNode, OutboundSettings};
use http::{header::PROXY_AUTHORIZATION, HeaderValue, Request, Uri, Version};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use std::{io, net::SocketAddr};

#[derive(Clone)]
pub(crate) struct NaiveUpstream {
    endpoint: UpstreamEndpoint,
    tls: CompiledTls,
    auth: HeaderValue,
}

impl NaiveUpstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        node.validate_naive()
            .map_err(|reason| ConfigError::new(&prefix, reason))?;
        let OutboundSettings::NaiveProxy {
            username, password, ..
        } = &node.settings
        else {
            unreachable!()
        };
        let endpoint = parse_node_endpoint(node, "NaiveProxy")?;
        let tls = CompiledTls::from_opts_with_alpn(
            &node.name,
            &endpoint.host(),
            node.tls.as_ref().unwrap(),
            roots,
            Some(b"h2"),
        )?;
        let encoded = STANDARD.encode(format!("{username}:{password}"));
        let mut auth = HeaderValue::from_str(&format!("Basic {encoded}"))
            .map_err(|_| ConfigError::new(&prefix, "invalid Basic credentials"))?;
        auth.set_sensitive(true);
        Ok(Self {
            endpoint,
            tls,
            auth,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) async fn connect_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        if target.port == 0 {
            return Err(DialFailure::protocol());
        }
        let authority = match target.host {
            TargetHost::Ip(ip) => SocketAddr::new(ip, target.port).to_string(),
            TargetHost::Domain(name)
                if !name.is_empty()
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) =>
            {
                format!("{name}:{}", target.port)
            }
            _ => return Err(DialFailure::protocol()),
        };
        let uri = Uri::builder()
            .authority(authority)
            .build()
            .map_err(|_| DialFailure::protocol())?;
        let mut random = [0; 17];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| DialFailure::general())?;
        let mut padding = vec![b'~'; 16 + usize::from(random[16] % 17)];
        for (c, r) in padding[..16].iter_mut().zip(random) {
            *c = b"!#$()+<>?@[]^`{}"[usize::from(r & 15)];
        }
        let request = Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri)
            .version(Version::HTTP_2)
            .header(PROXY_AUTHORIZATION, self.auth.clone())
            .header("padding", padding)
            .header("padding-type-request", "1")
            .body(())
            .map_err(|_| DialFailure::protocol())?;
        open_naive_connect(self.tls.wrap_stream(stream).await?, request).await
    }
}

/// Variant 1 can be selected explicitly. Sing-box 1.12 uses the older
/// Padding header alone. Never accept an explicit downgrade to raw CONNECT.
pub(crate) fn selected_variant_one(headers: &http::HeaderMap) -> bool {
    let selections = headers.get_all("padding-type-reply");
    let mut replies = selections.iter();
    match replies.next() {
        Some(value) => value.as_bytes() == b"1" && replies.next().is_none(),
        None => headers
            .get("padding")
            .is_some_and(|v| !v.as_bytes().is_empty()),
    }
}

pub(crate) const PADDED_RECORDS: u8 = 8;
pub(crate) const MAX_RECORD_OVERHEAD: usize = 3 + u8::MAX as usize;

/// Records precede the raw stream independently in each direction. DATA-frame
/// boundaries are unrelated to record boundaries, including the switch to raw.
pub(crate) fn decode_record(input: &mut BytesMut, remaining: &mut u8) -> Option<Bytes> {
    if *remaining == 0 {
        return (!input.is_empty()).then(|| input.split().freeze());
    }
    let header = input.get(..3)?;
    let size = u16::from_be_bytes([header[0], header[1]]) as usize;
    let padding = header[2] as usize;
    if input.len() < 3 + size + padding {
        return None;
    }
    input.advance(3);
    let payload = input.split_to(size).freeze();
    input.advance(padding);
    *remaining -= 1;
    Some(payload)
}

pub(crate) fn encode_record(data: &[u8], remaining: &mut u8) -> io::Result<Bytes> {
    if *remaining == 0 {
        return Ok(Bytes::copy_from_slice(data));
    }
    let size = u16::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "oversized NaiveProxy record"))?;
    let mut random = [0];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("padding RNG failed"))?;
    let total = 3 + data.len() + usize::from(random[0]);
    let mut record = BytesMut::with_capacity(total);
    record.put_u16(size);
    record.put_u8(random[0]);
    record.extend_from_slice(data);
    record.resize(total, 0);
    *remaining -= 1;
    Ok(record.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_or_legacy_variant_one() {
        let mut headers = http::HeaderMap::new();
        assert!(!selected_variant_one(&headers));
        headers.insert("padding", HeaderValue::from_static("~~~~"));
        assert!(selected_variant_one(&headers));
        for reply in ["0", "2", "1, 0", ""] {
            headers.insert("padding-type-reply", HeaderValue::from_static(reply));
            assert!(!selected_variant_one(&headers));
        }
        headers.remove("padding");
        headers.insert("padding-type-reply", HeaderValue::from_static("1"));
        assert!(selected_variant_one(&headers));
        headers.append("padding-type-reply", HeaderValue::from_static("1"));
        assert!(!selected_variant_one(&headers));
    }

    #[test]
    fn fragmented_record_and_coalesced_raw_tail() {
        let mut remaining = 1;
        let mut bytes = BytesMut::new();
        for byte in [0, 2, 2, b'A', b'B', 0] {
            bytes.put_u8(byte);
            assert!(decode_record(&mut bytes, &mut remaining).is_none());
            assert_eq!(remaining, 1);
        }
        bytes.extend_from_slice(b"\0raw");
        assert_eq!(
            decode_record(&mut bytes, &mut remaining).unwrap().as_ref(),
            b"AB"
        );
        assert_eq!(
            decode_record(&mut bytes, &mut remaining).unwrap().as_ref(),
            b"raw"
        );
        assert!(bytes.is_empty());
    }
}
