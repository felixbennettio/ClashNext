//! MASQUE CONNECT-UDP and CONNECT-IP over authenticated HTTP/3.
mod ip;
pub(crate) use ip::{ConnectIpTunnel, MTU as CONNECT_IP_MTU};

use crate::{
    bootstrap::SocketProtector,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{bind_udp_matching, parse_node_endpoint, UpstreamEndpoint},
    quic_obfs::quinn_client_endpoint,
    telemetry::FailureKind,
    Reply,
};
use bytes::{Buf, Bytes, BytesMut};
use cn_ir::model::{OutboundNode, OutboundSettings};
use h3::{client::RequestStream, ext::Protocol, ConnectionState};
use http::{header::HeaderValue, Method, Request, Uri};
use quinn::{crypto::rustls::QuicClientConfig, Endpoint};
use rustls::{pki_types::ServerName, RootCertStore};
use std::{future::poll_fn, net::SocketAddr, sync::Arc, task::Poll, time::Duration};
use tokio::{sync::Mutex, task::JoinHandle, time::timeout};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_PAYLOAD: usize = 65_527;
const MAX_CAPSULE_BODY: usize = MAX_UDP_PAYLOAD + 8;
const CAPSULE_PROTOCOL: &str = "capsule-protocol";
const HOST_VAR: &str = "{target_host}";
const PORT_VAR: &str = "{target_port}";

#[derive(Clone)]
pub(crate) struct MasqueUpstream {
    endpoint: UpstreamEndpoint,
    server_name: String,
    template: String,
    config: quinn::ClientConfig,
    connect_ip: bool,
    udp_enabled: bool,
    auth: Option<HeaderValue>,
}

impl MasqueUpstream {
    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let error =
            |field, reason| ConfigError::new(format!("proxies[{}].{field}", node.name), reason);
        let OutboundSettings::Masque {
            endpoint_url,
            connect_ip,
            auth_token,
        } = &node.settings
        else {
            return Err(error("type", "expected MASQUE settings"));
        };
        if !*connect_ip && !node.udp {
            return Err(error("udp", "MASQUE CONNECT-UDP requires UDP"));
        }
        if node.dialer_proxy.is_some() {
            return Err(error(
                "dialer-proxy",
                "MASQUE cannot dial through another proxy",
            ));
        }
        let endpoint = parse_node_endpoint(node, "MASQUE")?;
        let origin = if *connect_ip {
            ip::expand_uri(endpoint_url, None)
                .ok_or_else(|| error("endpoint-url", "invalid HTTPS CONNECT-IP URI template"))?
        } else {
            validate_template(endpoint_url).ok_or_else(|| {
                error(
                    "endpoint-url",
                    "expected an HTTPS URI template with target_host and target_port variables",
                )
            })?
        };
        let mut server_name = origin
            .host()
            .ok_or_else(|| error("endpoint-url", "missing HTTPS host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if let Some(tls) = &node.tls {
            if !tls.enabled
                || tls.skip_cert_verify
                || tls.reality.is_some()
                || tls.utls_fingerprint.is_some()
                || tls.ech_config.is_some()
            {
                return Err(error("tls", "MASQUE requires verified standard TLS"));
            }
            if !tls.alpn.is_empty() && (tls.alpn.len() != 1 || tls.alpn[0] != "h3") {
                return Err(error("tls.alpn", "MASQUE requires h3 ALPN"));
            }
            if let Some(name) = &tls.sni {
                server_name.clone_from(name);
            }
        }
        ServerName::try_from(server_name.as_str())
            .map_err(|_| error("tls.sni", "invalid TLS server name"))?;
        let auth = auth_token
            .as_deref()
            .map(|token| {
                if token.is_empty()
                    || token.len() > 4096
                    || token.bytes().any(|ch| !ch.is_ascii_graphic())
                {
                    return Err(error("auth-token", "invalid MASQUE bearer token"));
                }
                let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| error("auth-token", "invalid MASQUE bearer token"))?;
                value.set_sensitive(true);
                Ok(value)
            })
            .transpose()?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| error("tls", "could not configure MASQUE TLS"))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| error("tls", "could not configure MASQUE TLS"))?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .datagram_receive_buffer_size(Some(128 * 1024))
            .datagram_send_buffer_size(128 * 1024);
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            endpoint,
            server_name,
            template: endpoint_url.clone(),
            connect_ip: *connect_ip,
            udp_enabled: node.udp,
            config,
            auth,
        })
    }

    pub(crate) fn is_connect_ip(&self) -> bool {
        self.connect_ip
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) async fn open_udp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<MasqueUdp, DialFailure> {
        if self.connect_ip {
            return Err(DialFailure::protocol());
        }
        let uri = expand_template(&self.template, target).ok_or_else(DialFailure::protocol)?;
        let channel = timeout(
            HANDSHAKE_TIMEOUT,
            self.connect(remote, protector, uri, Protocol::CONNECT_UDP),
        )
        .await
        .map_err(|_| timed_out())??;
        Ok(MasqueUdp(channel))
    }

    async fn connect(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        uri: Uri,
        protocol: Protocol,
    ) -> Result<MasqueChannel, DialFailure> {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(protocol)
            .header(CAPSULE_PROTOCOL, "?1");
        if let Some(auth) = &self.auth {
            request = request.header(http::header::PROXY_AUTHORIZATION, auth.clone());
        }
        let request = request.body(()).map_err(|_| DialFailure::protocol())?;
        // Each connection carries exactly one CONNECT request. QUIC datagrams
        // have no shared dispatcher and cannot be mistaken for another target.
        let endpoint = quinn_client_endpoint(bind_udp_matching(remote), protector)
            .map_err(|_| DialFailure::general())?;
        let connection = endpoint
            .connect_with(self.config.clone(), remote, &self.server_name)
            .map_err(|_| DialFailure::general())?
            .await
            .map_err(|_| DialFailure::general())?;
        let mut pending = PendingConnection(Some(connection.clone()));
        let (mut driver, mut sender): (_, h3::client::SendRequest<_, Bytes>) =
            h3::client::builder()
                .enable_datagram(true)
                .max_field_section_size(8192)
                .build(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|_| DialFailure::protocol())?;
        // Extended CONNECT is legal only after the server enables it.
        let accepts_datagrams = poll_fn(|cx| {
            if driver.poll_close(cx).is_ready() {
                return Poll::Ready(Err(DialFailure::protocol()));
            }
            let settings = driver.settings();
            if settings.enable_extended_connect() {
                Poll::Ready(Ok(settings.enable_datagram()))
            } else {
                Poll::Pending
            }
        })
        .await?;
        let keepalive = sender.clone();
        let h3 = Driver(tokio::spawn(async move {
            let _keepalive = keepalive;
            let _ = driver.wait_idle().await;
        }));
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(|_| DialFailure::protocol())?;
        let stream_id = stream.id().index();
        let response = stream
            .recv_response()
            .await
            .map_err(|_| DialFailure::protocol())?;
        if matches!(response.status().as_u16(), 401 | 403 | 407) {
            return Err(DialFailure {
                reply: Reply::NotAllowed,
                kind: FailureKind::AuthenticationFailed,
            });
        }
        let mut capsule_headers = response.headers().get_all(CAPSULE_PROTOCOL).iter();
        if !response.status().is_success()
            || !capsule_headers.next().is_some_and(|v| v == "?1")
            || capsule_headers.next().is_some()
        {
            return Err(DialFailure::protocol());
        }
        let (send, recv) = stream.split();
        pending.0 = None;
        Ok(MasqueChannel {
            connection,
            stream_id,
            accepts_datagrams,
            send: Mutex::new(send),
            recv: Mutex::new(CapsuleReader {
                stream: recv,
                buf: BytesMut::new(),
                chunk: Bytes::new(),
            }),
            _endpoint: endpoint,
            _driver: h3,
        })
    }
}

struct PendingConnection(Option<quinn::Connection>);

impl Drop for PendingConnection {
    fn drop(&mut self) {
        if let Some(connection) = &self.0 {
            connection.close(0u32.into(), b"CONNECT failed");
        }
    }
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct MasqueUdp(MasqueChannel);

enum Incoming {
    Datagram(Vec<u8>),
    Capsule(u64, Bytes),
}

struct MasqueChannel {
    connection: quinn::Connection,
    stream_id: u64,
    accepts_datagrams: bool,
    send: Mutex<RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>,
    recv: Mutex<CapsuleReader>,
    _endpoint: Endpoint,
    _driver: Driver,
}

impl MasqueUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        self.0.send_datagram(payload).await
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        loop {
            if let Incoming::Datagram(packet) = self.0.recv().await? {
                return Ok(packet);
            }
        }
    }
}

impl MasqueChannel {
    async fn send_datagram(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DialFailure::protocol());
        }
        let mut datagram = Vec::with_capacity(payload.len() + 9);
        if self.accepts_datagrams {
            put_varint(self.stream_id, &mut datagram)?;
            datagram.push(0);
            if self
                .connection
                .max_datagram_size()
                .is_some_and(|size| size >= payload.len() + datagram.len())
            {
                datagram.extend_from_slice(payload);
                return self
                    .connection
                    .send_datagram(Bytes::from(datagram))
                    .map_err(|_| DialFailure::general());
            }
        }
        let mut body = Vec::with_capacity(payload.len() + 1);
        body.push(0);
        body.extend_from_slice(payload);
        self.send_capsule(0, &body).await
    }

    async fn send_capsule(&self, kind: u64, body: &[u8]) -> Result<(), DialFailure> {
        let mut frame = Vec::with_capacity(body.len() + 16);
        put_varint(kind, &mut frame)?;
        put_varint(body.len() as u64, &mut frame)?;
        frame.extend_from_slice(body);
        self.send
            .lock()
            .await
            .send_data(Bytes::from(frame))
            .await
            .map_err(|_| DialFailure::general())
    }

    async fn recv(&self) -> Result<Incoming, DialFailure> {
        let mut reader = self.recv.lock().await;
        loop {
            let (kind, body) = if self.accepts_datagrams {
                tokio::select! {
                    biased;
                    capsule = reader.recv() => capsule?,
                    datagram = self.connection.read_datagram() => {
                        let data = datagram.map_err(|_| DialFailure::general())?;
                        let Some((stream_id, offset)) = get_varint(&data) else { continue; };
                        if stream_id != self.stream_id { continue; }
                        (0, data.slice(offset..))
                    }
                }
            } else {
                reader.recv().await?
            };
            if kind != 0 {
                return Ok(Incoming::Capsule(kind, body));
            }
            if let Some(payload) = udp_payload(&body) {
                return Ok(Incoming::Datagram(payload));
            }
        }
    }
}

impl Drop for MasqueChannel {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"CONNECT closed");
    }
}

struct CapsuleReader {
    stream: RequestStream<h3_quinn::RecvStream, Bytes>,
    buf: BytesMut,
    chunk: Bytes,
}

impl CapsuleReader {
    async fn recv(&mut self) -> Result<(u64, Bytes), DialFailure> {
        loop {
            if let Some((kind, kind_len)) = get_varint(&self.buf) {
                if let Some((len, len_len)) = get_varint(&self.buf[kind_len..]) {
                    let len = usize::try_from(len)
                        .ok()
                        .filter(|len| *len <= MAX_CAPSULE_BODY)
                        .ok_or_else(DialFailure::protocol)?;
                    let header = kind_len + len_len;
                    if self.buf.len() >= header + len {
                        let frame = self.buf.split_to(header + len).freeze();
                        return Ok((kind, frame.slice(header..)));
                    }
                }
            }
            if self.chunk.is_empty() {
                let mut data = self
                    .stream
                    .recv_data()
                    .await
                    .map_err(|_| DialFailure::general())?
                    .ok_or_else(DialFailure::general)?;
                self.chunk = data.copy_to_bytes(data.remaining());
            }
            let size = self.chunk.len().min(MAX_CAPSULE_BODY + 16 - self.buf.len());
            if size == 0 && !self.chunk.is_empty() {
                return Err(DialFailure::protocol());
            }
            self.buf.extend_from_slice(&self.chunk.split_to(size));
        }
    }
}

fn udp_payload(context_and_data: &[u8]) -> Option<Vec<u8>> {
    let (context, offset) = get_varint(context_and_data)?;
    let data = &context_and_data[offset..];
    (context == 0 && data.len() <= MAX_UDP_PAYLOAD).then(|| data.to_vec())
}

fn get_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1 << (first >> 6);
    let value = data
        .get(1..len)?
        .iter()
        .fold(u64::from(first & 0x3f), |n, &b| n << 8 | u64::from(b));
    Some((value, len))
}

fn put_varint(value: u64, output: &mut Vec<u8>) -> Result<(), DialFailure> {
    let (prefix, len) = match value {
        0..=63 => (0, 1),
        64..=16_383 => (1 << 14, 2),
        16_384..=1_073_741_823 => (2 << 30, 4),
        1_073_741_824..=4_611_686_018_427_387_903 => (3 << 62, 8),
        _ => return Err(DialFailure::protocol()),
    };
    output.extend_from_slice(&(prefix | value).to_be_bytes()[8 - len..]);
    Ok(())
}

fn timed_out() -> DialFailure {
    DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::TimedOut,
    }
}

fn validate_template(template: &str) -> Option<Uri> {
    if template.len() > 4096
        || template.contains('#')
        || template.matches(HOST_VAR).count() != 1
        || template.matches(PORT_VAR).count() != 1
    {
        return None;
    }
    let tail = template.strip_prefix("https://")?;
    let (authority, path) = tail.split_once('/')?;
    if authority.contains(['@', '{', '}', '?'])
        || !path.contains(HOST_VAR)
        || !path.contains(PORT_VAR)
    {
        return None;
    }
    let sample = template
        .replace(HOST_VAR, "192.0.2.1")
        .replace(PORT_VAR, "443");
    if sample.contains(['{', '}']) {
        return None;
    }
    let uri: Uri = sample.parse().ok()?;
    uri.authority()?;
    Some(uri)
}

fn expand_template(template: &str, target: TargetAddr<'_>) -> Option<Uri> {
    if target.port == 0 {
        return None;
    }
    let host = match target.host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(name)
            if !name.is_empty()
                && name.len() <= 255
                && name
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'_')) =>
        {
            name.to_owned()
        }
        _ => return None,
    };
    // RFC 9298 and RFC 6570 use unbracketed IPv6 with percent-encoded colons.
    template
        .replace(HOST_VAR, &host.replace(':', "%3A"))
        .replace(PORT_VAR, &target.port.to_string())
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
