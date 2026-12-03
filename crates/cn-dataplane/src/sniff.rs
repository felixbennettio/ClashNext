//! Bounded non-destructive TLS ClientHello SNI and plain-HTTP Host sniffer.
//!
//! Used to enrich raw-IP inbound connections (both Mixed proxy `--sniff` and
//! userspace L3 TUN TCP flows) with the destination hostname before rule evaluation,
//! while replaying the exact unmodified client bytes to the selected outbound.

use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::{io::AsyncRead, io::AsyncReadExt, time::timeout_at};

pub const DEFAULT_SNIFF_MAX_BYTES: usize = 4096;
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(100);

/// Validates and normalizes an ASCII hostname extracted from TLS SNI or HTTP `Host`.
/// Rejects IP literals, empty labels, control/whitespace bytes, and oversized names.
fn normalize_sniffed_domain(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?.trim();
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok()
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Extracts the `server_name` (`host_name`, type `0`) from a TLS 1.0–1.3 `ClientHello` record.
pub fn extract_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // TLS record header: ContentType::Handshake (0x16), legacy version 0x03 0x00..=0x04, 2-byte length
    if buf.len() < 9 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let record_end = buf.len().min(5usize.saturating_add(record_len));
    let hs = buf.get(5..record_end)?;

    // HandshakeType::ClientHello (0x01) + 24-bit handshake length
    if *hs.first()? != 0x01 || hs.len() < 4 {
        return None;
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body_end = hs.len().min(4usize.saturating_add(hs_len));
    let body = hs.get(4..body_end)?;

    // Skip client_version (2) + random (32) = 34 bytes
    let mut cursor = 34usize;
    let sid_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1 + sid_len)?;

    // Skip cipher_suites (2-byte length)
    let cs_hi = *body.get(cursor)?;
    let cs_lo = *body.get(cursor + 1)?;
    let cs_len = usize::from(u16::from_be_bytes([cs_hi, cs_lo]));
    cursor = cursor.checked_add(2 + cs_len)?;

    // Skip compression_methods (1-byte length)
    let cm_len = usize::from(*body.get(cursor)?);
    cursor = cursor.checked_add(1 + cm_len)?;

    // Extensions (2-byte length)
    let ext_hi = *body.get(cursor)?;
    let ext_lo = *body.get(cursor + 1)?;
    let ext_total = usize::from(u16::from_be_bytes([ext_hi, ext_lo]));
    cursor += 2;
    let ext_end = body.len().min(cursor.saturating_add(ext_total));

    while cursor + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]));
        cursor += 4;
        let ext_data = body.get(cursor..cursor.checked_add(ext_len)?)?;
        cursor += ext_len;

        // ExtensionType::server_name == 0x0000
        if ext_type == 0x0000 {
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            let list = ext_data.get(2..2usize.saturating_add(list_len))?;
            let mut pos = 0usize;
            while pos + 3 <= list.len() {
                let name_type = list[pos];
                let name_len = usize::from(u16::from_be_bytes([list[pos + 1], list[pos + 2]]));
                pos += 3;
                let name_bytes = list.get(pos..pos.checked_add(name_len)?)?;
                pos += name_len;
                if name_type == 0 {
                    return normalize_sniffed_domain(name_bytes);
                }
            }
            return None;
        }
    }
    None
}

/// Extracts the hostname from a plain HTTP/1.x request's `Host` header.
pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let scan_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..scan_end]).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    if !req_line.contains(" HTTP/1.") {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            let authority = val.trim();
            if authority.starts_with('[') {
                return None;
            }
            let host_only = match authority.rsplit_once(':') {
                Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => authority,
            };
            return normalize_sniffed_domain(host_only.as_bytes());
        }
    }
    None
}

/// Attempts TLS SNI extraction first, then plain-HTTP `Host` extraction.
pub fn sniff_domain(buf: &[u8]) -> Option<String> {
    extract_tls_client_hello_sni(buf).or_else(|| extract_http_host(buf))
}

/// Reads up to `max_bytes` within `wait` from `stream`, returning all read bytes
/// (so callers can replay them via `PrefixedStream`) and any extracted hostname.
///
/// Server-speaks-first or idle clients time out cleanly with `(Vec::new(), None)`.
pub async fn peek_and_sniff<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
    wait: Duration,
) -> io::Result<(Vec<u8>, Option<String>)> {
    let limit = max_bytes.min(8192);
    if limit == 0 || wait.is_zero() {
        return Ok((Vec::new(), None));
    }
    let deadline = Instant::now() + wait;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];

    loop {
        if buf.len() >= limit || Instant::now() >= deadline {
            break;
        }
        let max_read = (limit - buf.len()).min(chunk.len());
        match timeout_at(deadline.into(), stream.read(&mut chunk[..max_read])).await {
            Err(_) => break,
            Ok(Ok(0)) => break,
            Ok(Err(e)) => {
                if buf.is_empty() {
                    return Err(e);
                }
                break;
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf[0] != 0x16 && !buf[0].is_ascii_alphabetic() {
                    return Ok((buf, None));
                }
                if let Some(domain) = sniff_domain(&buf) {
                    return Ok((buf, Some(domain)));
                }
                if buf[0] == 0x16 && buf.len() >= 5 {
                    let rec_total = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                    if buf.len() >= rec_total {
                        break;
                    }
                } else if buf[0] != 0x16 && buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let found = sniff_domain(&buf);
    Ok((buf, found))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_with_sni(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // Dummy non-SNI extension (supported_versions = 0x002b) before SNI to test extension walking
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[2, 0x03, 0x04]);

        // server_name extension (0x0000)
        let entry_len = 3 + sni_bytes.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0); // host_name
        exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_bytes);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        ch_body.extend_from_slice(&[0xaa; 32]); // random
        ch_body.push(4); // session_id len
        ch_body.extend_from_slice(&[1, 2, 3, 4]);
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1); // compression_methods len
        ch_body.push(0);
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = ch_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_tls_sni_and_rejects_ip_literals_or_truncation() {
        let pkt = build_client_hello_with_sni("API.Sniffed.Example.ORG.");
        assert_eq!(
            sniff_domain(&pkt).as_deref(),
            Some("api.sniffed.example.org")
        );
        for cut in [0, 3, 10, 42, pkt.len() - 3] {
            let _ = sniff_domain(&pkt[..cut]);
        }
        let ip_sni = build_client_hello_with_sni("198.51.100.9");
        assert_eq!(sniff_domain(&ip_sni), None);
    }

    #[test]
    fn extracts_http_host_and_strips_port() {
        let req = b"GET /v1/ping HTTP/1.1\r\nUser-Agent: test\r\nHost: Portal.Internal.Test:8080\r\n\r\n";
        assert_eq!(sniff_domain(req).as_deref(), Some("portal.internal.test"));

        let ip_req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(sniff_domain(ip_req), None);
    }

    #[tokio::test]
    async fn peek_and_sniff_preserves_bytes_and_handles_silent_peer() {
        let ch = build_client_hello_with_sni("edge.service.test");
        let mut cursor = std::io::Cursor::new(ch.clone());
        let (read_bytes, domain) = peek_and_sniff(&mut cursor, 4096, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(domain.as_deref(), Some("edge.service.test"));
        assert_eq!(read_bytes, ch);

        let (mut a, _b) = tokio::io::duplex(64);
        let (idle_bytes, idle_domain) = peek_and_sniff(&mut a, 4096, Duration::from_millis(20))
            .await
            .unwrap();
        assert!(idle_bytes.is_empty());
        assert_eq!(idle_domain, None);
    }
}
