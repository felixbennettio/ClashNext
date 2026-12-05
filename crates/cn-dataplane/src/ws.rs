//! Pure-Rust RFC 6455 WebSocket (`ws` / `wss`) and `HTTPUpgrade` stream transports.

use crate::{
    grpc::GrpcConfig,
    http2::H2Config,
    outbound::{ConfigError, DialFailure},
    protocols::{BoxStream, EndpointHost, PrefixedStream},
    telemetry::FailureKind,
    xhttp::XhttpConfig,
    Reply,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cn_ir::model::{TlsOpts, TransportOpts};
use ring::{
    digest::{digest, SHA1_FOR_LEGACY_USE_ONLY},
    rand::{SecureRandom, SystemRandom},
};
use std::{fmt, io};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_UPGRADE_HEADER_BYTES: usize = 8192;
const MAX_WS_FRAME_PAYLOAD: usize = 256 * 1024;
const MAX_WS_WRITE_CHUNK: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct WsClientConfig {
    path: String,
    host: String,
    extra_headers: Vec<(String, String)>,
}

#[derive(Clone)]
pub(crate) struct HttpUpgradeConfig {
    request: String,
}

impl fmt::Debug for HttpUpgradeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpUpgradeConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub(crate) enum CompiledStreamTransport {
    Tcp,
    Ws(WsClientConfig),
    Grpc(GrpcConfig),
    H2(H2Config),
    Xhttp(XhttpConfig),
    HttpUpgrade(HttpUpgradeConfig),
}

impl CompiledStreamTransport {
    pub(crate) fn from_opts(
        node_name: &str,
        endpoint_host: &EndpointHost,
        port: u16,
        tls: Option<&TlsOpts>,
        opts: &TransportOpts,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node_name}]");
        let sni = tls
            .and_then(|opts| opts.sni.as_deref())
            .filter(|s| !s.trim().is_empty());
        let default_host = match sni {
            Some(name) => name.to_owned(),
            None => match endpoint_host {
                EndpointHost::Ip(ip) if ip.is_ipv6() => format!("[{ip}]"),
                EndpointHost::Ip(ip) => ip.to_string(),
                EndpointHost::Domain(domain) => domain.clone(),
            },
        };

        match opts {
            TransportOpts::Tcp => Ok(Self::Tcp),
            TransportOpts::Grpc { service_name }
            | TransportOpts::GrpcPath { path: service_name } => {
                let authority = if sni.is_some() {
                    default_host
                } else {
                    format!("{default_host}:{port}")
                };
                let grpc = if matches!(opts, TransportOpts::GrpcPath { .. }) {
                    GrpcConfig::new_path(node_name, &authority, tls.is_some(), service_name)?
                } else {
                    GrpcConfig::new(node_name, &authority, tls.is_some(), service_name)?
                };
                Ok(Self::Grpc(grpc))
            }
            TransportOpts::Ws {
                path,
                headers,
                max_early_data,
                ..
            } => {
                if *max_early_data != 0 {
                    return Err(ConfigError::new(
                        format!("{prefix}.ws-opts.max-early-data"),
                        "WebSocket early data is unsupported by the native transport",
                    ));
                }
                validate_request_path(path, &format!("{prefix}.ws-opts.path"))?;
                let mut host = default_host;
                let mut extra_headers = Vec::new();
                for (k, v) in headers {
                    let kt = k.trim();
                    let vt = v.trim();
                    if kt.is_empty()
                        || vt.is_empty()
                        || !valid_header_name(kt)
                        || !valid_header_value(vt)
                    {
                        return Err(ConfigError::new(
                            format!("{prefix}.ws-opts.headers"),
                            "invalid WebSocket HTTP header",
                        ));
                    }
                    if kt.eq_ignore_ascii_case("host") {
                        host = vt.to_owned();
                    } else if !kt.eq_ignore_ascii_case("upgrade")
                        && !kt.eq_ignore_ascii_case("connection")
                        && !kt.eq_ignore_ascii_case("sec-websocket-key")
                        && !kt.eq_ignore_ascii_case("sec-websocket-version")
                    {
                        extra_headers.push((kt.to_owned(), vt.to_owned()));
                    }
                }
                if !valid_header_value(&host) {
                    return Err(ConfigError::new(
                        format!("{prefix}.ws-opts.headers"),
                        "invalid WebSocket Host header",
                    ));
                }
                Ok(Self::Ws(WsClientConfig {
                    path: path.clone(),
                    host,
                    extra_headers,
                }))
            }
            TransportOpts::H2 {
                path,
                hosts,
                method,
                headers,
            } => {
                if tls.is_none() {
                    return Err(ConfigError::new(
                        format!("{prefix}.tls"),
                        "HTTP/2 transport requires TLS",
                    ));
                }
                Ok(Self::H2(H2Config::new(
                    node_name,
                    hosts,
                    path,
                    method.as_deref(),
                    headers,
                )?))
            }
            TransportOpts::Xhttp { path, host, mode, download } => {
                if tls.is_none() {
                    return Err(ConfigError::new(
                        format!("{prefix}.tls"),
                        "XHTTP transport requires TLS",
                    ));
                }
                if download.is_some() && mode == "stream-one" {
                    return Err(ConfigError::new(
                        format!("{prefix}.xhttp-opts.download-settings"),
                        "stream-one does not have a separate download request",
                    ));
                }
                let mode = if mode == "auto" && tls.is_some_and(|opts| opts.reality.is_some()) {
                    if download.is_some() { "stream-up" } else { "stream-one" }
                } else {
                    mode.as_str()
                };
                Ok(Self::Xhttp(XhttpConfig::new(
                    node_name,
                    host.as_deref()
                        .filter(|host| !host.is_empty())
                        .unwrap_or(&default_host),
                    path,
                    mode,
                )?))
            }
            TransportOpts::HttpUpgrade { path, host, headers } => {
                validate_request_path(path, &format!("{prefix}.http-upgrade.path"))?;
                let effective_host = match host {
                    Some(h) if !h.trim().is_empty() => {
                        let ht = h.trim();
                        if !valid_header_value(ht) {
                            return Err(ConfigError::new(
                                format!("{prefix}.http-upgrade.host"),
                                "invalid HTTPUpgrade Host header",
                            ));
                        }
                        ht.to_owned()
                    }
                    _ => default_host,
                };
                let mut request = format!(
                    "GET {path} HTTP/1.1\r\nHost: {effective_host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                );
                let headers_path = format!("{prefix}.http-upgrade.headers");
                for (name, values) in headers {
                    let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                        ConfigError::new(&headers_path, "invalid HTTPUpgrade header name")
                    })?;
                    if matches!(
                        name.as_str(),
                        "host" | "upgrade" | "connection" | "content-length" | "transfer-encoding" | "sec-websocket-key"
                    ) {
                        return Err(ConfigError::new(&headers_path, "reserved HTTPUpgrade header"));
                    }
                    for value in values {
                        http::HeaderValue::from_str(value).map_err(|_| {
                            ConfigError::new(&headers_path, "invalid HTTPUpgrade header value")
                        })?;
                        if request.len() + name.as_str().len() + value.len() + 6 > MAX_UPGRADE_HEADER_BYTES {
                            return Err(ConfigError::new(&headers_path, "HTTPUpgrade request headers exceed the size limit"));
                        }
                        request.push_str(name.as_str());
                        request.push_str(": ");
                        request.push_str(value);
                        request.push_str("\r\n");
                    }
                }
                request.push_str("\r\n");
                if request.len() > MAX_UPGRADE_HEADER_BYTES {
                    return Err(ConfigError::new(&headers_path, "HTTPUpgrade request headers exceed the size limit"));
                }
                Ok(Self::HttpUpgrade(HttpUpgradeConfig { request }))
            }
            _ => Err(ConfigError::new(
                format!("{prefix}.network"),
                "stream transport is not supported yet",
            )),
        }
    }

    pub(crate) fn required_alpn(&self) -> Option<&'static [u8]> {
        match self {
            Self::Grpc(_) | Self::H2(_) | Self::Xhttp(_) => Some(b"h2"),
            _ => None,
        }
    }

    pub(crate) async fn wrap_stream(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        match self {
            Self::Tcp => Ok(stream),
            Self::Ws(cfg) => negotiate_ws(stream, cfg).await,
            Self::Grpc(cfg) => cfg.wrap(stream).await,
            Self::H2(cfg) => cfg.wrap(stream).await,
            Self::Xhttp(cfg) => cfg.wrap(stream).await,
            Self::HttpUpgrade(cfg) => negotiate_http_upgrade(stream, cfg).await,
        }
    }
}

fn validate_request_path(path: &str, err_path: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/')
        || path
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(ConfigError::new(
            err_path.to_owned(),
            "transport path must start with '/' and contain no whitespace or control characters",
        ));
    }
    Ok(())
}

fn valid_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b':' && b != b'\r' && b != b'\n')
}

fn valid_header_value(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b != b'\r' && b != b'\n' && b >= 0x20)
}

fn compute_ws_accept(sec_ws_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_ws_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(sha1.as_ref())
}

async fn read_upgrade_response(
    stream: &mut BoxStream,
) -> Result<(String, Vec<u8>), DialFailure> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let header_end = loop {
        if buf.len() >= MAX_UPGRADE_HEADER_BYTES {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            });
        }
        let n = stream.read(&mut chunk).await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        if n == 0 {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            });
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        })?
        .to_owned();
    let leftover = buf[header_end..].to_vec();
    Ok((head, leftover))
}

fn verify_101_status(head: &str) -> Result<(), DialFailure> {
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let ver = parts.next().unwrap_or("");
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|_| ver == "HTTP/1.1")
        .ok_or(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        })?;
    if code != 101 {
        return Err(DialFailure {
            reply: if matches!(code, 401 | 403) {
                Reply::NotAllowed
            } else {
                Reply::GeneralFailure
            },
            kind: if code == 401 {
                FailureKind::AuthenticationFailed
            } else {
                FailureKind::ProtocolError
            },
        });
    }
    Ok(())
}

async fn negotiate_http_upgrade(
    mut stream: BoxStream,
    cfg: &HttpUpgradeConfig,
) -> Result<BoxStream, DialFailure> {
    stream
        .write_all(cfg.request.as_bytes())
        .await
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
    stream.flush().await.map_err(|_| DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::GeneralFailure,
    })?;

    let (head, leftover) = read_upgrade_response(&mut stream).await?;
    verify_101_status(&head)?;
    let mut connection_upgrade = false;
    let mut upgrade_websocket = false;
    for (name, value) in head.lines().skip(1).filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("connection") {
            connection_upgrade |= value.split(',').any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade_websocket |= value.trim().eq_ignore_ascii_case("websocket");
        }
    }
    if !connection_upgrade || !upgrade_websocket {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        });
    }
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}

async fn negotiate_ws(
    mut stream: BoxStream,
    cfg: &WsClientConfig,
) -> Result<BoxStream, DialFailure> {
    let rng = SystemRandom::new();
    let mut key_raw = [0u8; 16];
    rng.fill(&mut key_raw).map_err(|_| DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::GeneralFailure,
    })?;
    let sec_ws_key = BASE64.encode(key_raw);
    let expected_accept = compute_ws_accept(&sec_ws_key);

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        cfg.path, cfg.host, sec_ws_key
    );
    for (k, v) in &cfg.extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
    stream.flush().await.map_err(|_| DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::GeneralFailure,
    })?;

    let (head, leftover) = read_upgrade_response(&mut stream).await?;
    verify_101_status(&head)?;

    let mut accept_ok = false;
    let mut upgrade_ok = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("sec-websocket-accept") && vt == expected_accept {
                accept_ok = true;
            }
            if kt.eq_ignore_ascii_case("upgrade") && vt.eq_ignore_ascii_case("websocket") {
                upgrade_ok = true;
            }
        }
    }
    if !accept_ok || !upgrade_ok {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        });
    }

    let framed: BoxStream = if leftover.is_empty() {
        stream
    } else {
        Box::new(PrefixedStream::new(leftover, stream))
    };
    Ok(spawn_ws_duplex(framed, true))
}

fn spawn_ws_duplex(stream: BoxStream, mask_outgoing: bool) -> BoxStream {
    let (mut net_reader, mut net_writer) = tokio::io::split(stream);
    let (app_stream, tunnel_side) = tokio::io::duplex(32 * 1024);
    let (mut app_reader, mut app_writer) = tokio::io::split(tunnel_side);
    let (pong_tx, mut pong_rx) = mpsc::channel::<Vec<u8>>(8);

    tokio::spawn(async move {
        let rng = SystemRandom::new();
        let mut plain = vec![0u8; MAX_WS_WRITE_CHUNK];
        let mut wire = Vec::with_capacity(MAX_WS_WRITE_CHUNK + 14);
        loop {
            tokio::select! {
                biased;
                Some(pong_payload) = pong_rx.recv() => {
                    wire.clear();
                    if encode_ws_frame(0x0A, &pong_payload, mask_outgoing, &rng, &mut wire).is_err() {
                        break;
                    }
                    if net_writer.write_all(&wire).await.is_err() || net_writer.flush().await.is_err() {
                        break;
                    }
                }
                read_res = app_reader.read(&mut plain) => {
                    match read_res {
                        Ok(0) => {
                            wire.clear();
                            if encode_ws_frame(0x08, &[], mask_outgoing, &rng, &mut wire).is_ok() {
                                let _ = net_writer.write_all(&wire).await;
                            }
                            let _ = net_writer.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            wire.clear();
                            if encode_ws_frame(0x02, &plain[..n], mask_outgoing, &rng, &mut wire).is_err() {
                                break;
                            }
                            if net_writer.write_all(&wire).await.is_err() || net_writer.flush().await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Ok(Some((opcode, payload))) = read_ws_frame(&mut net_reader).await {
            match opcode {
                0x00..=0x02 => {
                    if !payload.is_empty() && app_writer.write_all(&payload).await.is_err() {
                        return;
                    }
                }
                0x09 => {
                    if payload.len() <= 125 {
                        let _ = pong_tx.try_send(payload);
                    }
                }
                0x0A => {}
                0x08 => break,
                _ => break,
            }
        }
        let _ = app_writer.shutdown().await;
    });

    Box::new(app_stream)
}

fn encode_ws_frame(
    opcode: u8,
    payload: &[u8],
    masked: bool,
    rng: &SystemRandom,
    out: &mut Vec<u8>,
) -> Result<(), ()> {
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        let mut mask = [0u8; 4];
        rng.fill(&mut mask).map_err(|_| ())?;
        out.extend_from_slice(&mask);
        let base = out.len();
        out.extend_from_slice(payload);
        for (i, b) in out[base..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    } else {
        out.extend_from_slice(payload);
    }
    Ok(())
}

async fn read_ws_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match reader.read(&mut hdr[..1]).await? {
        0 => return Ok(None),
        1 => {
            reader.read_exact(&mut hdr[1..]).await?;
        }
        _ => unreachable!(),
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7f;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => usize::from(reader.read_u16().await?),
        127 => {
            let raw = reader.read_u64().await?;
            usize::try_from(raw)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WS frame too large"))?
        }
        _ => unreachable!(),
    };
    if payload_len > MAX_WS_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket frame exceeds bounded payload limit",
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
    }
    Ok(Some((opcode, payload)))
}

/// Test helper accepting an inbound RFC 6455 WebSocket upgrade on `stream`, returning
/// `(request_path, host_header, upgraded_stream)` so tests can layer VLESS or Trojan over WS/WSS.
#[doc(hidden)]
pub async fn accept_ws_server_once<S>(mut stream: S) -> io::Result<(String, String, impl AsyncRead + AsyncWrite + Unpin + Send)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let header_end = loop {
        if buf.len() >= MAX_UPGRADE_HEADER_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WS request too large"));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in WS handshake"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 WS request"))?;
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").to_owned();
    if method != "GET" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected GET"));
    }
    let mut ws_key = None;
    let mut host = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(vt.to_owned());
            } else if kt.eq_ignore_ascii_case("host") {
                host = vt.to_owned();
            }
        }
    }
    let Some(ws_key) = ws_key else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"));
    };
    let accept = compute_ws_accept(&ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let leftover = buf[header_end..].to_vec();
    let boxed: BoxStream = if leftover.is_empty() {
        Box::new(stream)
    } else {
        Box::new(PrefixedStream::new(leftover, stream))
    };
    Ok((path, host, spawn_ws_duplex(boxed, false)))
}

#[cfg(test)]
mod tests;
