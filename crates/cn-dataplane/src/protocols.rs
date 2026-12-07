//! Native outbound connectors for HTTP/HTTPS CONNECT, Trojan, Shadowsocks AEAD, and VLESS,
//! composable over direct TCP sockets or multi-hop `BoxStream` proxy chains (`dialer-proxy`).

use crate::vision::{self, RecordIo, VisionStream, VisionTls};
use crate::{
    bootstrap::{bind_protected_udp, SocketProtector},
    map_connect_error,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    reality::RealityTls,
    shadowtls::ShadowTls,
    telemetry::FailureKind,
    vless_udp::{packet_addr_prefix, Framing as UdpFraming, VlessUdp},
    ws::CompiledStreamTransport,
    xhttp::XhttpConfig,
    Reply,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cn_ir::model::{OutboundNode, OutboundSettings, TlsOpts, TransportOpts, VlessPacketEncoding};
use md5::{Digest as _, Md5};
use ring::{
    aead::{
        Aad, Algorithm, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
    },
    hkdf::{KeyType, Salt, HKDF_SHA1_FOR_LEGACY_USE_ONLY},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use sha2::Sha224;
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;
pub(crate) trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub(crate) type BoxStream = Box<dyn AsyncStream>;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const SS_TAG_LEN: usize = 16;
const SS_MAX_PAYLOAD: usize = 0x3fff;
pub(crate) const SS_MAX_UDP_PAYLOAD: usize = 65_000;
// Keep separate FIFO windows for reflected uploads and replayed replies.
const SS_UDP_SALT_WINDOW: usize = 4096;
pub(crate) const UDP_BUFFER_LEN: usize = 65_535;

const VLESS_VERSION: u8 = 0x00;
const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_CMD_UDP: u8 = 0x02;
const VLESS_CMD_MUX: u8 = 0x03;
const VLESS_ATYP_IPV4: u8 = 0x01;
const VLESS_ATYP_DOMAIN: u8 = 0x02;
const VLESS_ATYP_IPV6: u8 = 0x03;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointHost {
    Ip(IpAddr),
    Domain(String),
}

impl EndpointHost {
    pub(crate) fn as_target_host(&self) -> TargetHost<'_> {
        match self {
            Self::Ip(ip) => TargetHost::Ip(*ip),
            Self::Domain(name) => TargetHost::Domain(name.as_str()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamEndpoint {
    Direct(SocketAddr),
    DirectDomain {
        domain: String,
        port: u16,
    },
    Detour {
        via: String,
        host: EndpointHost,
        port: u16,
    },
}

impl UpstreamEndpoint {
    pub fn direct_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct(addr) => Some(*addr),
            Self::DirectDomain { .. } | Self::Detour { .. } => None,
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct(_) | Self::DirectDomain { .. })
    }

    pub(crate) fn host(&self) -> EndpointHost {
        match self {
            Self::Direct(addr) => EndpointHost::Ip(addr.ip()),
            Self::DirectDomain { domain, .. } => EndpointHost::Domain(domain.clone()),
            Self::Detour { host, .. } => host.clone(),
        }
    }

    pub(crate) fn detour_target(&self) -> Option<(&str, TargetAddr<'_>)> {
        match self {
            Self::Direct(_) | Self::DirectDomain { .. } => None,
            Self::Detour { via, host, port } => Some((
                via.as_str(),
                TargetAddr {
                    host: host.as_target_host(),
                    port: *port,
                },
            )),
        }
    }
}

pub(crate) fn parse_node_endpoint(
    node: &OutboundNode,
    proto_label: &'static str,
) -> Result<UpstreamEndpoint, ConfigError> {
    let prefix = format!("proxies[{}]", node.name);
    if node.tfo || node.mptcp || node.interface_name.is_some() || node.routing_mark.is_some() {
        return Err(ConfigError::new(
            prefix,
            "custom socket options on outbound nodes are not supported yet",
        ));
    }
    parse_outbound_endpoint(
        &node.server,
        node.port,
        node.dialer_proxy.as_deref(),
        &prefix,
        proto_label,
    )
}

fn parse_outbound_endpoint(
    server: &str,
    port: u16,
    dialer_proxy: Option<&str>,
    prefix: &str,
    _proto_label: &'static str,
) -> Result<UpstreamEndpoint, ConfigError> {
    if port == 0 {
        return Err(ConfigError::new(
            format!("{prefix}.port"),
            "invalid outbound endpoint",
        ));
    }
    if let Some(via) = dialer_proxy {
        let via_trimmed = via.trim();
        if via_trimmed.is_empty() {
            return Err(ConfigError::new(
                format!("{prefix}.dialer-proxy"),
                "dialer-proxy must not be blank",
            ));
        }
        if matches!(via_trimmed, "DIRECT" | "REJECT" | "REJECT-DROP") {
            return Err(ConfigError::new(
                format!("{prefix}.dialer-proxy"),
                "dialer-proxy must reference a proxy node or group, not DIRECT or REJECT/REJECT-DROP",
            ));
        }
        let host = if let Ok(ip) = server.parse::<IpAddr>() {
            if ip.is_unspecified() || ip.is_multicast() {
                return Err(ConfigError::new(
                    format!("{prefix}.server"),
                    "invalid outbound endpoint",
                ));
            }
            EndpointHost::Ip(ip)
        } else {
            if server.is_empty()
                || server.len() > 255
                || !server.bytes().all(|b| {
                    b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
                })
            {
                return Err(ConfigError::new(
                    format!("{prefix}.server"),
                    "invalid outbound server host",
                ));
            }
            EndpointHost::Domain(server.to_owned())
        };
        return Ok(UpstreamEndpoint::Detour {
            via: via_trimmed.to_owned(),
            host,
            port,
        });
    }
    let parsed_ip = match server.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(v6_raw) => v6_raw.parse::<Ipv6Addr>().map(IpAddr::V6),
        None => server.parse::<IpAddr>(),
    };
    if let Ok(ip) = parsed_ip {
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip.to_canonical(), IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(ConfigError::new(
                format!("{prefix}.server"),
                "invalid outbound endpoint",
            ));
        }
        return Ok(UpstreamEndpoint::Direct(SocketAddr::new(ip, port)));
    }
    let Some(domain) = parse_strict_ascii_domain(server) else {
        return Err(ConfigError::new(
            format!("{prefix}.server"),
            "invalid outbound server host",
        ));
    };
    Ok(UpstreamEndpoint::DirectDomain { domain, port })
}

fn parse_strict_ascii_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 255 {
        return None;
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut last_label = "";
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        last_label = label;
    }
    if !last_label.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(name.to_owned())
}

#[derive(Clone)]
pub(crate) struct CompiledTls {
    server_name: ServerName<'static>,
    connector: TlsConnector,
    required_alpn: Option<&'static [u8]>,
}

impl CompiledTls {
    pub(crate) fn from_opts(
        node_name: &str,
        host: &EndpointHost,
        tls: &TlsOpts,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        Self::from_opts_with_alpn(node_name, host, tls, roots, None)
    }

    pub(crate) fn from_opts_with_alpn(
        node_name: &str,
        host: &EndpointHost,
        tls: &TlsOpts,
        roots: &RootCertStore,
        required_alpn: Option<&'static [u8]>,
    ) -> Result<Self, ConfigError> {
        Self::compile(node_name, host, tls, roots, required_alpn, false)
    }

    fn compile(
        node_name: &str,
        host: &EndpointHost,
        tls: &TlsOpts,
        roots: &RootCertStore,
        required_alpn: Option<&'static [u8]>,
        only_tls13: bool,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node_name}].tls");
        if tls.skip_cert_verify {
            return Err(ConfigError::new(
                format!("{prefix}.skip-cert-verify"),
                "skip-cert-verify is forbidden; configure a valid certificate authority",
            ));
        }
        if tls.reality.is_some() || tls.utls_fingerprint.is_some() || tls.ech_config.is_some() {
            return Err(ConfigError::new(
                prefix,
                "REALITY, uTLS fingerprints, and ECH are not supported yet",
            ));
        }
        let server_name = match &tls.sni {
            Some(name) if !name.trim().is_empty() => ServerName::try_from(name.clone())
                .map_err(|_| ConfigError::new(format!("{prefix}.sni"), "invalid TLS SNI name"))?,
            Some(_) => {
                return Err(ConfigError::new(
                    format!("{prefix}.sni"),
                    "TLS SNI must not be empty",
                ))
            }
            None => match host {
                EndpointHost::Ip(ip) => ServerName::IpAddress((*ip).into()),
                EndpointHost::Domain(domain) => {
                    ServerName::try_from(domain.clone()).map_err(|_| {
                        ConfigError::new(format!("{prefix}.sni"), "invalid TLS server name")
                    })?
                }
            },
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider);
        let mut client_cfg = if only_tls13 {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|_| ConfigError::new(&prefix, "invalid TLS protocol configuration"))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        if let Some(required) = required_alpn {
            if !tls.alpn.is_empty() && !tls.alpn.iter().any(|value| value.as_bytes() == required) {
                return Err(ConfigError::new(
                    format!("{prefix}.alpn"),
                    "ALPN options must include the protocol required by the transport",
                ));
            }
            client_cfg.alpn_protocols = vec![required.to_vec()];
        } else if !tls.alpn.is_empty() {
            client_cfg.alpn_protocols = tls.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        }
        if only_tls13 {
            client_cfg.resumption = rustls::client::Resumption::disabled();
        }
        Ok(Self {
            server_name,
            connector: TlsConnector::from(Arc::new(client_cfg)),
            required_alpn,
        })
    }

    pub(crate) async fn wrap_stream(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        Ok(Box::new(self.connect_io(stream).await?))
    }

    async fn connect_io<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: T,
    ) -> Result<tokio_rustls::client::TlsStream<T>, DialFailure> {
        let tls = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await
            .map_err(|_| DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            })?;
        if self.required_alpn.is_some() && tls.get_ref().1.alpn_protocol() != self.required_alpn {
            return Err(DialFailure::protocol());
        }
        Ok(tls)
    }
}

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix.clear();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub struct HttpConnectUpstream {
    endpoint: UpstreamEndpoint,
    auth_header: Option<String>,
    tls: Option<CompiledTls>,
}

impl HttpConnectUpstream {
    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_node_endpoint(node, "HTTP")?;
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::Http { username, password } = &node.settings else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected HTTP outbound settings",
            ));
        };
        let auth_header = match (username, password) {
            (None, None) => None,
            (Some(u), Some(p)) => {
                if u.is_empty()
                    || p.is_empty()
                    || u.bytes().any(|b| b == b'\r' || b == b'\n')
                    || p.bytes().any(|b| b == b'\r' || b == b'\n')
                {
                    return Err(ConfigError::new(prefix, "invalid HTTP proxy credentials"));
                }
                let encoded = BASE64.encode(format!("{u}:{p}"));
                Some(format!("Proxy-Authorization: Basic {encoded}\r\n"))
            }
            _ => {
                return Err(ConfigError::new(
                    prefix,
                    "HTTP proxy authentication requires both username and password",
                ))
            }
        };
        let tls = match &node.tls {
            Some(opts) if opts.enabled => Some(CompiledTls::from_opts(
                &node.name,
                &endpoint.host(),
                opts,
                roots,
            )?),
            _ => None,
        };
        Ok(Self {
            endpoint,
            auth_header,
            tls,
        })
    }

    pub(crate) async fn connect_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        if target.port == 0 {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::GeneralFailure,
            });
        }
        let authority = match target.host {
            TargetHost::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", target.port),
            TargetHost::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
            TargetHost::Domain(host) => {
                if host.is_empty()
                    || !host
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
                {
                    return Err(DialFailure {
                        reply: Reply::AddressTypeNotSupported,
                        kind: FailureKind::ProtocolError,
                    });
                }
                format!("{host}:{}", target.port)
            }
        };

        let stream: BoxStream = match &self.tls {
            Some(tls) => tls.wrap_stream(stream).await?,
            None => stream,
        };
        negotiate_http_connect(stream, &authority, self.auth_header.as_deref()).await
    }
}
async fn negotiate_http_connect(
    mut stream: BoxStream,
    authority: &str,
    auth_header: Option<&str>,
) -> Result<BoxStream, DialFailure> {
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = auth_header {
        req.push_str(auth);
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

    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let header_end = loop {
        if buf.len() >= 8192 {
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
                kind: FailureKind::GeneralFailure,
            });
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::ProtocolError,
    })?;
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next().unwrap_or("");
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|_| http_ver.starts_with("HTTP/1."))
        .ok_or(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        })?;

    match code {
        200 => {
            let leftover = buf[header_end..].to_vec();
            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream::new(leftover, stream)))
            }
        }
        407 => Err(DialFailure {
            reply: Reply::NotAllowed,
            kind: FailureKind::AuthenticationFailed,
        }),
        403 => Err(DialFailure {
            reply: Reply::NotAllowed,
            kind: FailureKind::PermissionDenied,
        }),
        502 | 504 => Err(DialFailure {
            reply: Reply::HostUnreachable,
            kind: FailureKind::HostUnreachable,
        }),
        _ => Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        }),
    }
}

#[derive(Clone)]
pub struct TrojanUpstream {
    endpoint: UpstreamEndpoint,
    credential_hex: [u8; 56],
    tls: CompiledTls,
    transport: CompiledStreamTransport,
    udp_enabled: bool,
}

impl TrojanUpstream {
    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_node_endpoint(node, "Trojan")?;
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::Trojan {
            password,
            transport,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected Trojan outbound settings",
            ));
        };
        if matches!(
            transport,
            TransportOpts::Xhttp {
                download: Some(_),
                ..
            }
        ) {
            return Err(ConfigError::new(
                format!("{prefix}.xhttp-opts.download-settings"),
                "XHTTP download overrides are supported only for VLESS",
            ));
        }
        if password.is_empty() {
            return Err(ConfigError::new(
                format!("{prefix}.password"),
                "Trojan password must not be empty",
            ));
        }
        let Some(tls_opts) = node.tls.as_ref().filter(|t| t.enabled) else {
            return Err(ConfigError::new(
                format!("{prefix}.tls"),
                "Trojan requires TLS",
            ));
        };
        let host = endpoint.host();
        let compiled_transport = CompiledStreamTransport::from_opts(
            &node.name,
            &host,
            node.port,
            Some(tls_opts),
            transport,
        )?;
        let tls = CompiledTls::from_opts_with_alpn(
            &node.name,
            &host,
            tls_opts,
            roots,
            compiled_transport.required_alpn(),
        )?;
        let digest = Sha224::digest(password.as_bytes());
        let encoded = hex::encode(digest);
        let mut credential_hex = [0u8; 56];
        credential_hex.copy_from_slice(encoded.as_bytes());
        Ok(Self {
            endpoint,
            credential_hex,
            tls,
            transport: compiled_transport,
            udp_enabled: node.udp,
        })
    }

    pub(crate) async fn connect_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let addr_wire = encode_socks5_target(target)?;
        let tls = self.tls.wrap_stream(stream).await?;
        let mut stream = self.transport.wrap_stream(tls).await?;

        let mut header = Vec::with_capacity(56 + 2 + 1 + addr_wire.len() + 2);
        header.extend_from_slice(&self.credential_hex);
        header.extend_from_slice(b"\r\n");
        header.push(0x01); // CONNECT
        header.extend_from_slice(&addr_wire);
        header.extend_from_slice(b"\r\n");

        stream.write_all(&header).await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        stream.flush().await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        Ok(stream)
    }

    pub(crate) async fn exchange_udp_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialFailure> {
        let payload_len = u16::try_from(payload.len()).map_err(|_| DialFailure::protocol())?;
        let TrojanUdpSession {
            mut stream,
            target_wire,
        } = self.open_udp_over_stream(stream, target).await?;
        TrojanUdpSession::send(&mut stream, &target_wire, payload_len, payload).await?;
        let atyp = stream.read_u8().await.map_err(|_| DialFailure::general())?;
        let out = TrojanUdpSession::read_frame(&mut stream, atyp, None).await?;
        let _ = stream.shutdown().await;
        Ok(out)
    }

    pub(crate) async fn open_udp_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<TrojanUdpSession, DialFailure> {
        if !self.supports_udp() {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let target_wire = encode_socks5_target(target)?;
        let tls = self.tls.wrap_stream(stream).await?;
        let mut stream = self.transport.wrap_stream(tls).await?;

        let mut header = Vec::with_capacity(56 + 2 + 1 + target_wire.len() + 2);
        header.extend_from_slice(&self.credential_hex);
        header.extend_from_slice(b"\r\n");
        header.push(0x03); // UDP ASSOCIATE
        header.extend_from_slice(&target_wire);
        header.extend_from_slice(b"\r\n");
        stream
            .write_all(&header)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())?;
        Ok(TrojanUdpSession {
            stream,
            target_wire,
        })
    }
}

pub(crate) struct TrojanUdpSession {
    pub(crate) stream: BoxStream,
    pub(crate) target_wire: Vec<u8>,
}

impl TrojanUdpSession {
    pub(crate) async fn send<W: AsyncWrite + Unpin + ?Sized>(
        stream: &mut W,
        target_wire: &[u8],
        payload_len: u16,
        payload: &[u8],
    ) -> Result<(), DialFailure> {
        let mut frame = Vec::with_capacity(target_wire.len() + 4 + payload.len());
        frame.extend_from_slice(target_wire);
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        stream
            .write_all(&frame)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())
    }

    pub(crate) async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
        stream: &mut R,
        atyp: u8,
        expected_target: Option<&[u8]>,
    ) -> Result<Vec<u8>, DialFailure> {
        let mut addr = [0; 259]; // ATYP, optional length byte, address, port
        addr[0] = atyp;
        let (start, len) = match atyp {
            ATYP_IPV4 => (1, 4 + 2),
            ATYP_IPV6 => (1, 16 + 2),
            ATYP_DOMAIN => {
                addr[1] = stream.read_u8().await.map_err(|_| DialFailure::general())?;
                (2, usize::from(addr[1]) + 2)
            }
            _ => return Err(DialFailure::protocol()),
        };
        stream
            .read_exact(&mut addr[start..start + len])
            .await
            .map_err(|_| DialFailure::general())?;
        if let Some(expected) = expected_target {
            udp_reply_payload_offset(&addr[..start + len], Some(expected))?;
        }
        let resp_len = usize::from(
            stream
                .read_u16()
                .await
                .map_err(|_| DialFailure::general())?,
        );
        let mut crlf = [0; 2];
        stream
            .read_exact(&mut crlf)
            .await
            .map_err(|_| DialFailure::general())?;
        if &crlf != b"\r\n" {
            return Err(DialFailure::protocol());
        }
        let mut out = vec![0; resp_len];
        stream
            .read_exact(&mut out)
            .await
            .map_err(|_| DialFailure::general())?;
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowsocksCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl ShadowsocksCipher {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("aes-128-gcm") {
            Some(Self::Aes128Gcm)
        } else if raw.eq_ignore_ascii_case("aes-256-gcm") {
            Some(Self::Aes256Gcm)
        } else if raw.eq_ignore_ascii_case("chacha20-ietf-poly1305") {
            Some(Self::ChaCha20IetfPoly1305)
        } else {
            None
        }
    }

    pub fn algorithm(self) -> &'static Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20IetfPoly1305 => &CHACHA20_POLY1305,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }
}

#[derive(Clone)]
pub struct ShadowsocksUpstream {
    endpoint: UpstreamEndpoint,
    cipher: ShadowsocksCipher,
    master_key: Arc<[u8]>,
    udp_enabled: bool,
    udp_payload_limit: usize,
    shadowtls: Option<ShadowTls>,
}

impl ShadowsocksUpstream {
    #[cfg(feature = "direct_edition")]
    pub(crate) fn bridge_udp(
        address: SocketAddr,
        password: &[u8],
        udp_payload_limit: usize,
    ) -> Self {
        let cipher = ShadowsocksCipher::Aes128Gcm;
        Self {
            endpoint: UpstreamEndpoint::Direct(address),
            cipher,
            master_key: Arc::from(evp_bytes_to_key(password, cipher.key_len())),
            udp_enabled: true,
            udp_payload_limit,
            shadowtls: None,
        }
    }

    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled && self.endpoint.is_direct()
    }
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_node_endpoint(node, "Shadowsocks")?;
        let prefix = format!("proxies[{}]", node.name);
        if node.tls.as_ref().is_some_and(|t| t.enabled) {
            return Err(ConfigError::new(
                format!("{prefix}.tls"),
                "standalone TLS flag on Shadowsocks is not supported",
            ));
        }
        let OutboundSettings::Shadowsocks {
            cipher,
            password,
            plugin,
            ..
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected Shadowsocks outbound settings",
            ));
        };
        let shadowtls = ShadowTls::from_plugin(node, roots)?;
        if plugin.is_some() && shadowtls.is_none() {
            return Err(ConfigError::new(
                format!("{prefix}.plugin"),
                "Shadowsocks external plugins are not supported in native dataplane",
            ));
        }
        if password.is_empty() {
            return Err(ConfigError::new(
                format!("{prefix}.password"),
                "Shadowsocks password must not be empty",
            ));
        }
        let Some(parsed_cipher) = ShadowsocksCipher::parse(cipher) else {
            return Err(ConfigError::new(
                format!("{prefix}.cipher"),
                "unsupported Shadowsocks cipher (expected aes-128-gcm, aes-256-gcm, or chacha20-ietf-poly1305)",
            ));
        };
        let master_key = evp_bytes_to_key(password.as_bytes(), parsed_cipher.key_len());
        Ok(Self {
            endpoint,
            cipher: parsed_cipher,
            master_key: Arc::from(master_key),
            udp_enabled: node.udp,
            udp_payload_limit: SS_MAX_UDP_PAYLOAD,
            shadowtls,
        })
    }

    pub(crate) async fn connect_over_stream(
        &self,
        mut stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let addr_wire = encode_socks5_target(target)?;
        if let Some(shadowtls) = &self.shadowtls {
            stream = shadowtls.wrap(stream).await?;
        }

        let rng = SystemRandom::new();
        let salt_len = self.cipher.salt_len();
        let mut client_salt = vec![0u8; salt_len];
        rng.fill(&mut client_salt).map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;

        let write_key = derive_aead_key(self.cipher, &self.master_key, &client_salt);
        let mut write_nonce = [0u8; 12];
        let mut init_frame =
            Vec::with_capacity(salt_len + 2 + SS_TAG_LEN + addr_wire.len() + SS_TAG_LEN);
        init_frame.extend_from_slice(&client_salt);
        seal_ss_chunk(&write_key, &mut write_nonce, &addr_wire, &mut init_frame)?;
        stream
            .write_all(&init_frame)
            .await
            .map_err(|_| DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::GeneralFailure,
            })?;
        stream.flush().await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;

        let (net_reader, mut net_writer) = tokio::io::split(stream);
        let (app_stream, tunnel_side) = tokio::io::duplex(32 * 1024);
        let (mut app_reader, mut app_writer) = tokio::io::split(tunnel_side);

        tokio::spawn(async move {
            let mut plain = vec![0u8; SS_MAX_PAYLOAD];
            let mut frame = Vec::with_capacity(2 + SS_TAG_LEN + SS_MAX_PAYLOAD + SS_TAG_LEN);
            loop {
                let Ok(n) = app_reader.read(&mut plain).await else {
                    break;
                };
                if n == 0 {
                    let _ = net_writer.shutdown().await;
                    break;
                }
                frame.clear();
                if seal_ss_chunk(&write_key, &mut write_nonce, &plain[..n], &mut frame).is_err() {
                    break;
                }
                if net_writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });

        let cipher = self.cipher;
        let master_key = Arc::clone(&self.master_key);
        tokio::spawn(async move {
            let mut net_reader = net_reader;
            let mut server_salt = vec![0u8; salt_len];
            if net_reader.read_exact(&mut server_salt).await.is_err() {
                return;
            }
            if server_salt == client_salt {
                return;
            }
            let read_key = derive_aead_key(cipher, &master_key, &server_salt);
            let mut read_nonce = [0u8; 12];
            while let Ok(Some(plain_chunk)) =
                open_ss_chunk(&mut net_reader, &read_key, &mut read_nonce).await
            {
                if app_writer.write_all(&plain_chunk).await.is_err() {
                    return;
                }
            }
            let _ = app_writer.shutdown().await;
        });

        Ok(Box::new(app_stream))
    }

    pub(crate) async fn exchange_udp(
        &self,
        server: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialFailure> {
        self.exchange_udp_impl(server, protector, target, payload, false)
            .await
    }

    pub(crate) async fn exchange_udp_verified(
        &self,
        server: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialFailure> {
        self.exchange_udp_impl(server, protector, target, payload, true)
            .await
    }

    pub(crate) async fn open_udp_session(
        &self,
        server: SocketAddr,
        protector: Option<&SocketProtector>,
        target: SocketAddr,
    ) -> Result<ShadowsocksUdpSession, DialFailure> {
        if !self.supports_udp() {
            return Err(Self::udp_unsupported());
        }
        let target_wire = encode_socks5_target(TargetAddr {
            host: TargetHost::Ip(target.ip()),
            port: target.port(),
        })?;
        Ok(ShadowsocksUdpSession {
            socket: Self::connect_udp_socket(server, protector).await?,
            upstream: self.clone(),
            target_wire,
            salts: parking_lot::Mutex::new(ShadowsocksUdpSalts::default()),
        })
    }

    async fn exchange_udp_impl(
        &self,
        server: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
        payload: &[u8],
        verify_target: bool,
    ) -> Result<Vec<u8>, DialFailure> {
        if !self.supports_udp() {
            return Err(Self::udp_unsupported());
        }
        let addr_wire = encode_socks5_target(target)?;
        let packet = self.encode_udp_packet(&addr_wire, payload)?;
        let sock = Self::connect_udp_socket(server, protector).await?;
        sock.send(&packet).await.map_err(ss_udp_io_failure)?;

        let mut recv_buf = vec![0; UDP_BUFFER_LEN];
        let n = sock.recv(&mut recv_buf).await.map_err(ss_udp_io_failure)?;
        let salt_len = self.cipher.salt_len();
        if n >= salt_len && recv_buf[..salt_len] == packet[..salt_len] {
            return Err(DialFailure::protocol());
        }
        let expected = verify_target.then_some(addr_wire.as_slice());
        Ok(self
            .decode_udp_packet(&mut recv_buf[..n], expected)?
            .to_vec())
    }

    fn udp_unsupported() -> DialFailure {
        DialFailure {
            reply: Reply::CommandNotSupported,
            kind: FailureKind::ProtocolError,
        }
    }

    async fn connect_udp_socket(
        server: SocketAddr,
        protector: Option<&SocketProtector>,
    ) -> Result<UdpSocket, DialFailure> {
        let sock =
            bind_protected_udp(bind_udp_matching(server), protector).map_err(ss_udp_io_failure)?;
        sock.connect(server).await.map_err(ss_udp_io_failure)?;
        Ok(sock)
    }

    fn encode_udp_packet(&self, addr_wire: &[u8], payload: &[u8]) -> Result<Vec<u8>, DialFailure> {
        if payload.len() > self.udp_payload_limit {
            return Err(Self::udp_unsupported());
        }
        let salt_len = self.cipher.salt_len();
        let mut client_salt = [0u8; 32];
        let client_salt = &mut client_salt[..salt_len];
        SystemRandom::new()
            .fill(client_salt)
            .map_err(|_| DialFailure::general())?;
        let write_key = derive_aead_key(self.cipher, &self.master_key, client_salt);
        let mut body = Vec::with_capacity(addr_wire.len() + payload.len() + SS_TAG_LEN);
        body.extend_from_slice(addr_wire);
        body.extend_from_slice(payload);
        write_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key([0u8; 12]),
                Aad::empty(),
                &mut body,
            )
            .map_err(|_| DialFailure::protocol())?;
        let mut packet = Vec::with_capacity(salt_len + body.len());
        packet.extend_from_slice(client_salt);
        packet.extend_from_slice(&body);
        Ok(packet)
    }

    fn decode_udp_packet<'a>(
        &self,
        packet: &'a mut [u8],
        expected_target: Option<&[u8]>,
    ) -> Result<&'a [u8], DialFailure> {
        let salt_len = self.cipher.salt_len();
        if packet.len() < salt_len + SS_TAG_LEN + 7 {
            return Err(DialFailure::protocol());
        }
        let (salt, body) = packet.split_at_mut(salt_len);
        let read_key = derive_aead_key(self.cipher, &self.master_key, salt);
        let plain = read_key
            .open_in_place(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), body)
            .map_err(|_| DialFailure::protocol())?;
        let consumed = udp_reply_payload_offset(plain, expected_target)?;
        Ok(&plain[consumed..])
    }
}

fn ss_udp_io_failure(error: io::Error) -> DialFailure {
    let reply = map_connect_error(error);
    DialFailure {
        reply,
        kind: FailureKind::from_reply(reply, false),
    }
}

pub(crate) struct ShadowsocksUdpSession {
    socket: UdpSocket,
    upstream: ShadowsocksUpstream,
    target_wire: Vec<u8>,
    salts: parking_lot::Mutex<ShadowsocksUdpSalts>,
}

impl ShadowsocksUdpSession {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        let packet = self
            .upstream
            .encode_udp_packet(&self.target_wire, payload)?;
        let salt = self
            .packet_salt(&packet)
            .ok_or_else(DialFailure::protocol)?;
        {
            let mut salts = self.salts.lock();
            // Reserve before sending so a reflected packet cannot race the receive task.
            if salts.received.contains(&salt) || !salts.sent.insert(salt) {
                return Err(DialFailure::protocol());
            }
        }
        let sent = self.socket.send(&packet).await.map_err(ss_udp_io_failure)?;
        if sent != packet.len() {
            return Err(DialFailure::protocol());
        }
        Ok(())
    }

    pub(crate) async fn recv<'a>(
        &self,
        buf: &'a mut [u8],
    ) -> Result<Option<&'a [u8]>, DialFailure> {
        let n = self.socket.recv(buf).await.map_err(ss_udp_io_failure)?;
        let packet = &mut buf[..n];
        let Some(salt) = self.packet_salt(packet) else {
            return Ok(None);
        };
        let Ok(payload) = self
            .upstream
            .decode_udp_packet(packet, Some(&self.target_wire))
        else {
            return Ok(None);
        };
        // Only authenticated replies for this peer enter the receive window.
        let mut salts = self.salts.lock();
        Ok((!salts.sent.contains(&salt) && salts.received.insert(salt)).then_some(payload))
    }

    fn packet_salt(&self, packet: &[u8]) -> Option<[u8; 32]> {
        let salt_len = self.upstream.cipher.salt_len();
        let mut salt = [0; 32];
        salt[..salt_len].copy_from_slice(packet.get(..salt_len)?);
        Some(salt)
    }
}

#[derive(Default)]
struct ShadowsocksUdpSalts {
    sent: RecentSalts,
    received: RecentSalts,
}

#[derive(Default)]
struct RecentSalts {
    order: VecDeque<[u8; 32]>,
    seen: HashSet<[u8; 32]>,
}

impl RecentSalts {
    fn contains(&self, salt: &[u8; 32]) -> bool {
        self.seen.contains(salt)
    }

    fn insert(&mut self, salt: [u8; 32]) -> bool {
        if self.contains(&salt) {
            return false;
        }
        if self.order.len() == SS_UDP_SALT_WINDOW {
            let oldest = self.order.pop_front().expect("full salt window");
            self.seen.remove(&oldest);
        }
        self.order.push_back(salt);
        self.seen.insert(salt);
        true
    }
}

pub(crate) fn bind_udp_matching(remote: SocketAddr) -> SocketAddr {
    match (remote.ip(), remote.ip().is_loopback()) {
        (IpAddr::V4(_), true) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        (IpAddr::V4(_), false) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        (IpAddr::V6(_), true) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        (IpAddr::V6(_), false) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

#[derive(Clone)]
enum VlessTls {
    Standard(CompiledTls),
    Reality(RealityTls),
}

#[derive(Clone)]
struct VlessDownload {
    endpoint: UpstreamEndpoint,
    tls: VlessTls,
    request: XhttpConfig,
}

#[derive(Clone)]
pub struct VlessUpstream {
    endpoint: UpstreamEndpoint,
    uuid_bytes: [u8; 16],
    tls: Option<VlessTls>,
    vision: bool,
    transport: CompiledStreamTransport,
    download: Option<Box<VlessDownload>>,
    udp_enabled: bool,
    packet_encoding: VlessPacketEncoding,
}

impl VlessUpstream {
    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn download_endpoint(&self) -> Option<&UpstreamEndpoint> {
        self.download.as_ref().map(|download| &download.endpoint)
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_node_endpoint(node, "VLESS")?;
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::Vless {
            uuid,
            flow,
            packet_encoding,
            transport,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected VLESS outbound settings",
            ));
        };
        let vision = match flow.as_deref() {
            None | Some("") => false,
            Some(vision::FLOW) => true,
            Some(_) => {
                return Err(ConfigError::new(
                    format!("{prefix}.flow"),
                    "unsupported VLESS flow",
                ));
            }
        };
        let parsed_uuid = Uuid::parse_str(uuid)
            .map_err(|_| ConfigError::new(format!("{prefix}.uuid"), "invalid VLESS UUID"))?;
        let host = endpoint.host();
        let tls_opts = node.tls.as_ref().filter(|opts| opts.enabled);
        if vision && (tls_opts.is_none() || !matches!(transport, TransportOpts::Tcp)) {
            return Err(ConfigError::new(
                format!("{prefix}.flow"),
                "VLESS Vision requires TLS and TCP transport",
            ));
        }
        if vision && node.udp && !matches!(packet_encoding, VlessPacketEncoding::Xudp) {
            return Err(ConfigError::new(
                format!("{prefix}.packet-encoding"),
                "VLESS Vision UDP requires XUDP packet encoding",
            ));
        }
        if node.tls.as_ref().is_some_and(|opts| opts.reality.is_some())
            && (tls_opts.is_none()
                || !matches!(transport, TransportOpts::Tcp | TransportOpts::Xhttp { .. }))
        {
            return Err(ConfigError::new(
                format!("{prefix}.tls.reality"),
                "VLESS REALITY requires TLS enabled and TCP or XHTTP transport",
            ));
        }
        let compiled_transport =
            CompiledStreamTransport::from_opts(&node.name, &host, node.port, tls_opts, transport)?;
        let tls = tls_opts
            .map(|opts| {
                if opts.reality.is_some() {
                    return RealityTls::from_opts(
                        &node.name,
                        opts,
                        compiled_transport.required_alpn(),
                    )
                    .map(VlessTls::Reality);
                }
                CompiledTls::compile(
                    &node.name,
                    &host,
                    opts,
                    roots,
                    compiled_transport.required_alpn(),
                    vision,
                )
                .map(VlessTls::Standard)
            })
            .transpose()?;
        let download = match transport {
            TransportOpts::Xhttp {
                host,
                path,
                download: Some(overrides),
                ..
            } => {
                let field = format!("{prefix}.xhttp-opts.download-settings");
                let server = overrides.server.as_deref().unwrap_or(&node.server);
                let endpoint = parse_outbound_endpoint(
                    server,
                    overrides.port.unwrap_or(node.port),
                    node.dialer_proxy.as_deref(),
                    &field,
                    "VLESS",
                )?;
                let mut options = tls_opts
                    .cloned()
                    .ok_or_else(|| ConfigError::new(&field, "XHTTP download requires TLS"))?;
                if overrides.tls == Some(false) {
                    return Err(ConfigError::new(
                        format!("{field}.tls"),
                        "XHTTP download requires TLS",
                    ));
                }
                if let Some(name) = &overrides.sni {
                    options.sni = (!name.is_empty()).then(|| name.clone());
                }
                if let Some(alpn) = &overrides.alpn {
                    options.alpn.clone_from(alpn);
                }
                if let Some(skip) = overrides.skip_cert_verify {
                    options.skip_cert_verify = skip;
                }
                if let Some(reality) = &overrides.reality {
                    options.reality = Some(reality.clone());
                }
                let endpoint_host = endpoint.host();
                let tls = if options.reality.is_some() {
                    RealityTls::from_opts(&node.name, &options, Some(b"h2")).map(VlessTls::Reality)
                } else {
                    CompiledTls::from_opts_with_alpn(
                        &node.name,
                        &endpoint_host,
                        &options,
                        roots,
                        Some(b"h2"),
                    )
                    .map(VlessTls::Standard)
                }
                .map_err(|err| {
                    let suffix = err.path.strip_prefix(prefix.as_str()).unwrap_or("");
                    let suffix = suffix.strip_prefix(".tls").unwrap_or(suffix);
                    ConfigError::new(format!("{field}{suffix}"), err.reason)
                })?;
                let default_host = match &endpoint_host {
                    EndpointHost::Ip(ip) if ip.is_ipv6() => format!("[{ip}]"),
                    EndpointHost::Ip(ip) => ip.to_string(),
                    EndpointHost::Domain(domain) => domain.clone(),
                };
                let authority = overrides
                    .host
                    .as_deref()
                    .or(host.as_deref())
                    .filter(|host| !host.is_empty())
                    .or(options.sni.as_deref().filter(|name| !name.is_empty()))
                    .unwrap_or(&default_host);
                let request = XhttpConfig::new_download(
                    &node.name,
                    authority,
                    overrides.path.as_deref().unwrap_or(path),
                    &overrides.headers,
                )?;
                Some(Box::new(VlessDownload {
                    endpoint,
                    tls,
                    request,
                }))
            }
            _ => None,
        };
        Ok(Self {
            endpoint,
            uuid_bytes: parsed_uuid.into_bytes(),
            tls,
            vision,
            transport: compiled_transport,
            download,
            udp_enabled: node.udp,
            packet_encoding: *packet_encoding,
        })
    }

    pub(crate) async fn connect_over_stream(
        &self,
        stream: BoxStream,
        download_stream: Option<BoxStream>,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let target_wire = encode_vless_target(target)?;
        self.open_request(stream, download_stream, VLESS_CMD_TCP, &target_wire)
            .await
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) fn supports_udp_port(&self, port: u16) -> bool {
        self.supports_udp() && (!self.vision || port != 443)
    }

    pub(crate) async fn open_udp_over_stream(
        &self,
        stream: BoxStream,
        download_stream: Option<BoxStream>,
        target: TargetAddr<'_>,
    ) -> Result<VlessUdp, DialFailure> {
        if !self.supports_udp_port(target.port) {
            return Err(DialFailure::protocol());
        }
        let (command, destination, framing) = match self.packet_encoding {
            VlessPacketEncoding::Fixed => (
                VLESS_CMD_UDP,
                encode_vless_target(target)?,
                UdpFraming::Fixed,
            ),
            VlessPacketEncoding::Xudp => (
                VLESS_CMD_MUX,
                Vec::new(),
                UdpFraming::Xudp(encode_vless_target(target)?),
            ),
            VlessPacketEncoding::PacketAddr => {
                let prefix = packet_addr_prefix(target)?;
                const PACKET_ADDR_HOST: &[u8] = b"sp.packet-addr.v2fly.arpa";
                let mut destination = vec![0, 0, VLESS_ATYP_DOMAIN, PACKET_ADDR_HOST.len() as u8];
                destination.extend_from_slice(PACKET_ADDR_HOST);
                (VLESS_CMD_UDP, destination, UdpFraming::PacketAddr(prefix))
            }
        };
        let stream = self
            .open_request(stream, download_stream, command, &destination)
            .await?;
        Ok(VlessUdp::new(stream, framing))
    }

    async fn open_request(
        &self,
        stream: BoxStream,
        download_stream: Option<BoxStream>,
        command: u8,
        target_wire: &[u8],
    ) -> Result<BoxStream, DialFailure> {
        let mut header = Vec::with_capacity(1 + 16 + 1 + 1 + target_wire.len());
        header.push(VLESS_VERSION);
        header.extend_from_slice(&self.uuid_bytes);
        if self.vision {
            let allow_raw = match command {
                VLESS_CMD_TCP => true,
                VLESS_CMD_MUX => false,
                _ => return Err(DialFailure::protocol()),
            };
            vision::append_addon(&mut header);
            header.push(command);
            header.extend_from_slice(target_wire);
            vision::append_initial(&mut header, &self.uuid_bytes)
                .map_err(|_| DialFailure::general())?;
            let io = RecordIo::new(stream);
            let mut tls = match &self.tls {
                Some(VlessTls::Standard(tls)) => VisionTls::Standard(tls.connect_io(io).await?),
                Some(VlessTls::Reality(tls)) => VisionTls::Reality(tls.connect_io(io).await?),
                None => return Err(DialFailure::protocol()),
            };
            tls.write_all(&header)
                .await
                .map_err(|_| DialFailure::general())?;
            tls.flush().await.map_err(|_| DialFailure::general())?;
            return Ok(Box::new(VisionStream::new(
                VlessStream::new(tls),
                self.uuid_bytes,
                allow_raw,
            )));
        }
        let stream = match &self.tls {
            Some(VlessTls::Standard(tls)) => tls.wrap_stream(stream).await?,
            Some(VlessTls::Reality(tls)) => tls.wrap_stream(stream).await?,
            None => stream,
        };
        let mut stream = match (&self.download, download_stream) {
            (Some(download), Some(download_stream)) => {
                let stream_down = match &download.tls {
                    VlessTls::Standard(tls) => tls.wrap_stream(download_stream).await?,
                    VlessTls::Reality(tls) => tls.wrap_stream(download_stream).await?,
                };
                let CompiledStreamTransport::Xhttp(config) = &self.transport else {
                    return Err(DialFailure::protocol());
                };
                config
                    .wrap_split(stream, Some((&download.request, stream_down)))
                    .await?
            }
            (None, None) => self.transport.wrap_stream(stream).await?,
            _ => return Err(DialFailure::protocol()),
        };

        header.push(0x00); // Addons protobuf length = 0
        header.push(command);
        header.extend_from_slice(target_wire);
        stream.write_all(&header).await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        stream.flush().await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        Ok(Box::new(VlessStream::new(stream)))
    }
}

enum VlessReadState {
    Header { buf: [u8; 2], filled: usize },
    Addons { remaining: usize },
    Payload,
}

pub(crate) struct VlessStream<S> {
    state: VlessReadState,
    inner: S,
}

impl<S> VlessStream<S> {
    pub(crate) fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn new(inner: S) -> Self {
        Self {
            state: VlessReadState::Header {
                buf: [0u8; 2],
                filled: 0,
            },
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.state {
                VlessReadState::Header {
                    buf: ref mut hdr,
                    ref mut filled,
                } => {
                    while *filled < 2 {
                        let mut rb = ReadBuf::new(&mut hdr[*filled..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF before VLESS response header",
                            )));
                        }
                        *filled += n;
                    }
                    if hdr[0] != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid VLESS response version",
                        )));
                    }
                    let addons_len = usize::from(hdr[1]);
                    this.state = if addons_len == 0 {
                        VlessReadState::Payload
                    } else {
                        VlessReadState::Addons {
                            remaining: addons_len,
                        }
                    };
                }
                VlessReadState::Addons { ref mut remaining } => {
                    let mut discard = [0u8; 256];
                    while *remaining > 0 {
                        let step = (*remaining).min(discard.len());
                        let mut rb = ReadBuf::new(&mut discard[..step]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF inside VLESS response addons",
                            )));
                        }
                        *remaining -= n;
                    }
                    this.state = VlessReadState::Payload;
                }
                VlessReadState::Payload => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn encode_vless_target(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        });
    }
    let mut out = Vec::with_capacity(260);
    out.extend_from_slice(&target.port.to_be_bytes());
    match target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => {
            out.push(VLESS_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(name) => {
            let len = u8::try_from(name.len()).map_err(|_| DialFailure {
                reply: Reply::AddressTypeNotSupported,
                kind: FailureKind::ProtocolError,
            })?;
            if len == 0 || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(DialFailure {
                    reply: Reply::AddressTypeNotSupported,
                    kind: FailureKind::ProtocolError,
                });
            }
            out.push(VLESS_ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(name.as_bytes());
        }
        TargetHost::Ip(IpAddr::V6(ip)) => {
            out.push(VLESS_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(out)
}
pub(crate) fn encode_socks5_target(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        });
    }
    let mut out = Vec::with_capacity(260);
    match target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Ip(IpAddr::V6(ip)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(name) => {
            let len = u8::try_from(name.len()).map_err(|_| DialFailure {
                reply: Reply::AddressTypeNotSupported,
                kind: FailureKind::ProtocolError,
            })?;
            if len == 0 || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(DialFailure {
                    reply: Reply::AddressTypeNotSupported,
                    kind: FailureKind::ProtocolError,
                });
            }
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

#[doc(hidden)]
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(p) = &prev {
            hasher.update(p);
        }
        hasher.update(password);
        let block: [u8; 16] = hasher.finalize().into();
        key.extend_from_slice(&block);
        prev = Some(block);
    }
    key.truncate(key_len);
    key
}

struct HkdfOutLen(usize);
impl KeyType for HkdfOutLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) fn derive_aead_key(
    cipher: ShadowsocksCipher,
    master_key: &[u8],
    salt: &[u8],
) -> LessSafeKey {
    let len = cipher.key_len();
    let hkdf_salt = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hkdf_salt.extract(master_key);
    let okm = prk
        .expand(&[b"ss-subkey"], HkdfOutLen(len))
        .expect("valid Shadowsocks HKDF length");
    let mut subkey = [0u8; 32];
    okm.fill(&mut subkey[..len])
        .expect("fill Shadowsocks subkey");
    let unbound =
        UnboundKey::new(cipher.algorithm(), &subkey[..len]).expect("valid AEAD key length");
    LessSafeKey::new(unbound)
}

fn increment_nonce_le(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

pub(crate) fn seal_ss_chunk(
    key: &LessSafeKey,
    nonce: &mut [u8; 12],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DialFailure> {
    if plaintext.is_empty() || plaintext.len() > SS_MAX_PAYLOAD {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        });
    }
    let len_u16 = (plaintext.len() as u16) & 0x3fff;
    let mut len_block = len_u16.to_be_bytes().to_vec();
    let n1 = Nonce::assume_unique_for_key(*nonce);
    increment_nonce_le(nonce);
    key.seal_in_place_append_tag(n1, Aad::empty(), &mut len_block)
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        })?;
    out.extend_from_slice(&len_block);

    let mut payload_block = plaintext.to_vec();
    let n2 = Nonce::assume_unique_for_key(*nonce);
    increment_nonce_le(nonce);
    key.seal_in_place_append_tag(n2, Aad::empty(), &mut payload_block)
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        })?;
    out.extend_from_slice(&payload_block);
    Ok(())
}

pub(crate) async fn open_ss_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    key: &LessSafeKey,
    nonce: &mut [u8; 12],
) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2 + SS_TAG_LEN];
    match reader.read(&mut len_buf[..1]).await? {
        0 => return Ok(None),
        1 => {
            reader.read_exact(&mut len_buf[1..]).await?;
        }
        _ => unreachable!(),
    }
    let n1 = Nonce::assume_unique_for_key(*nonce);
    increment_nonce_le(nonce);
    let len_plain = key
        .open_in_place(n1, Aad::empty(), &mut len_buf)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Shadowsocks length tag mismatch",
            )
        })?;
    let payload_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]) & 0x3fff);
    if payload_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero-length Shadowsocks chunk",
        ));
    }
    let mut payload_buf = vec![0u8; payload_len + SS_TAG_LEN];
    reader.read_exact(&mut payload_buf).await?;
    let n2 = Nonce::assume_unique_for_key(*nonce);
    increment_nonce_le(nonce);
    let plain = key
        .open_in_place(n2, Aad::empty(), &mut payload_buf)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Shadowsocks payload tag mismatch",
            )
        })?;
    let plain_len = plain.len();
    payload_buf.truncate(plain_len);
    Ok(Some(payload_buf))
}

/// Test helper accepting one Shadowsocks AEAD TCP session, decoding its initial
/// target header `(host_string, port)`, and echoing each received chunk prefixed with `tag`.
#[doc(hidden)]
pub async fn accept_shadowsocks_echo_once(
    mut stream: TcpStream,
    cipher: ShadowsocksCipher,
    password: &str,
    tag: &[u8],
) -> io::Result<(String, u16)> {
    let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
    let salt_len = cipher.salt_len();
    let mut client_salt = vec![0u8; salt_len];
    stream.read_exact(&mut client_salt).await?;
    let read_key = derive_aead_key(cipher, &master_key, &client_salt);
    let mut read_nonce = [0u8; 12];

    let first = open_ss_chunk(&mut stream, &read_key, &mut read_nonce)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing SS address chunk"))?;
    let (host, port, consumed) = parse_socks5_target_slice(&first)?;

    let rng = SystemRandom::new();
    let mut server_salt = vec![0u8; salt_len];
    rng.fill(&mut server_salt)
        .map_err(|_| io::Error::other("RNG failure"))?;
    let write_key = derive_aead_key(cipher, &master_key, &server_salt);
    let mut write_nonce = [0u8; 12];
    stream.write_all(&server_salt).await?;

    if consumed < first.len() {
        let mut out = Vec::new();
        let mut body = Vec::from(tag);
        body.extend_from_slice(&first[consumed..]);
        seal_ss_chunk(&write_key, &mut write_nonce, &body, &mut out)
            .map_err(|_| io::Error::other("seal failed"))?;
        stream.write_all(&out).await?;
    }

    while let Some(chunk) = open_ss_chunk(&mut stream, &read_key, &mut read_nonce).await? {
        let mut out = Vec::new();
        let mut body = Vec::with_capacity(tag.len() + chunk.len());
        body.extend_from_slice(tag);
        body.extend_from_slice(&chunk);
        seal_ss_chunk(&write_key, &mut write_nonce, &body, &mut out)
            .map_err(|_| io::Error::other("seal failed"))?;
        stream.write_all(&out).await?;
    }
    let _ = stream.shutdown().await;
    Ok((host, port))
}

pub(crate) fn parse_socks5_target_slice(buf: &[u8]) -> io::Result<(String, u16, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty SS header",
        ));
    };
    match atyp {
        ATYP_IPV4 if buf.len() >= 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((ip.to_string(), port, 7))
        }
        ATYP_IPV6 if buf.len() >= 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((ip.to_string(), port, 19))
        }
        ATYP_DOMAIN if buf.len() >= 2 => {
            let len = usize::from(buf[1]);
            if buf.len() < 2 + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SS domain",
                ));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain"))?
                .to_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((host, port, 4 + len))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SS ATYP",
        )),
    }
}

/// A connected transport pins the relay, and the encapsulated target pins the flow.
/// Legacy exchanges pass no expected target to retain domain-to-address replies.
pub(crate) fn udp_reply_payload_offset(
    frame: &[u8],
    expected_target: Option<&[u8]>,
) -> Result<usize, DialFailure> {
    if let Some(expected) = expected_target {
        let actual = frame
            .get(..expected.len())
            .ok_or_else(DialFailure::protocol)?;
        let matches = if expected.first() == Some(&ATYP_DOMAIN) {
            // Keep the address type, encoded length, and binary port comparisons exact.
            let port_start = expected.len() - 2;
            actual[..2] == expected[..2]
                && actual[2..port_start].eq_ignore_ascii_case(&expected[2..port_start])
                && actual[port_start..] == expected[port_start..]
        } else {
            actual == expected
        };
        return matches
            .then_some(expected.len())
            .ok_or_else(DialFailure::protocol);
    }
    parse_socks5_target_slice(frame)
        .map(|(_, _, consumed)| consumed)
        .map_err(|_| DialFailure::protocol())
}

/// Test helper accepting one VLESS v0 TCP session (over plain TCP or TLS), verifying the 16-byte
/// UUID, returning a response header with `response_addons`, and echoing received chunks prefixed with `tag`.
#[doc(hidden)]
pub async fn accept_vless_echo_once<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    expected_uuid: [u8; 16],
    response_addons: &[u8],
    tag: &[u8],
) -> io::Result<(String, u16)> {
    let ver = stream.read_u8().await?;
    if ver != VLESS_VERSION {
        let _ = stream.shutdown().await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VLESS version",
        ));
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    if uuid != expected_uuid {
        let _ = stream.shutdown().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS UUID mismatch",
        ));
    }
    let addons_len = usize::from(stream.read_u8().await?);
    if addons_len > 0 {
        let mut discard = vec![0u8; addons_len];
        stream.read_exact(&mut discard).await?;
    }
    let cmd = stream.read_u8().await?;
    if cmd != VLESS_CMD_TCP {
        let _ = stream.shutdown().await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VLESS command",
        ));
    }
    let port = stream.read_u16().await?;
    let atyp = stream.read_u8().await?;
    let host = match atyp {
        VLESS_ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        VLESS_ATYP_DOMAIN => {
            let len = usize::from(stream.read_u8().await?);
            let mut b = vec![0u8; len];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid VLESS domain"))?
        }
        VLESS_ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = stream.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported VLESS ATYP",
            ));
        }
    };

    let resp_addons_len = u8::try_from(response_addons.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "response_addons too long"))?;
    let mut resp_hdr = Vec::with_capacity(2 + response_addons.len());
    resp_hdr.push(VLESS_VERSION);
    resp_hdr.push(resp_addons_len);
    resp_hdr.extend_from_slice(response_addons);
    stream.write_all(&resp_hdr).await?;
    stream.flush().await?;

    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut out = Vec::with_capacity(tag.len() + n);
        out.extend_from_slice(tag);
        out.extend_from_slice(&buf[..n]);
        stream.write_all(&out).await?;
        stream.flush().await?;
    }
    let _ = stream.shutdown().await;
    Ok((host, port))
}

/// Test helper accepting one Shadowsocks AEAD UDP datagram on `sock`, verifying AEAD integrity,
/// decoding `(target_host, target_port)`, and sending back an AEAD-sealed UDP reply prefixed with `tag`.
#[doc(hidden)]
pub async fn accept_shadowsocks_udp_echo_once(
    sock: &UdpSocket,
    cipher: ShadowsocksCipher,
    password: &str,
    tag: &[u8],
) -> io::Result<(String, u16)> {
    let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
    let salt_len = cipher.salt_len();
    let mut buf = vec![0u8; 65_535];
    let (n, peer) = sock.recv_from(&mut buf).await?;
    if n < salt_len + SS_TAG_LEN + 7 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated SS UDP packet",
        ));
    }
    let client_salt = buf[..salt_len].to_vec();
    let read_key = derive_aead_key(cipher, &master_key, &client_salt);
    let plain = read_key
        .open_in_place(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut buf[salt_len..n],
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP AEAD tag mismatch"))?;
    let (host, port, consumed) = parse_socks5_target_slice(plain)?;
    let addr_hdr = plain[..consumed].to_vec();
    let req_payload = plain[consumed..].to_vec();

    let rng = SystemRandom::new();
    let mut server_salt = vec![0u8; salt_len];
    rng.fill(&mut server_salt)
        .map_err(|_| io::Error::other("RNG failure"))?;
    let write_key = derive_aead_key(cipher, &master_key, &server_salt);
    let mut reply_body =
        Vec::with_capacity(addr_hdr.len() + tag.len() + req_payload.len() + SS_TAG_LEN);
    reply_body.extend_from_slice(&addr_hdr);
    reply_body.extend_from_slice(tag);
    reply_body.extend_from_slice(&req_payload);
    write_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut reply_body,
        )
        .map_err(|_| io::Error::other("SS UDP seal failed"))?;
    let mut wire = Vec::with_capacity(salt_len + reply_body.len());
    wire.extend_from_slice(&server_salt);
    wire.extend_from_slice(&reply_body);
    sock.send_to(&wire, peer).await?;
    Ok((host, port))
}

#[cfg(test)]
mod shadowsocks_udp_tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn persistent_session_pins_target_and_rejects_invalid_replies() {
        timeout(Duration::from_secs(3), async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let cipher = ShadowsocksCipher::Aes128Gcm;
            let relay_addr = relay.local_addr().unwrap();
            let upstream = ShadowsocksUpstream {
                endpoint: UpstreamEndpoint::Direct(relay_addr),
                cipher,
                master_key: Arc::from(evp_bytes_to_key(b"test-password", cipher.key_len())),
                udp_enabled: true,
                udp_payload_limit: SS_MAX_UDP_PAYLOAD,
                shadowtls: None,
            };
            let target = "192.0.2.1:51820".parse().unwrap();
            let session = upstream
                .open_udp_session(relay_addr, None, target)
                .await
                .unwrap();
            let mut buf = vec![0; UDP_BUFFER_LEN];
            let mut source = None;
            let mut previous_salt = None;

            for payload in [b"first".as_slice(), b"second".as_slice()] {
                session.send(payload).await.unwrap();
                let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
                assert_eq!(*source.get_or_insert(peer), peer);
                let salt = session.packet_salt(&buf[..n]).unwrap();
                assert_ne!(previous_salt.replace(salt), Some(salt));
                let mut decoded = buf[..n].to_vec();
                assert_eq!(
                    upstream
                        .decode_udp_packet(&mut decoded, Some(&session.target_wire))
                        .unwrap(),
                    payload,
                );

                // Returning a valid client packet still fails the reflection check.
                relay.send_to(&buf[..n], peer).await.unwrap();
                assert!(session.recv(&mut buf).await.unwrap().is_none());
            }
            let peer = source.unwrap();
            let mut wrong_target = session.target_wire.clone();
            *wrong_target.last_mut().unwrap() ^= 1;
            let wrong = upstream
                .encode_udp_packet(&wrong_target, b"wrong port")
                .unwrap();
            relay.send_to(&wrong, peer).await.unwrap();
            assert!(session.recv(&mut buf).await.unwrap().is_none());

            let reply = upstream
                .encode_udp_packet(&session.target_wire, b"reply")
                .unwrap();
            let mut tampered = reply.clone();
            *tampered.last_mut().unwrap() ^= 1;
            relay.send_to(&tampered, peer).await.unwrap();
            assert!(session.recv(&mut buf).await.unwrap().is_none());

            // The rejected ciphertext did not reserve the valid reply's salt.
            relay.send_to(&reply, peer).await.unwrap();
            assert_eq!(
                session.recv(&mut buf).await.unwrap(),
                Some(b"reply".as_slice()),
            );
            relay.send_to(&reply, peer).await.unwrap();
            assert!(session.recv(&mut buf).await.unwrap().is_none());
        })
        .await
        .expect("local UDP exchange timed out");
    }

    #[test]
    fn recent_salts_evict_oldest_and_keep_the_window_bounded() {
        let mut window = RecentSalts::default();
        let salt = |n: usize| {
            let mut salt = [0; 32];
            let bytes = n.to_le_bytes();
            salt[..bytes.len()].copy_from_slice(&bytes);
            salt
        };
        for n in 0..=SS_UDP_SALT_WINDOW {
            assert!(window.insert(salt(n)));
        }
        assert_eq!(window.order.len(), SS_UDP_SALT_WINDOW);
        assert_eq!(window.seen.len(), SS_UDP_SALT_WINDOW);
        assert!(!window.contains(&salt(0)));
        assert!(!window.insert(salt(1)));
        assert!(!window.insert(salt(SS_UDP_SALT_WINDOW)));
    }
}
