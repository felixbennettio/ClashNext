//! Native outbound connectors for HTTP/HTTPS CONNECT, Trojan, and Shadowsocks AEAD.

use crate::{
    map_connect_error,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    telemetry::FailureKind,
    Reply,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cn_ir::model::{OutboundNode, OutboundSettings, TlsOpts, TransportOpts};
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
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

pub(crate) trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub(crate) type BoxStream = Box<dyn AsyncStream>;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const SS_TAG_LEN: usize = 16;
const SS_MAX_PAYLOAD: usize = 0x3fff;

pub(crate) fn parse_numeric_node_endpoint(
    node: &OutboundNode,
    proto_label: &'static str,
) -> Result<SocketAddr, ConfigError> {
    let prefix = format!("proxies[{}]", node.name);
    if node.dialer_proxy.is_some() {
        return Err(ConfigError::new(
            format!("{prefix}.dialer-proxy"),
            "dialer-proxy chaining is not supported yet",
        ));
    }
    if node.tfo || node.mptcp || node.interface_name.is_some() || node.routing_mark.is_some() {
        return Err(ConfigError::new(
            prefix,
            "custom socket options on outbound nodes are not supported yet",
        ));
    }
    let ip: IpAddr = node.server.parse().map_err(|_| {
        ConfigError::new(
            format!("{prefix}.server"),
            match proto_label {
                "SOCKS5" => "SOCKS5 upstream server must be a numeric IP address",
                _ => "outbound server must be a numeric IP address",
            },
        )
    })?;
    if node.port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(ConfigError::new(
            format!("{prefix}.server"),
            "invalid outbound endpoint",
        ));
    }
    Ok(SocketAddr::new(ip, node.port))
}

#[derive(Clone)]
pub(crate) struct CompiledTls {
    server_name: ServerName<'static>,
    connector: TlsConnector,
}

impl CompiledTls {
    pub(crate) fn from_opts(
        node_name: &str,
        ip: IpAddr,
        tls: &TlsOpts,
        roots: &RootCertStore,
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
            None => ServerName::IpAddress(ip.into()),
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ConfigError::new(&prefix, "invalid TLS protocol configuration"))?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        if !tls.alpn.is_empty() {
            client_cfg.alpn_protocols = tls.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        }
        Ok(Self {
            server_name,
            connector: TlsConnector::from(Arc::new(client_cfg)),
        })
    }

    async fn wrap(&self, tcp: TcpStream) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DialFailure> {
        self.connector
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|_| DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            })
    }
}

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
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
    endpoint: SocketAddr,
    auth_header: Option<String>,
    tls: Option<CompiledTls>,
}

impl HttpConnectUpstream {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_numeric_node_endpoint(node, "HTTP")?;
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
                    return Err(ConfigError::new(
                        prefix,
                        "invalid HTTP proxy credentials",
                    ));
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
                endpoint.ip(),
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

    pub(crate) async fn connect(
        &self,
        target: TargetAddr<'_>,
    ) -> Result<(BoxStream, Option<SocketAddr>), DialFailure> {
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

        let tcp = TcpStream::connect(self.endpoint).await.map_err(|err| {
            let reply = map_connect_error(err);
            DialFailure {
                reply,
                kind: FailureKind::from_reply(reply, false),
            }
        })?;
        let local_addr = tcp.local_addr().ok();

        let stream: BoxStream = match &self.tls {
            Some(tls) => Box::new(tls.wrap(tcp).await?),
            None => Box::new(tcp),
        };
        let stream = negotiate_http_connect(stream, &authority, self.auth_header.as_deref()).await?;
        Ok((stream, local_addr))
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
    endpoint: SocketAddr,
    credential_hex: [u8; 56],
    tls: CompiledTls,
}

impl TrojanUpstream {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let endpoint = parse_numeric_node_endpoint(node, "Trojan")?;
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
        if !matches!(transport, TransportOpts::Tcp) {
            return Err(ConfigError::new(
                format!("{prefix}.network"),
                "non-TCP Trojan transport is not supported yet",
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
        let tls = CompiledTls::from_opts(&node.name, endpoint.ip(), tls_opts, roots)?;
        let digest = Sha224::digest(password.as_bytes());
        let encoded = hex::encode(digest);
        let mut credential_hex = [0u8; 56];
        credential_hex.copy_from_slice(encoded.as_bytes());
        Ok(Self {
            endpoint,
            credential_hex,
            tls,
        })
    }

    pub(crate) async fn connect(
        &self,
        target: TargetAddr<'_>,
    ) -> Result<(BoxStream, Option<SocketAddr>), DialFailure> {
        let addr_wire = encode_socks5_target(target)?;
        let tcp = TcpStream::connect(self.endpoint).await.map_err(|err| {
            let reply = map_connect_error(err);
            DialFailure {
                reply,
                kind: FailureKind::from_reply(reply, false),
            }
        })?;
        let local_addr = tcp.local_addr().ok();
        let mut tls = self.tls.wrap(tcp).await?;

        let mut header = Vec::with_capacity(56 + 2 + 1 + addr_wire.len() + 2);
        header.extend_from_slice(&self.credential_hex);
        header.extend_from_slice(b"\r\n");
        header.push(0x01); // CONNECT
        header.extend_from_slice(&addr_wire);
        header.extend_from_slice(b"\r\n");

        tls.write_all(&header).await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        tls.flush().await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;
        Ok((Box::new(tls), local_addr))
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
    endpoint: SocketAddr,
    cipher: ShadowsocksCipher,
    master_key: Arc<[u8]>,
}

impl ShadowsocksUpstream {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub(crate) fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let endpoint = parse_numeric_node_endpoint(node, "Shadowsocks")?;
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
        if plugin.is_some() {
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
        })
    }

    pub(crate) async fn connect(
        &self,
        target: TargetAddr<'_>,
    ) -> Result<(BoxStream, Option<SocketAddr>), DialFailure> {
        let addr_wire = encode_socks5_target(target)?;
        let mut tcp = TcpStream::connect(self.endpoint).await.map_err(|err| {
            let reply = map_connect_error(err);
            DialFailure {
                reply,
                kind: FailureKind::from_reply(reply, false),
            }
        })?;
        let local_addr = tcp.local_addr().ok();

        let rng = SystemRandom::new();
        let salt_len = self.cipher.salt_len();
        let mut client_salt = vec![0u8; salt_len];
        rng.fill(&mut client_salt).map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;

        let write_key = derive_aead_key(self.cipher, &self.master_key, &client_salt);
        let mut write_nonce = [0u8; 12];
        let mut init_frame = Vec::with_capacity(salt_len + 2 + SS_TAG_LEN + addr_wire.len() + SS_TAG_LEN);
        init_frame.extend_from_slice(&client_salt);
        seal_ss_chunk(&write_key, &mut write_nonce, &addr_wire, &mut init_frame)?;
        tcp.write_all(&init_frame).await.map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        })?;

        let (net_reader, mut net_writer) = tcp.into_split();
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

        Ok((Box::new(app_stream), local_addr))
    }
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
    okm.fill(&mut subkey[..len]).expect("fill Shadowsocks subkey");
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
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks length tag mismatch"))?;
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
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks payload tag mismatch"))?;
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

fn parse_socks5_target_slice(buf: &[u8]) -> io::Result<(String, u16, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty SS header"));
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
