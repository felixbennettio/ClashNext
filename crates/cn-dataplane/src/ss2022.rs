//! Shadowsocks 2022 TCP and UDP outbound.

use crate::{
    bootstrap::{bind_protected_udp, SocketProtector},
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{
        bind_udp_matching, encode_socks5_target, parse_node_endpoint, BoxStream, UpstreamEndpoint,
        UDP_BUFFER_LEN,
    },
    telemetry::FailureKind,
    Reply,
};
use aes::{
    cipher::{BlockDecrypt, KeyInit},
    Aes128, Aes256, Block,
};
use bytes::{BufMut, BytesMut};
use cn_ir::model::{OutboundNode, OutboundSettings};
use ring::rand::{SecureRandom, SystemRandom};
use shadowsocks::{
    config::{ReplayAttackPolicy, ServerAddr, ServerConfig, ServerType},
    context::{Context, SharedContext},
    crypto::{
        v2::udp::{ChaCha20Poly1305Cipher, UdpCipher},
        CipherKind,
    },
    relay::{
        tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
        udprelay::{crypto_io::encrypt_client_payload, options::UdpSocketControlData},
        Address,
    },
};
use std::{
    future::poll_fn,
    io::{self, Cursor},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Range,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{ready, Context as TaskContext, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::Mutex,
};

const MAX_IDENTITY_KEYS: usize = 16;
const MAX_TCP_PADDING: usize = 900;
const MAX_RESPONSE_HEADER: usize = 91;
const MAX_UDP_WIRE_LEN: usize = 65_507;
const UDP_HEADER: usize = 35;
const TIMESTAMP_SKEW: u64 = 30;
const SESSION_IDLE: Duration = Duration::from_secs(2 * TIMESTAMP_SKEW + 2);
const MAX_SERVER_SESSIONS: usize = 8;

fn cipher_kind(name: &str) -> Option<CipherKind> {
    match name.to_ascii_lowercase().as_str() {
        "2022-blake3-aes-128-gcm" => Some(CipherKind::AEAD2022_BLAKE3_AES_128_GCM),
        "2022-blake3-aes-256-gcm" => Some(CipherKind::AEAD2022_BLAKE3_AES_256_GCM),
        "2022-blake3-chacha20-poly1305" => Some(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305),
        _ => None,
    }
}

pub(crate) fn is_ss2022_cipher(name: &str) -> bool {
    cipher_kind(name).is_some()
}

#[derive(Clone)]
pub(crate) struct Shadowsocks2022Upstream {
    endpoint: UpstreamEndpoint,
    config: Arc<ServerConfig>,
    context: SharedContext,
    udp_enabled: bool,
    shadowtls: Option<crate::shadowtls::ShadowTls>,
}

impl Shadowsocks2022Upstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &rustls::RootCertStore,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let err = |field, reason| ConfigError::new(format!("{prefix}.{field}"), reason);
        let OutboundSettings::Shadowsocks {
            cipher,
            password,
            plugin,
            plugin_opts,
        } = &node.settings
        else {
            return Err(err("type", "expected Shadowsocks outbound settings"));
        };
        let shadowtls = crate::shadowtls::ShadowTls::from_plugin(node, roots)?;
        if node.tls.is_some()
            || (shadowtls.is_none() && (plugin.is_some() || !plugin_opts.is_empty()))
        {
            return Err(err(
                "transport",
                "Shadowsocks 2022 supports only the native ShadowTLS plugin",
            ));
        }
        let method = cipher_kind(cipher)
            .ok_or_else(|| err("cipher", "unsupported Shadowsocks 2022 cipher"))?;
        let endpoint = parse_node_endpoint(node, "Shadowsocks 2022")?;
        if node.udp && !endpoint.is_direct() {
            return Err(err(
                "udp",
                "Shadowsocks 2022 UDP requires a direct upstream endpoint",
            ));
        }
        let addr = endpoint.direct_socket_addr().map_or_else(
            || ServerAddr::DomainName(node.server.clone(), node.port),
            ServerAddr::SocketAddr,
        );
        let bad_key = || err("password", "invalid Shadowsocks 2022 key or identity key");
        let max_encoded_len = method.key_len().div_ceil(3) * 4;
        for (index, key) in password.split(':').enumerate() {
            if index > MAX_IDENTITY_KEYS || key.is_empty() || key.len() > max_encoded_len {
                return Err(bad_key());
            }
        }
        let config = ServerConfig::new(addr, password.as_str(), method).map_err(|_| bad_key())?;
        if config
            .identity_keys()
            .iter()
            .any(|key| key.len() != method.key_len())
        {
            return Err(bad_key());
        }
        let mut context = Context::new(ServerType::Local);
        context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        Ok(Self {
            endpoint,
            config: Arc::new(config),
            context: Arc::new(context),
            udp_enabled: node.udp,
            shadowtls,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) async fn connect_over_stream(
        &self,
        transport: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let target = target_address(target)?;
        let method = self.config.method();
        let transport = match &self.shadowtls {
            Some(shadowtls) => shadowtls.wrap(transport).await?,
            None => transport,
        };
        let transport = FirstHeader {
            inner: transport,
            bytes: [0; MAX_RESPONSE_HEADER],
            filled: 0,
            delivered: 0,
            length: 2 * method.salt_len() + 11 + method.tag_len(),
        };
        let context = Arc::clone(&self.context);
        let mut stream = CryptoStream::from_stream_with_identity(
            &context,
            transport,
            StreamType::Client,
            method,
            self.config.key(),
            self.config.identity_keys(),
            None,
        );

        // An empty first request needs nonzero padding, including for server-first protocols.
        let mut padding = [0; MAX_TCP_PADDING];
        SystemRandom::new()
            .fill(&mut padding)
            .map_err(|_| DialFailure::general())?;
        let length = 1 + usize::from(u16::from_be_bytes([padding[0], padding[1]])) % padding.len();
        let mut header = BytesMut::with_capacity(target.serialized_len() + 2 + length);
        target.write_to_buf(&mut header);
        header.put_u16(length as u16);
        header.extend_from_slice(&padding[..length]);
        let written = poll_fn(|cx| Pin::new(&mut stream).poll_write_encrypted(cx, &header))
            .await
            .map_err(|_| DialFailure::general())?;
        if written != header.len() {
            return Err(DialFailure::general());
        }
        poll_fn(|cx| stream.poll_flush(cx))
            .await
            .map_err(|_| DialFailure::general())?;
        Ok(Box::new(TcpStream2022 {
            stream,
            context,
            response_verified: false,
            read_failed: false,
        }))
    }

    pub(crate) async fn open_udp(
        &self,
        peer: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<Shadowsocks2022Udp, DialFailure> {
        if !self.udp_enabled || !self.endpoint.is_direct() {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let target = target_address(target)?;
        let socket = bind_protected_udp(bind_udp_matching(peer), protector)
            .map_err(|_| DialFailure::general())?;
        socket
            .connect(peer)
            .await
            .map_err(|_| DialFailure::general())?;
        let mut session = [0; 8];
        SystemRandom::new()
            .fill(&mut session)
            .map_err(|_| DialFailure::general())?;
        Ok(Shadowsocks2022Udp {
            socket,
            config: Arc::clone(&self.config),
            context: Arc::clone(&self.context),
            target,
            client_session: u64::from_be_bytes(session),
            next_packet: AtomicU64::new(0),
            recv_state: Mutex::new(ReceiveState::default()),
        })
    }
}

fn target_address(target: TargetAddr<'_>) -> Result<Address, DialFailure> {
    encode_socks5_target(target)?;
    Ok(match target.host {
        TargetHost::Ip(ip) => Address::SocketAddress(SocketAddr::new(ip, target.port)),
        TargetHost::Domain(name) => Address::DomainNameAddress(name.to_owned(), target.port),
    })
}

struct TcpStream2022 {
    stream: CryptoStream<FirstHeader>,
    context: SharedContext,
    response_verified: bool,
    read_failed: bool,
}

impl AsyncRead for TcpStream2022 {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.read_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks 2022 response",
            )));
        }
        let filled = out.filled().len();
        if let Err(error) =
            ready!(Pin::new(&mut this.stream).poll_read_decrypted(cx, &this.context, out))
        {
            this.read_failed = true;
            return Poll::Ready(Err(error.into()));
        }
        if !this.response_verified {
            if this.stream.received_request_nonce() != Some(this.stream.sent_nonce()) {
                out.set_filled(filled);
                this.read_failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Shadowsocks 2022 response salt mismatch",
                )));
            }
            this.response_verified = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpStream2022 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.stream)
            .poll_write_encrypted(cx, data)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx).map_err(Into::into)
    }
}

// The native decoder consumes the fixed response header in one read. Buffer it across
// arbitrary TCP segmentation, including TLS or proxy detours below this stream.
struct FirstHeader {
    inner: BoxStream,
    bytes: [u8; MAX_RESPONSE_HEADER],
    filled: usize,
    delivered: usize,
    length: usize,
}

impl AsyncRead for FirstHeader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.delivered == this.length {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }
        while this.filled < this.length {
            let mut buf = ReadBuf::new(&mut this.bytes[this.filled..this.length]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated Shadowsocks 2022 response",
                )));
            }
            this.filled += n;
        }
        let end = this.length.min(this.delivered + out.remaining());
        out.put_slice(&this.bytes[this.delivered..end]);
        this.delivered = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FirstHeader {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct Shadowsocks2022Udp {
    socket: UdpSocket,
    config: Arc<ServerConfig>,
    context: SharedContext,
    target: Address,
    client_session: u64,
    next_packet: AtomicU64,
    recv_state: Mutex<ReceiveState>,
}

impl Shadowsocks2022Udp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_UDP_WIRE_LEN {
            return Err(DialFailure::protocol());
        }
        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.client_session;
        control.packet_id = self
            .next_packet
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| DialFailure::protocol())?;
        let mut packet = BytesMut::new();
        encrypt_client_payload(
            &self.context,
            self.config.method(),
            self.config.key(),
            &self.target,
            &control,
            self.config.identity_keys(),
            payload,
            &mut packet,
        );
        if packet.len() > MAX_UDP_WIRE_LEN {
            return Err(DialFailure::protocol());
        }
        let sent = self
            .socket
            .send(&packet)
            .await
            .map_err(|_| DialFailure::general())?;
        if sent != packet.len() {
            return Err(DialFailure::general());
        }
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut state = self.recv_state.lock().await;
        let mut packet = vec![0; UDP_BUFFER_LEN];
        let mut rejected = 0;
        loop {
            let n = self
                .socket
                .recv(&mut packet)
                .await
                .map_err(|_| DialFailure::general())?;
            if let Some(reply) = decrypt_reply(
                self.config.method(),
                self.config.key(),
                &mut packet[..n],
                self.client_session,
            ) {
                if let Some(pinned) = reply_source(&self.target, &reply.source, state.domain_ip) {
                    if state.accept(reply.session, reply.packet, Instant::now()) {
                        state.domain_ip = pinned;
                        return Ok(packet[reply.payload].to_vec());
                    }
                }
            }
            rejected += 1;
            if rejected == 32 {
                tokio::task::yield_now().await;
                rejected = 0;
            }
        }
    }
}

struct UdpReply {
    source: Address,
    session: u64,
    packet: u64,
    payload: Range<usize>,
}

fn decrypt_reply(
    method: CipherKind,
    key: &[u8],
    packet: &mut [u8],
    client_session: u64,
) -> Option<UdpReply> {
    let nonce_len = if method == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 {
        ChaCha20Poly1305Cipher::nonce_size()
    } else {
        0
    };
    let end = packet.len().checked_sub(method.tag_len())?;
    if end < nonce_len + UDP_HEADER + 4 {
        return None;
    }
    if nonce_len != 0 {
        let (nonce, message) = packet.split_at_mut(nonce_len);
        if !UdpCipher::new(method, key, 0).decrypt_packet(nonce, message) {
            return None;
        }
    } else {
        let (head, message) = packet.split_at_mut(16);
        match method {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM => Aes128::new_from_slice(key)
                .ok()?
                .decrypt_block(Block::from_mut_slice(head)),
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM => Aes256::new_from_slice(key)
                .ok()?
                .decrypt_block(Block::from_mut_slice(head)),
            _ => return None,
        }
        let session = u64::from_be_bytes(head[..8].try_into().ok()?);
        if !UdpCipher::new(method, key, session).decrypt_packet(&head[4..], message) {
            return None;
        }
    }
    let data = &packet[nonce_len..end];
    let session = u64::from_be_bytes(data[..8].try_into().ok()?);
    let packet = u64::from_be_bytes(data[8..16].try_into().ok()?);
    let timestamp = u64::from_be_bytes(data[17..25].try_into().ok()?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if data[16] != 1
        || now.abs_diff(timestamp) > TIMESTAMP_SKEW
        || u64::from_be_bytes(data[25..33].try_into().ok()?) != client_session
    {
        return None;
    }
    let offset = UDP_HEADER + usize::from(u16::from_be_bytes(data[33..35].try_into().ok()?));
    let wire = data.get(offset..)?;
    // Validate the complete address and port before invoking the library decoder.
    let expected_len = match wire {
        [1, ..] => 7,
        [4, ..] => 19,
        [3, len, ..] if *len != 0 => 4 + usize::from(*len),
        _ => return None,
    };
    let mut cursor = Cursor::new(wire.get(..expected_len)?);
    let source = Address::read_cursor(&mut cursor).ok()?;
    Some(UdpReply {
        source,
        session,
        packet,
        payload: (nonce_len + offset + expected_len)..end,
    })
}

fn reply_source(
    expected: &Address,
    actual: &Address,
    pinned: Option<IpAddr>,
) -> Option<Option<IpAddr>> {
    match (expected, actual) {
        (Address::SocketAddress(expected), Address::SocketAddress(actual))
            if expected == actual =>
        {
            Some(None)
        }
        (
            Address::DomainNameAddress(expected, expected_port),
            Address::DomainNameAddress(actual, port),
        ) if expected_port == port
            && expected
                .trim_end_matches('.')
                .eq_ignore_ascii_case(actual.trim_end_matches('.')) =>
        {
            Some(pinned)
        }
        (Address::DomainNameAddress(_, port), Address::SocketAddress(actual))
            if *port == actual.port() =>
        {
            let ip = actual.ip().to_canonical();
            if ip.is_unspecified()
                || ip.is_multicast()
                || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                || pinned.is_some_and(|old| old != ip)
            {
                return None;
            }
            Some(Some(ip))
        }
        _ => None,
    }
}

#[derive(Default)]
struct ReceiveState {
    domain_ip: Option<IpAddr>,
    sessions: [Option<ReplayWindow>; MAX_SERVER_SESSIONS],
}

impl ReceiveState {
    fn accept(&mut self, session: u64, packet: u64, now: Instant) -> bool {
        let mut vacant = None;
        for slot in &mut self.sessions {
            if slot
                .as_ref()
                .is_some_and(|window| now.duration_since(window.last_seen) >= SESSION_IDLE)
            {
                *slot = None;
            }
            if let Some(window) = slot {
                if window.session == session {
                    return window.accept(packet, now);
                }
            } else if vacant.is_none() {
                vacant = Some(slot);
            }
        }
        // Retain live windows for the full time during which an old packet could be valid.
        let Some(slot) = vacant else {
            return false;
        };
        *slot = Some(ReplayWindow {
            session,
            highest: packet,
            seen: 1,
            last_seen: now,
        });
        true
    }
}

struct ReplayWindow {
    session: u64,
    highest: u64,
    seen: u128,
    last_seen: Instant,
}

impl ReplayWindow {
    fn accept(&mut self, packet: u64, now: Instant) -> bool {
        let width = u64::from(u128::BITS);
        if packet > self.highest {
            let advance = packet - self.highest;
            self.seen = if advance >= width {
                1
            } else {
                (self.seen << advance) | 1
            };
            self.highest = packet;
        } else {
            let behind = self.highest - packet;
            if behind >= width || self.seen & (1 << behind) != 0 {
                return false;
            }
            self.seen |= 1 << behind;
        }
        self.last_seen = now;
        true
    }
}

#[cfg(test)]
mod tests;
