//! Native Snell v1–v5 TCP, UDP-over-TCP (v3–v5), simple-obfs (`http` / `tls`),
//! and v5 QUIC UDP outbound connector.

pub(crate) mod quic;

use crate::{
    bootstrap::SocketProtector,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{parse_node_endpoint, BoxStream, UpstreamEndpoint},
    telemetry::FailureKind,
    Reply,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cn_ir::model::{OutboundNode, OutboundSettings};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305},
    rand::{SecureRandom, SystemRandom},
};
use rustls::pki_types::ServerName;
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::Mutex,
};
use zeroize::Zeroizing;

const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const LEN_CIPHERTEXT_V1_3: usize = 2 + TAG_LEN;
const LEN_CIPHERTEXT_V4: usize = 7 + TAG_LEN;
const MAX_HEADER_CIPHERTEXT: usize = LEN_CIPHERTEXT_V4;
const MAX_CHUNK_LEN: usize = 0x3fff;
const DEFAULT_OBFS_HOST: &str = "bing.com";
const MAX_OBFS_HEADER_BYTES: usize = 8192;
const MAX_TLS_RECORD_LEN: usize = 16_384 + 2048;
const MAX_TLS_SKIP_BYTES: usize = 16_384;

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn derive_aead_key(version: u8, psk: &[u8], salt: &[u8; SALT_LEN]) -> io::Result<LessSafeKey> {
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|_| invalid_data("invalid Argon2id parameters"))?;
    let mut derived = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(psk, salt, &mut *derived)
        .map_err(|_| invalid_data("Snell Argon2id key derivation failed"))?;
    let unbound = if version == 1 {
        UnboundKey::new(&CHACHA20_POLY1305, &derived[..32])
    } else {
        UnboundKey::new(&AES_128_GCM, &derived[..16])
    }
    .map_err(|_| invalid_data("invalid Snell AEAD key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn swap_interleaved_padding(padding: &mut [u8], cipher_body: &mut [u8]) {
    let limit = padding.len().min(cipher_body.len());
    for i in (0..limit).step_by(2) {
        std::mem::swap(&mut padding[i], &mut cipher_body[i]);
    }
}

struct SnellAead {
    key: LessSafeKey,
    seq: u64,
    is_v4: bool,
}

impl SnellAead {
    fn new(version: u8, psk: &[u8], salt: &[u8; SALT_LEN]) -> io::Result<Self> {
        Ok(Self {
            key: derive_aead_key(version, psk, salt)?,
            seq: 0,
            is_v4: version >= 4,
        })
    }

    const fn header_ciphertext_len(&self) -> usize {
        if self.is_v4 {
            LEN_CIPHERTEXT_V4
        } else {
            LEN_CIPHERTEXT_V1_3
        }
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        let current = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid_data("Snell AEAD sequence overflow"))?;
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&current.to_le_bytes());
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn seal_chunk(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if plaintext.is_empty() || plaintext.len() > MAX_CHUNK_LEN {
            return Err(invalid_data("invalid Snell chunk size"));
        }
        out.reserve(self.header_ciphertext_len() + plaintext.len() + TAG_LEN);
        let len_nonce = self.next_nonce()?;
        let body_nonce = self.next_nonce()?;

        let len_start = out.len();
        if self.is_v4 {
            out.extend_from_slice(&[4, 0, 0, 0, 0]);
        }
        out.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
        let len_tag = self
            .key
            .seal_in_place_separate_tag(len_nonce, Aad::empty(), &mut out[len_start..])
            .map_err(|_| invalid_data("Snell AEAD length seal failed"))?;
        out.extend_from_slice(len_tag.as_ref());

        let body_start = out.len();
        out.extend_from_slice(plaintext);
        let body_tag = self
            .key
            .seal_in_place_separate_tag(body_nonce, Aad::empty(), &mut out[body_start..])
            .map_err(|_| invalid_data("Snell AEAD body seal failed"))?;
        out.extend_from_slice(body_tag.as_ref());
        Ok(())
    }

    fn seal_zero_chunk(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        out.reserve(self.header_ciphertext_len());
        let hdr_nonce = self.next_nonce()?;
        let hdr_start = out.len();
        if self.is_v4 {
            out.extend_from_slice(&[4, 0, 0, 0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[0, 0]);
        }
        let hdr_tag = self
            .key
            .seal_in_place_separate_tag(hdr_nonce, Aad::empty(), &mut out[hdr_start..])
            .map_err(|_| invalid_data("Snell AEAD zero-chunk seal failed"))?;
        out.extend_from_slice(hdr_tag.as_ref());
        Ok(())
    }

    fn open_header(&mut self, buf: &mut [u8]) -> io::Result<(usize, usize)> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), buf)
            .map_err(|_| invalid_data("Snell AEAD length authentication failed"))?;
        if self.is_v4 {
            if plain.len() != 7 || plain[0] != 4 {
                return Err(invalid_data("invalid Snell v4 frame header"));
            }
            let pad_len = usize::from(u16::from_be_bytes([plain[3], plain[4]]));
            let plain_len = usize::from(u16::from_be_bytes([plain[5], plain[6]]));
            if (plain_len == 0 && pad_len != 0)
                || pad_len > MAX_CHUNK_LEN
                || plain_len > MAX_CHUNK_LEN
            {
                return Err(invalid_data("invalid Snell v4 frame lengths"));
            }
            Ok((pad_len, plain_len))
        } else {
            if plain.len() != 2 {
                return Err(invalid_data("invalid Snell length header"));
            }
            let plain_len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
            if plain_len > MAX_CHUNK_LEN {
                return Err(invalid_data("oversize Snell AEAD chunk"));
            }
            Ok((0, plain_len))
        }
    }

    fn open_body<'a>(&mut self, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), buf)
            .map_err(|_| invalid_data("Snell AEAD body authentication failed"))?;
        Ok(&*plain)
    }

    fn unswap_padding_and_open(&mut self, pad_len: usize, frame: &mut Vec<u8>) -> io::Result<usize> {
        if pad_len > 0 {
            let (padding, cipher_body) = frame.split_at_mut(pad_len);
            swap_interleaved_padding(padding, cipher_body);
            frame.drain(..pad_len);
        }
        let plain_len = self.open_body(frame)?.len();
        frame.truncate(plain_len);
        Ok(plain_len)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SnellObfs {
    Http { host: String, port: u16 },
    Tls { host: String },
}

#[derive(Clone)]
pub(crate) struct SnellUpstream {
    endpoint: UpstreamEndpoint,
    psk: Arc<Zeroizing<Vec<u8>>>,
    version: u8,
    udp_enabled: bool,
    quic: bool,
    obfs: Option<SnellObfs>,
}

impl fmt::Debug for SnellUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnellUpstream")
            .field("endpoint", &self.endpoint)
            .field("version", &self.version)
            .field("udp", &self.udp_enabled)
            .field("quic", &self.quic)
            .field("obfs", &self.obfs)
            .finish_non_exhaustive()
    }
}

impl SnellUpstream {
    pub(crate) fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::Snell {
            psk,
            version,
            obfs,
            obfs_host,
            reuse,
            quic,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected Snell outbound settings",
            ));
        };
        if node.tls.is_some() {
            return Err(ConfigError::new(
                format!("{prefix}.tls"),
                "Snell does not support outer TLS",
            ));
        }
        if psk.trim().is_empty() || !psk.is_ascii() {
            return Err(ConfigError::new(
                format!("{prefix}.psk"),
                "Snell PSK must be non-blank ASCII",
            ));
        }
        if !(1..=5).contains(version) {
            return Err(ConfigError::new(
                format!("{prefix}.version"),
                "Snell supports versions 1 through 5",
            ));
        }
        if *reuse && *version < 4 {
            return Err(ConfigError::new(
                format!("{prefix}.reuse"),
                "explicit Snell reuse requires version 4 or 5",
            ));
        }
        if node.udp && *version < 3 {
            return Err(ConfigError::new(
                format!("{prefix}.udp"),
                "Snell UDP requires version 3 or later",
            ));
        }
        if *quic && (*version != 5 || !node.udp) {
            return Err(ConfigError::new(
                format!("{prefix}.udp-mode"),
                "Snell QUIC relay requires version 5 and udp: true",
            ));
        }
        let endpoint = parse_node_endpoint(node, "Snell")?;
        if *quic && !endpoint.is_direct() {
            return Err(ConfigError::new(
                format!("{prefix}.dialer-proxy"),
                "Snell QUIC relay requires a direct endpoint",
            ));
        }
        let compiled_obfs = match obfs.as_deref() {
            None if obfs_host.is_none() => None,
            None => {
                return Err(ConfigError::new(
                    format!("{prefix}.obfs-opts.host"),
                    "Snell obfuscation host requires mode http or tls",
                ))
            }
            Some(mode @ ("http" | "tls")) => {
                let host = match obfs_host {
                    Some(h) => {
                        if h.is_empty()
                            || h.len() > 253
                            || !h.is_ascii()
                            || h.bytes()
                                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                            || ServerName::try_from(h.as_str()).is_err()
                        {
                            return Err(ConfigError::new(
                                format!("{prefix}.obfs-opts.host"),
                                "invalid Snell obfuscation host",
                            ));
                        }
                        h.clone()
                    }
                    None => DEFAULT_OBFS_HOST.to_owned(),
                };
                Some(if mode == "http" {
                    SnellObfs::Http {
                        host,
                        port: node.port,
                    }
                } else {
                    SnellObfs::Tls { host }
                })
            }
            Some(_) => {
                return Err(ConfigError::new(
                    format!("{prefix}.obfs-opts.mode"),
                    "unsupported Snell obfuscation mode",
                ))
            }
        };
        Ok(Self {
            endpoint,
            psk: Arc::new(Zeroizing::new(psk.as_bytes().to_vec())),
            version: *version,
            udp_enabled: node.udp,
            quic: *quic,
            obfs: compiled_obfs,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) fn is_quic(&self) -> bool {
        self.quic
    }

    pub(crate) fn quic_route(
        &self,
        server: SocketAddr,
        protector: Option<SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<quic::Route, DialFailure> {
        if !self.quic || !self.udp_enabled || self.version != 5 {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        quic::Route::native(server, protector, Arc::clone(&self.psk), target)
    }

    fn wrap_obfs(&self, stream: BoxStream) -> BoxStream {
        match &self.obfs {
            None => stream,
            Some(SnellObfs::Http { host, port }) => {
                Box::new(HttpObfsStream::new(stream, host.clone(), *port))
            }
            Some(SnellObfs::Tls { host }) => Box::new(TlsObfsStream::new(stream, host.clone())),
        }
    }

    pub(crate) async fn connect_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let host = encode_connect_host(target)?;
        let cmd: u8 = if self.version == 2 { 5 } else { 1 };
        let mut header = Vec::with_capacity(6 + host.len());
        header.extend_from_slice(&[0x01, cmd, 0x00, host.len() as u8]);
        header.extend_from_slice(host.as_bytes());
        header.extend_from_slice(&target.port.to_be_bytes());

        let mut stream = self.wrap_obfs(stream);
        let (client_salt, mut write_cipher, init_wire) = self.seal_initial_frame(&header)?;
        stream
            .write_all(&init_wire)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())?;

        // Suppress unused-mut lint cleanly while moving write_cipher into SnellStream.
        let _ = &mut write_cipher;
        Ok(Box::new(SnellStream {
            stream,
            version: self.version,
            psk: Arc::clone(&self.psk),
            client_salt,
            read_state: ReadState::AwaitingSalt {
                salt: [0u8; SALT_LEN],
                filled: 0,
            },
            write_cipher,
            write_buf: Vec::new(),
            write_offset: 0,
            eof_frame_queued: false,
            failed: false,
        }))
    }

    pub(crate) async fn open_udp_over_stream(
        &self,
        stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<SnellUdp, DialFailure> {
        if !self.udp_enabled || self.quic || self.version < 3 {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let target_prefix = encode_udp_target_prefix(target)?;
        let expected_ip = match target.host {
            TargetHost::Ip(ip) => Some(ip.to_canonical()),
            TargetHost::Domain(_) => None,
        };
        let mut stream = self.wrap_obfs(stream);
        let (client_salt, write_cipher, init_wire) =
            self.seal_initial_frame(&[0x01, 0x06, 0x00])?;
        stream
            .write_all(&init_wire)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())?;

        let (reader, writer) = tokio::io::split(stream);
        Ok(SnellUdp {
            writer: Mutex::new(UdpWriter {
                stream: writer,
                cipher: write_cipher,
                target_prefix,
            }),
            reader: Mutex::new(UdpReader {
                stream: reader,
                version: self.version,
                psk: Arc::clone(&self.psk),
                client_salt,
                cipher: None,
                expected_ip,
                expected_port: target.port,
            }),
        })
    }

    fn seal_initial_frame(
        &self,
        header: &[u8],
    ) -> Result<([u8; SALT_LEN], SnellAead, Vec<u8>), DialFailure> {
        let mut client_salt = [0u8; SALT_LEN];
        SystemRandom::new()
            .fill(&mut client_salt)
            .map_err(|_| DialFailure::general())?;
        let mut cipher = SnellAead::new(self.version, &self.psk, &client_salt)
            .map_err(|_| DialFailure::general())?;
        let mut wire = Vec::with_capacity(
            SALT_LEN + cipher.header_ciphertext_len() + header.len() + TAG_LEN,
        );
        wire.extend_from_slice(&client_salt);
        cipher
            .seal_chunk(header, &mut wire)
            .map_err(|_| DialFailure::general())?;
        Ok((client_salt, cipher, wire))
    }
}

fn encode_connect_host(target: TargetAddr<'_>) -> Result<String, DialFailure> {
    let host = match target.host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(name) => name.to_owned(),
    };
    if host.is_empty()
        || host.len() > 255
        || target.port == 0
        || !host.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(DialFailure::protocol());
    }
    Ok(host)
}

fn encode_udp_target_prefix(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure::protocol());
    }
    match target.host {
        TargetHost::Ip(IpAddr::V4(ip4)) => {
            let mut prefix = Vec::with_capacity(9);
            prefix.extend_from_slice(&[0x01, 0x00, 0x04]);
            prefix.extend_from_slice(&ip4.octets());
            prefix.extend_from_slice(&target.port.to_be_bytes());
            Ok(prefix)
        }
        TargetHost::Ip(IpAddr::V6(ip6)) => {
            let mut prefix = Vec::with_capacity(21);
            prefix.extend_from_slice(&[0x01, 0x00, 0x06]);
            prefix.extend_from_slice(&ip6.octets());
            prefix.extend_from_slice(&target.port.to_be_bytes());
            Ok(prefix)
        }
        TargetHost::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > 255
                || !domain.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(DialFailure::protocol());
            }
            let mut prefix = Vec::with_capacity(4 + domain.len());
            prefix.push(0x01);
            prefix.push(domain.len() as u8);
            prefix.extend_from_slice(domain.as_bytes());
            prefix.extend_from_slice(&target.port.to_be_bytes());
            Ok(prefix)
        }
    }
}

#[derive(Default)]
struct ChunkReader {
    len_buf: [u8; MAX_HEADER_CIPHERTEXT],
    len_filled: usize,
    pad_len: usize,
    body_buf: Vec<u8>,
    body_filled: usize,
}

impl ChunkReader {
    fn reset(&mut self) {
        self.len_filled = 0;
        self.pad_len = 0;
        self.body_buf.clear();
        self.body_filled = 0;
    }

    fn poll_next_chunk(
        &mut self,
        mut stream: Pin<&mut BoxStream>,
        cx: &mut Context<'_>,
        cipher: &mut SnellAead,
        allow_clean_eof: bool,
        allow_zero_eof: bool,
    ) -> Poll<io::Result<Option<usize>>> {
        let hdr_len = cipher.header_ciphertext_len();
        while self.len_filled < hdr_len {
            let mut rb = ReadBuf::new(&mut self.len_buf[self.len_filled..hdr_len]);
            ready!(stream.as_mut().poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if self.len_filled == 0 && allow_clean_eof {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.len_filled += n;
        }
        if self.body_buf.is_empty() {
            let (pad_len, plain_len) = cipher.open_header(&mut self.len_buf[..hdr_len])?;
            if plain_len == 0 {
                if allow_zero_eof {
                    self.reset();
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(invalid_data("unexpected zero-length Snell chunk")));
            }
            self.pad_len = pad_len;
            self.body_buf.resize(pad_len + plain_len + TAG_LEN, 0);
        }
        while self.body_filled < self.body_buf.len() {
            let mut rb = ReadBuf::new(&mut self.body_buf[self.body_filled..]);
            ready!(stream.as_mut().poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.body_filled += n;
        }
        let plain_len = cipher.unswap_padding_and_open(self.pad_len, &mut self.body_buf)?;
        Poll::Ready(Ok(Some(plain_len)))
    }
}

enum ReadState {
    AwaitingSalt {
        salt: [u8; SALT_LEN],
        filled: usize,
    },
    AwaitingTunnelReady {
        cipher: SnellAead,
        chunk: ChunkReader,
    },
    Streaming {
        cipher: SnellAead,
        chunk: ChunkReader,
        plain_offset: usize,
    },
    Eof,
}

struct SnellStream {
    stream: BoxStream,
    version: u8,
    psk: Arc<Zeroizing<Vec<u8>>>,
    client_salt: [u8; SALT_LEN],
    read_state: ReadState,
    write_cipher: SnellAead,
    write_buf: Vec<u8>,
    write_offset: usize,
    eof_frame_queued: bool,
    failed: bool,
}

impl SnellStream {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("Snell stream failed")));
        }
        while self.write_offset < self.write_buf.len() {
            match ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.write_buf[self.write_offset..])
            ) {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.write_offset += n,
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SnellStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(invalid_data("Snell stream failed")));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }

        loop {
            match &mut this.read_state {
                ReadState::AwaitingSalt { salt, filled } => {
                    while *filled < SALT_LEN {
                        let mut rb = ReadBuf::new(&mut salt[*filled..]);
                        match ready!(Pin::new(&mut this.stream).poll_read(cx, &mut rb)) {
                            Ok(()) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.failed = true;
                                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                                }
                                *filled += n;
                            }
                            Err(err) => {
                                this.failed = true;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    if *salt == this.client_salt {
                        this.failed = true;
                        return Poll::Ready(Err(invalid_data("reflected Snell salt")));
                    }
                    let cipher = match SnellAead::new(this.version, &this.psk, salt) {
                        Ok(c) => c,
                        Err(err) => {
                            this.failed = true;
                            return Poll::Ready(Err(err));
                        }
                    };
                    this.read_state = ReadState::AwaitingTunnelReady {
                        cipher,
                        chunk: ChunkReader::default(),
                    };
                }
                ReadState::AwaitingTunnelReady { cipher, chunk } => {
                    match ready!(chunk.poll_next_chunk(
                        Pin::new(&mut this.stream),
                        cx,
                        cipher,
                        false,
                        false,
                    )) {
                        Ok(Some(_)) => {
                            if chunk.body_buf.first() != Some(&0x00) {
                                this.failed = true;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "Snell server rejected tunnel",
                                )));
                            }
                            let has_merged_payload = chunk.body_buf.len() > 1;
                            if !has_merged_payload {
                                chunk.reset();
                            }
                            let ReadState::AwaitingTunnelReady { cipher, chunk } =
                                std::mem::replace(&mut this.read_state, ReadState::Eof)
                            else {
                                unreachable!()
                            };
                            this.read_state = ReadState::Streaming {
                                cipher,
                                chunk,
                                plain_offset: usize::from(has_merged_payload),
                            };
                        }
                        Ok(None) => unreachable!(),
                        Err(err) => {
                            this.failed = true;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                ReadState::Streaming {
                    cipher,
                    chunk,
                    plain_offset,
                } => {
                    if *plain_offset == chunk.body_buf.len() && chunk.body_buf.is_empty() {
                        match ready!(chunk.poll_next_chunk(
                            Pin::new(&mut this.stream),
                            cx,
                            cipher,
                            true,
                            this.version == 2 || this.version >= 4,
                        )) {
                            Ok(Some(_)) => {
                                *plain_offset = 0;
                            }
                            Ok(None) => {
                                this.read_state = ReadState::Eof;
                                return Poll::Ready(Ok(()));
                            }
                            Err(err) => {
                                this.failed = true;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    let available = &chunk.body_buf[*plain_offset..];
                    let take = out.remaining().min(available.len());
                    out.put_slice(&available[..take]);
                    *plain_offset += take;
                    if *plain_offset == chunk.body_buf.len() {
                        chunk.reset();
                        *plain_offset = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for SnellStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(MAX_CHUNK_LEN);
        if let Err(err) = this
            .write_cipher
            .seal_chunk(&data[..count], &mut this.write_buf)
        {
            this.failed = true;
            return Poll::Ready(Err(err));
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.failed {
            if (this.version == 2 || this.version >= 4) && !this.eof_frame_queued {
                if let Err(err) = this.write_cipher.seal_zero_chunk(&mut this.write_buf) {
                    this.failed = true;
                    return Poll::Ready(Err(err));
                }
                this.eof_frame_queued = true;
            }
            ready!(this.poll_drain_write(cx))?;
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

struct UdpWriter {
    stream: WriteHalf<BoxStream>,
    cipher: SnellAead,
    target_prefix: Vec<u8>,
}

struct UdpReader {
    stream: ReadHalf<BoxStream>,
    version: u8,
    psk: Arc<Zeroizing<Vec<u8>>>,
    client_salt: [u8; SALT_LEN],
    cipher: Option<SnellAead>,
    expected_ip: Option<IpAddr>,
    expected_port: u16,
}

pub(crate) struct SnellUdp {
    writer: Mutex<UdpWriter>,
    reader: Mutex<UdpReader>,
}

impl SnellUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        let mut writer = self.writer.lock().await;
        let plain_len = writer
            .target_prefix
            .len()
            .checked_add(payload.len())
            .ok_or_else(DialFailure::protocol)?;
        if plain_len > MAX_CHUNK_LEN {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let mut plain = Vec::with_capacity(plain_len);
        plain.extend_from_slice(&writer.target_prefix);
        plain.extend_from_slice(payload);

        let mut wire = Vec::with_capacity(
            writer.cipher.header_ciphertext_len() + plain_len + TAG_LEN,
        );
        writer
            .cipher
            .seal_chunk(&plain, &mut wire)
            .map_err(|_| DialFailure::general())?;
        writer
            .stream
            .write_all(&wire)
            .await
            .map_err(|_| DialFailure::general())?;
        writer
            .stream
            .flush()
            .await
            .map_err(|_| DialFailure::general())?;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut reader = self.reader.lock().await;
        if reader.cipher.is_none() {
            let mut salt = [0u8; SALT_LEN];
            reader
                .stream
                .read_exact(&mut salt)
                .await
                .map_err(|_| DialFailure::general())?;
            if salt == reader.client_salt {
                return Err(DialFailure::protocol());
            }
            let mut cipher = SnellAead::new(reader.version, &reader.psk, &salt)
                .map_err(|_| DialFailure::general())?;
            let status = read_aead_chunk(&mut reader.stream, &mut cipher).await?;
            if status.as_slice() != [0x00] {
                return Err(DialFailure {
                    reply: Reply::NotAllowed,
                    kind: FailureKind::PermissionDenied,
                });
            }
            reader.cipher = Some(cipher);
        }
        loop {
            let UdpReader {
                stream,
                cipher,
                expected_ip,
                expected_port,
                ..
            } = &mut *reader;
            let cipher = cipher.as_mut().expect("Snell UDP cipher initialized");
            let chunk = read_aead_chunk(stream, cipher).await?;
            let (src_ip, src_port, offset) = decode_udp_reply_header(&chunk)?;
            if src_port != *expected_port {
                continue;
            }
            if let Some(expected) = *expected_ip {
                if src_ip.to_canonical() != expected {
                    continue;
                }
            }
            return Ok(chunk[offset..].to_vec());
        }
    }
}

async fn read_aead_chunk(
    stream: &mut ReadHalf<BoxStream>,
    cipher: &mut SnellAead,
) -> Result<Vec<u8>, DialFailure> {
    let hdr_len = cipher.header_ciphertext_len();
    let mut len_buf = [0u8; MAX_HEADER_CIPHERTEXT];
    stream
        .read_exact(&mut len_buf[..hdr_len])
        .await
        .map_err(|_| DialFailure::general())?;
    let (pad_len, plain_len) = cipher
        .open_header(&mut len_buf[..hdr_len])
        .map_err(|_| DialFailure::protocol())?;
    if plain_len == 0 || plain_len > MAX_CHUNK_LEN {
        return Err(DialFailure::protocol());
    }
    let mut body = vec![0u8; pad_len + plain_len + TAG_LEN];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|_| DialFailure::general())?;
    cipher
        .unswap_padding_and_open(pad_len, &mut body)
        .map_err(|_| DialFailure::protocol())?;
    Ok(body)
}

fn decode_udp_reply_header(chunk: &[u8]) -> Result<(IpAddr, u16, usize), DialFailure> {
    match chunk.first().copied() {
        Some(0x04) if chunk.len() >= 7 => {
            let ip = IpAddr::V4(Ipv4Addr::new(chunk[1], chunk[2], chunk[3], chunk[4]));
            let port = u16::from_be_bytes([chunk[5], chunk[6]]);
            Ok((ip, port, 7))
        }
        Some(0x06) if chunk.len() >= 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[1..17]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([chunk[17], chunk[18]]);
            Ok((ip, port, 19))
        }
        _ => Err(DialFailure::protocol()),
    }
}

enum HttpObfsRead {
    Header(Vec<u8>),
    Buffered { buf: Vec<u8>, pos: usize },
    Passthrough,
}

struct HttpObfsStream {
    inner: BoxStream,
    host: String,
    port: u16,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_state: HttpObfsRead,
    failed: bool,
}

impl HttpObfsStream {
    fn new(inner: BoxStream, host: String, port: u16) -> Self {
        Self {
            inner,
            host,
            port,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
            read_state: HttpObfsRead::Header(Vec::with_capacity(256)),
            failed: false,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("HTTP obfs stream failed")));
        }
        while self.write_pos < self.write_buf.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]))
            {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.write_pos += n,
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for HttpObfsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(invalid_data("HTTP obfs stream failed")));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        loop {
            match &mut this.read_state {
                HttpObfsRead::Header(buf) => {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = &buf[..pos];
                        if !(head.starts_with(b"HTTP/1.1 101 ")
                            || head.starts_with(b"HTTP/1.1 200 ")
                            || head.starts_with(b"HTTP/1.0 200 "))
                        {
                            this.failed = true;
                            return Poll::Ready(Err(invalid_data("invalid HTTP obfs response")));
                        }
                        let rest = buf[pos + 4..].to_vec();
                        this.read_state = if rest.is_empty() {
                            HttpObfsRead::Passthrough
                        } else {
                            HttpObfsRead::Buffered { buf: rest, pos: 0 }
                        };
                        continue;
                    }
                    if buf.len() >= MAX_OBFS_HEADER_BYTES {
                        this.failed = true;
                        return Poll::Ready(Err(invalid_data(
                            "oversize HTTP obfs response header",
                        )));
                    }
                    let mut chunk = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut chunk);
                    match ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb)) {
                        Ok(()) => {
                            if rb.filled().is_empty() {
                                this.failed = true;
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            buf.extend_from_slice(rb.filled());
                        }
                        Err(err) => {
                            this.failed = true;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
                HttpObfsRead::Buffered { buf, pos } => {
                    let available = &buf[*pos..];
                    let take = out.remaining().min(available.len());
                    out.put_slice(&available[..take]);
                    *pos += take;
                    if *pos == buf.len() {
                        this.read_state = HttpObfsRead::Passthrough;
                    }
                    return Poll::Ready(Ok(()));
                }
                HttpObfsRead::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
            }
        }
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.first_write {
            let mut key_bytes = [0u8; 16];
            SystemRandom::new()
                .fill(&mut key_bytes)
                .map_err(|_| io::Error::other("RNG failed"))?;
            let ws_key = BASE64.encode(key_bytes);
            let host_hdr = if this.port == 80 {
                this.host.clone()
            } else {
                format!("{}:{}", this.host, this.port)
            };
            let head = format!(
                "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/7.88.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nContent-Length: {}\r\n\r\n",
                data.len()
            );
            this.write_buf.reserve(head.len() + data.len());
            this.write_buf.extend_from_slice(head.as_bytes());
            this.write_buf.extend_from_slice(data);
            this.first_write = false;
            if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
                return Poll::Ready(Err(err));
            }
            return Poll::Ready(Ok(data.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.failed {
            ready!(this.poll_drain_write(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct TlsObfsStream {
    inner: BoxStream,
    host: String,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    awaiting_app_data: bool,
    skipped_bytes: usize,
    hdr: [u8; 5],
    hdr_filled: usize,
    rec_buf: Vec<u8>,
    rec_filled: usize,
    rec_pos: usize,
    failed: bool,
}

impl TlsObfsStream {
    fn new(inner: BoxStream, host: String) -> Self {
        Self {
            inner,
            host,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
            awaiting_app_data: true,
            skipped_bytes: 0,
            hdr: [0u8; 5],
            hdr_filled: 0,
            rec_buf: Vec::new(),
            rec_filled: 0,
            rec_pos: 0,
            failed: false,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("TLS obfs stream failed")));
        }
        while self.write_pos < self.write_buf.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]))
            {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.write_pos += n,
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn build_tls_obfs_client_hello(host: &str, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let mut random_and_sid = [0u8; 64];
    SystemRandom::new()
        .fill(&mut random_and_sid)
        .map_err(|_| io::Error::other("RNG failed"))?;
    let host_bytes = host.as_bytes();

    let mut exts = Vec::with_capacity(64 + host_bytes.len() + payload.len());
    // 0x0023 session_ticket carrying initial simple-obfs payload
    exts.extend_from_slice(&0x0023u16.to_be_bytes());
    exts.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    exts.extend_from_slice(payload);
    // 0x0000 server_name
    let sni_list_len = (3 + host_bytes.len()) as u16;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_list_len + 2).to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);
    // 0x0017 extended_master_secret, 0xff01 renegotiation_info, 0x000a groups, 0x000b ec_point_formats
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&random_and_sid[..32]);
    body.push(32);
    body.extend_from_slice(&random_and_sid[32..64]);
    // CipherSuites: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2b, 0xc0, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]); // Compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    if rec_len > u16::MAX as usize {
        return Err(invalid_data("oversize TLS obfs ClientHello"));
    }
    out.reserve(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // ClientHello
    out.extend_from_slice(&(hs_len as u32).to_be_bytes()[1..4]);
    out.extend_from_slice(&body);
    Ok(())
}

impl AsyncRead for TlsObfsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(invalid_data("TLS obfs stream failed")));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        loop {
            if this.rec_pos < this.rec_buf.len()
                && this.rec_filled == this.rec_buf.len()
                && !this.rec_buf.is_empty()
            {
                let available = &this.rec_buf[this.rec_pos..];
                let take = out.remaining().min(available.len());
                out.put_slice(&available[..take]);
                this.rec_pos += take;
                if this.rec_pos == this.rec_buf.len() {
                    this.hdr_filled = 0;
                    this.rec_buf.clear();
                    this.rec_filled = 0;
                    this.rec_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            while this.hdr_filled < 5 {
                let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_filled..]);
                match ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb)) {
                    Ok(()) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            if this.hdr_filled == 0 && !this.awaiting_app_data {
                                return Poll::Ready(Ok(()));
                            }
                            this.failed = true;
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.hdr_filled += n;
                    }
                    Err(err) => {
                        this.failed = true;
                        return Poll::Ready(Err(err));
                    }
                }
            }
            if this.rec_buf.is_empty() {
                let [ct, maj, min, hi, lo] = this.hdr;
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                if maj != 0x03
                    || !matches!(min, 0x01..=0x03)
                    || len == 0
                    || len > MAX_TLS_RECORD_LEN
                {
                    this.failed = true;
                    return Poll::Ready(Err(invalid_data("invalid TLS obfs record header")));
                }
                if ct != 0x17 && !(this.awaiting_app_data && matches!(ct, 0x16 | 0x14)) {
                    this.failed = true;
                    return Poll::Ready(Err(invalid_data("unexpected TLS obfs record type")));
                }
                this.rec_buf.resize(len, 0);
            }
            while this.rec_filled < this.rec_buf.len() {
                let mut rb = ReadBuf::new(&mut this.rec_buf[this.rec_filled..]);
                match ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb)) {
                    Ok(()) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            this.failed = true;
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.rec_filled += n;
                    }
                    Err(err) => {
                        this.failed = true;
                        return Poll::Ready(Err(err));
                    }
                }
            }
            if this.hdr[0] != 0x17 {
                this.skipped_bytes += 5 + this.rec_buf.len();
                if this.skipped_bytes > MAX_TLS_SKIP_BYTES {
                    this.failed = true;
                    return Poll::Ready(Err(invalid_data("excessive TLS obfs handshake records")));
                }
                this.hdr_filled = 0;
                this.rec_buf.clear();
                this.rec_filled = 0;
                this.rec_pos = 0;
                continue;
            }
            this.awaiting_app_data = false;
            this.rec_pos = 0;
        }
    }
}

impl AsyncWrite for TlsObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(MAX_CHUNK_LEN);
        if this.first_write {
            build_tls_obfs_client_hello(&this.host, &data[..count], &mut this.write_buf)?;
            this.first_write = false;
        } else {
            this.write_buf.reserve(5 + count);
            this.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_buf
                .extend_from_slice(&(count as u16).to_be_bytes());
            this.write_buf.extend_from_slice(&data[..count]);
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.failed {
            ready!(this.poll_drain_write(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::model::TlsOpts;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    const TEST_PSK: &str = "snell-native-unit-psk";

    fn snell_node(version: u8, udp: bool) -> OutboundNode {
        OutboundNode {
            name: "edge".into(),
            server: "127.0.0.1".into(),
            port: 8388,
            udp,
            settings: OutboundSettings::Snell {
                psk: TEST_PSK.into(),
                reuse: version >= 4,
                quic: false,
                version,
                obfs: None,
                obfs_host: None,
            },
            ..OutboundNode::direct()
        }
    }

    async fn read_peer_chunk<S: AsyncRead + Unpin>(
        stream: &mut S,
        cipher: &mut SnellAead,
    ) -> io::Result<Vec<u8>> {
        let hdr_len = cipher.header_ciphertext_len();
        let mut len_buf = vec![0u8; hdr_len];
        stream.read_exact(&mut len_buf).await?;
        let (pad_len, n) = cipher.open_header(&mut len_buf)?;
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut body = vec![0u8; pad_len + n + TAG_LEN];
        stream.read_exact(&mut body).await?;
        cipher.unswap_padding_and_open(pad_len, &mut body)?;
        Ok(body)
    }

    #[test]
    fn validates_snell_options_and_redacts_psk() {
        for v in 1..=5 {
            let up = SnellUpstream::from_node(&snell_node(v, v >= 3)).unwrap();
            assert!(!format!("{up:?}").contains(TEST_PSK));
        }

        let mut quic_node = snell_node(5, true);
        if let OutboundSettings::Snell { quic, .. } = &mut quic_node.settings {
            *quic = true;
        }
        assert!(SnellUpstream::from_node(&quic_node).unwrap().is_quic());

        let mut detour_quic = quic_node.clone();
        detour_quic.dialer_proxy = Some("hop".into());
        assert!(SnellUpstream::from_node(&detour_quic).is_err());

        for bad_ver in [0, 6, 255] {
            let err = SnellUpstream::from_node(&snell_node(bad_ver, false)).unwrap_err();
            assert!(!format!("{err:?}").contains(TEST_PSK));
        }
        for bad_udp_ver in [1, 2] {
            assert!(SnellUpstream::from_node(&snell_node(bad_udp_ver, true)).is_err());
        }
        let mut bad_reuse = snell_node(3, false);
        if let OutboundSettings::Snell { reuse, .. } = &mut bad_reuse.settings {
            *reuse = true;
        }
        assert!(SnellUpstream::from_node(&bad_reuse).is_err());

        let mut with_tls = snell_node(4, false);
        with_tls.tls = Some(TlsOpts::default());
        assert!(SnellUpstream::from_node(&with_tls).is_err());

        let mut orphan_host = snell_node(3, false);
        if let OutboundSettings::Snell { obfs_host, .. } = &mut orphan_host.settings {
            *obfs_host = Some("cover.example".into());
        }
        assert!(SnellUpstream::from_node(&orphan_host).is_err());
    }

    #[tokio::test]
    async fn tcp_v1_through_v5_handshake_lazily_and_fail_closed_on_bad_psk_or_status() {
        for version in [1u8, 2, 3, 4, 5] {
            let upstream = SnellUpstream::from_node(&snell_node(version, false)).unwrap();
            let (client_io, mut server_io) = duplex(16 * 1024);
            let peer = tokio::spawn(async move {
                let mut client_salt = [0u8; SALT_LEN];
                server_io.read_exact(&mut client_salt).await.unwrap();
                let mut dec = SnellAead::new(version, TEST_PSK.as_bytes(), &client_salt).unwrap();
                let hdr = read_peer_chunk(&mut server_io, &mut dec).await.unwrap();
                let expected_cmd = if version == 2 { 5 } else { 1 };
                assert_eq!(
                    hdr,
                    [
                        &[0x01, expected_cmd, 0x00, 11][..],
                        b"example.org",
                        &443u16.to_be_bytes()[..]
                    ]
                    .concat()
                );
                // Read client payload BEFORE sending server_salt + [0x00], matching snell_mihomo_peer.py!
                let payload = read_peer_chunk(&mut server_io, &mut dec).await.unwrap();
                assert_eq!(payload, b"tcp ping");

                let server_salt = [version.wrapping_add(0x40); SALT_LEN];
                let mut enc = SnellAead::new(version, TEST_PSK.as_bytes(), &server_salt).unwrap();
                let mut out = server_salt.to_vec();
                if version >= 4 {
                    // Exercise OpenSnell v4/v5 merged ResponseTunnel + interleaved initial padding!
                    let hdr_nonce = enc.next_nonce().unwrap();
                    let body_nonce = enc.next_nonce().unwrap();
                    let merged = b"\x00tcp ";
                    let pad_len: usize = 32;
                    let mut hdr = [4, 0, 0, 0, pad_len as u8, 0, merged.len() as u8].to_vec();
                    let htag = enc
                        .key
                        .seal_in_place_separate_tag(hdr_nonce, Aad::empty(), &mut hdr)
                        .unwrap();
                    hdr.extend_from_slice(htag.as_ref());
                    let mut cbody = merged.to_vec();
                    let btag = enc
                        .key
                        .seal_in_place_separate_tag(body_nonce, Aad::empty(), &mut cbody)
                        .unwrap();
                    cbody.extend_from_slice(btag.as_ref());
                    let mut pad = vec![0xa5u8; pad_len];
                    swap_interleaved_padding(&mut pad, &mut cbody);
                    out.extend_from_slice(&hdr);
                    out.extend_from_slice(&pad);
                    out.extend_from_slice(&cbody);
                } else {
                    enc.seal_chunk(&[0x00], &mut out).unwrap();
                    enc.seal_chunk(b"tcp ", &mut out).unwrap();
                }
                enc.seal_chunk(b"pong", &mut out).unwrap();
                if version >= 4 {
                    enc.seal_zero_chunk(&mut out).unwrap();
                }
                server_io.write_all(&out).await.unwrap();
                server_io.shutdown().await.unwrap();
            });

            let mut tunnel = upstream
                .connect_over_stream(
                    Box::new(client_io),
                    TargetAddr {
                        host: TargetHost::Domain("example.org"),
                        port: 443,
                    },
                )
                .await
                .unwrap();
            tunnel.write_all(b"tcp ping").await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut reply = Vec::new();
            tunnel.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"tcp pong");
            peer.await.unwrap();
        }

        // Non-[0x00] server status must fail closed
        let upstream = SnellUpstream::from_node(&snell_node(4, false)).unwrap();
        let (client_io, mut server_io) = duplex(8 * 1024);
        tokio::spawn(async move {
            let mut sink = [0u8; 64];
            let _ = server_io.read(&mut sink).await;
            let salt = [0x99u8; SALT_LEN];
            let mut enc = SnellAead::new(4, TEST_PSK.as_bytes(), &salt).unwrap();
            let mut out = salt.to_vec();
            enc.seal_chunk(&[0x02, 0x01, 0x00], &mut out).unwrap();
            let _ = server_io.write_all(&out).await;
        });
        let mut tunnel = upstream
            .connect_over_stream(
                Box::new(client_io),
                TargetAddr {
                    host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: 80,
                },
            )
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        assert!(tunnel.read(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn simple_obfs_http_and_tls_wrap_snell_streams() {
        // 1. HTTP obfs
        let mut http_node = snell_node(3, false);
        if let OutboundSettings::Snell {
            obfs, obfs_host, ..
        } = &mut http_node.settings
        {
            *obfs = Some("http".into());
            *obfs_host = Some("cover.example".into());
        }
        let upstream_http = SnellUpstream::from_node(&http_node).unwrap();
        let (c_http, mut s_http) = duplex(16 * 1024);
        let peer_http = tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut tmp = [0u8; 512];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s_http.read(&mut tmp).await.unwrap();
                raw.extend_from_slice(&tmp[..n]);
            }
            let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let head = std::str::from_utf8(&raw[..hdr_end]).unwrap();
            assert!(head.starts_with("GET / HTTP/1.1\r\nHost: cover.example:8388\r\n"));
            let mut snell_in = raw[hdr_end..].to_vec();
            while snell_in.len() < SALT_LEN {
                let n = s_http.read(&mut tmp).await.unwrap();
                snell_in.extend_from_slice(&tmp[..n]);
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&snell_in[..SALT_LEN]);
            let mut dec = SnellAead::new(3, TEST_PSK.as_bytes(), &salt).unwrap();
            let mut prefixed =
                crate::protocols::PrefixedStream::new(snell_in[SALT_LEN..].to_vec(), s_http);
            let _hdr = read_peer_chunk(&mut prefixed, &mut dec).await.unwrap();
            let payload = read_peer_chunk(&mut prefixed, &mut dec).await.unwrap();
            assert_eq!(payload, b"obfs-http");

            let resp_salt = [0x22u8; SALT_LEN];
            let mut enc = SnellAead::new(3, TEST_PSK.as_bytes(), &resp_salt).unwrap();
            let mut out =
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n".to_vec();
            out.extend_from_slice(&resp_salt);
            enc.seal_chunk(&[0x00], &mut out).unwrap();
            enc.seal_chunk(b"http-ok", &mut out).unwrap();
            prefixed.write_all(&out).await.unwrap();
            prefixed.shutdown().await.unwrap();
        });
        let mut tun_http = upstream_http
            .connect_over_stream(
                Box::new(c_http),
                TargetAddr {
                    host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: 8080,
                },
            )
            .await
            .unwrap();
        tun_http.write_all(b"obfs-http").await.unwrap();
        tun_http.shutdown().await.unwrap();
        let mut got = Vec::new();
        tun_http.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"http-ok");
        peer_http.await.unwrap();

        // 2. TLS obfs
        let mut tls_node = snell_node(2, false);
        if let OutboundSettings::Snell {
            obfs, obfs_host, ..
        } = &mut tls_node.settings
        {
            *obfs = Some("tls".into());
            *obfs_host = Some("cover.example".into());
        }
        let upstream_tls = SnellUpstream::from_node(&tls_node).unwrap();
        let (c_tls, mut s_tls) = duplex(16 * 1024);
        let peer_tls = tokio::spawn(async move {
            let mut rec_hdr = [0u8; 5];
            s_tls.read_exact(&mut rec_hdr).await.unwrap();
            assert_eq!(&rec_hdr[..3], &[0x16, 0x03, 0x01]);
            let rec_len = usize::from(u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]));
            let mut ch = vec![0u8; rec_len];
            s_tls.read_exact(&mut ch).await.unwrap();
            assert_eq!(ch[0], 0x01);
            // Extension 0x0023 starts right after: 4B hs hdr + 2B ver + 32B rand + 1B sid_len + 32B sid + 6B ciphers + 2B comp + 2B exts_len = 81
            assert_eq!(&ch[81..83], &[0x00, 0x23]);
            let ticket_len = usize::from(u16::from_be_bytes([ch[83], ch[84]]));
            let first_payload = &ch[85..85 + ticket_len];

            let mut app_hdr = [0u8; 5];
            s_tls.read_exact(&mut app_hdr).await.unwrap();
            assert_eq!(&app_hdr[..3], &[0x17, 0x03, 0x03]);
            let app_len = usize::from(u16::from_be_bytes([app_hdr[3], app_hdr[4]]));
            let mut app_data = vec![0u8; app_len];
            s_tls.read_exact(&mut app_data).await.unwrap();

            let mut combined = Vec::from(first_payload);
            combined.extend_from_slice(&app_data);
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&combined[..SALT_LEN]);
            let mut dec = SnellAead::new(2, TEST_PSK.as_bytes(), &salt).unwrap();
            let mut cursor = &combined[SALT_LEN..];
            let mut len_buf = [0u8; LEN_CIPHERTEXT_V1_3];
            len_buf.copy_from_slice(&cursor[..LEN_CIPHERTEXT_V1_3]);
            cursor = &cursor[LEN_CIPHERTEXT_V1_3..];
            let (_, hlen) = dec.open_header(&mut len_buf).unwrap();
            let mut hbody = cursor[..hlen + TAG_LEN].to_vec();
            cursor = &cursor[hlen + TAG_LEN..];
            dec.open_body(&mut hbody).unwrap();
            len_buf.copy_from_slice(&cursor[..LEN_CIPHERTEXT_V1_3]);
            cursor = &cursor[LEN_CIPHERTEXT_V1_3..];
            let (_, plen) = dec.open_header(&mut len_buf).unwrap();
            let mut pbody = cursor[..plen + TAG_LEN].to_vec();
            assert_eq!(dec.open_body(&mut pbody).unwrap(), b"obfs-tls");

            let resp_salt = [0x33u8; SALT_LEN];
            let mut enc = SnellAead::new(2, TEST_PSK.as_bytes(), &resp_salt).unwrap();
            let mut snell_out = resp_salt.to_vec();
            enc.seal_chunk(&[0x00], &mut snell_out).unwrap();
            enc.seal_chunk(b"tls-ok", &mut snell_out).unwrap();

            // Send ServerHello (0x16), ChangeCipherSpec (0x14), then ApplicationData (0x17)
            let mut wire = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
            wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            wire.extend_from_slice(&[0x17, 0x03, 0x03]);
            wire.extend_from_slice(&(snell_out.len() as u16).to_be_bytes());
            wire.extend_from_slice(&snell_out);
            s_tls.write_all(&wire).await.unwrap();
            s_tls.shutdown().await.unwrap();
        });
        let mut tun_tls = upstream_tls
            .connect_over_stream(
                Box::new(c_tls),
                TargetAddr {
                    host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: 8443,
                },
            )
            .await
            .unwrap();
        tun_tls.write_all(b"obfs-tls").await.unwrap();
        tun_tls.shutdown().await.unwrap();
        got.clear();
        tun_tls.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"tls-ok");
        peer_tls.await.unwrap();
    }

    #[tokio::test]
    async fn udp_over_tcp_encodes_addresses_and_filters_spoofed_sources() {
        let upstream = SnellUpstream::from_node(&snell_node(4, true)).unwrap();
        let (client_io, mut server_io) = duplex(16 * 1024);
        let peer = tokio::spawn(async move {
            let mut client_salt = [0u8; SALT_LEN];
            server_io.read_exact(&mut client_salt).await.unwrap();
            let mut dec = SnellAead::new(4, TEST_PSK.as_bytes(), &client_salt).unwrap();
            assert_eq!(
                read_peer_chunk(&mut server_io, &mut dec).await.unwrap(),
                [0x01, 0x06, 0x00]
            );
            let pkt = read_peer_chunk(&mut server_io, &mut dec).await.unwrap();
            assert_eq!(
                pkt,
                [
                    &[0x01, 0x00, 0x04, 127, 0, 0, 1][..],
                    &5353u16.to_be_bytes()[..],
                    b"udp ping"
                ]
                .concat()
            );

            let server_salt = [0x55u8; SALT_LEN];
            let mut enc = SnellAead::new(4, TEST_PSK.as_bytes(), &server_salt).unwrap();
            let mut out = server_salt.to_vec();
            enc.seal_chunk(&[0x00], &mut out).unwrap();
            // Spoofed port 9999 must be ignored before delivering authentic 127.0.0.1:5353 reply
            let spoof = [
                &[0x04, 127, 0, 0, 1][..],
                &9999u16.to_be_bytes()[..],
                b"spoofed",
            ]
            .concat();
            enc.seal_chunk(&spoof, &mut out).unwrap();
            let valid = [
                &[0x04, 127, 0, 0, 1][..],
                &5353u16.to_be_bytes()[..],
                b"udp pong",
            ]
            .concat();
            enc.seal_chunk(&valid, &mut out).unwrap();
            server_io.write_all(&out).await.unwrap();
        });

        let session = upstream
            .open_udp_over_stream(
                Box::new(client_io),
                TargetAddr {
                    host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    port: 5353,
                },
            )
            .await
            .unwrap();
        session.send(b"udp ping").await.unwrap();
        assert_eq!(session.recv().await.unwrap(), b"udp pong");
        peer.await.unwrap();
    }
}
