//! VMess AEAD client over a compiled stream transport.
//!
//! Wire format: https://www.v2fly.org/en_US/developer/protocols/vmess.html
//! AEAD header derivation: https://github.com/v2fly/v2ray-core/tree/master/proxy/vmess/aead

use crate::{
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{parse_node_endpoint, BoxStream, CompiledTls, UpstreamEndpoint},
    telemetry::FailureKind,
    ws::CompiledStreamTransport,
    Reply,
};
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use cn_ir::model::{OutboundNode, OutboundSettings, TransportOpts};
use md5::{Digest, Md5};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305},
    rand::{SecureRandom, SystemRandom},
};
use rustls::RootCertStore;
use sha2::Sha256;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake128Reader,
};
use std::{
    future::poll_fn,
    io,
    net::IpAddr,
    pin::Pin,
    task::{ready, Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::Mutex,
};
use uuid::Uuid;

const TAG_LEN: usize = 16;
const MAX_CHUNK_LEN: usize = 1 << 14;
const MAX_PADDING: usize = 63;
const CHUNK_STREAM: u8 = 0x01;
const CHUNK_MASKING: u8 = 0x04;
const GLOBAL_PADDING: u8 = 0x08;
const TCP: u8 = 0x01;
const UDP: u8 = 0x02;
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const AUTH_ID_KEY: &[u8] = b"AES Auth ID Encryption";
const REQUEST_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const REQUEST_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const REQUEST_KEY: &[u8] = b"VMess Header AEAD Key";
const REQUEST_IV: &[u8] = b"VMess Header AEAD Nonce";
const RESPONSE_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const RESPONSE_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const RESPONSE_KEY: &[u8] = b"AEAD Resp Header Key";
const RESPONSE_IV: &[u8] = b"AEAD Resp Header IV";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Security {
    AesGcm = 3,
    ChaCha = 4,
    None = 5,
}

impl Security {
    fn options(self) -> u8 {
        CHUNK_STREAM
            | CHUNK_MASKING
            | if self == Self::None {
                0
            } else {
                GLOBAL_PADDING
            }
    }
}

#[derive(Clone)]
pub struct VmessUpstream {
    endpoint: UpstreamEndpoint,
    command_key: [u8; 16],
    security: Security,
    tls: Option<CompiledTls>,
    transport: CompiledStreamTransport,
    udp_enabled: bool,
}

impl VmessUpstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::Vmess {
            uuid,
            alter_id,
            cipher,
            transport,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "expected VMess outbound settings",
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
        if *alter_id != 0 {
            return Err(ConfigError::new(
                format!("{prefix}.alterId"),
                "VMess AEAD requires alterId 0",
            ));
        }
        let security = match cipher.to_ascii_lowercase().as_str() {
            "auto" | "aes-128-gcm" => Security::AesGcm,
            "chacha20-poly1305" => Security::ChaCha,
            "none" => Security::None,
            _ => {
                return Err(ConfigError::new(
                    format!("{prefix}.cipher"),
                    "unsupported VMess security mode",
                ));
            }
        };
        let uuid = Uuid::parse_str(uuid)
            .map_err(|_| ConfigError::new(format!("{prefix}.uuid"), "invalid VMess UUID"))?;
        let endpoint = parse_node_endpoint(node, "VMess")?;
        let host = endpoint.host();
        let tls_opts = node.tls.as_ref().filter(|opts| opts.enabled);
        let transport =
            CompiledStreamTransport::from_opts(&node.name, &host, node.port, tls_opts, transport)?;
        let tls = tls_opts
            .map(|opts| {
                CompiledTls::from_opts_with_alpn(
                    &node.name,
                    &host,
                    opts,
                    roots,
                    transport.required_alpn(),
                )
            })
            .transpose()?;
        Ok(Self {
            endpoint,
            command_key: command_key(uuid.as_bytes()),
            security,
            tls,
            transport,
            udp_enabled: node.udp,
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
        target: &TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let (inner, read, write) = self.start(transport, target, TCP).await?;
        Ok(Box::new(VmessStream {
            inner,
            read,
            write,
            pending: Vec::new(),
            written: 0,
            closing: false,
            failed: false,
        }))
    }

    pub(crate) async fn open_udp_over_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr<'_>,
    ) -> Result<VmessUdp, DialFailure> {
        if !self.supports_udp() {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let (stream, read, write) = self.start(transport, target, UDP).await?;
        let (rx, tx) = tokio::io::split(stream);
        Ok(VmessUdp {
            rx: Mutex::new(UdpRead { stream: rx, read }),
            tx: Mutex::new(UdpWrite {
                stream: tx,
                write,
                usable: true,
            }),
        })
    }

    async fn start(
        &self,
        stream: BoxStream,
        target: &TargetAddr<'_>,
        command: u8,
    ) -> Result<(BoxStream, FrameReader, ChunkCodec), DialFailure> {
        let target = encode_target(target)?;
        let rng = SystemRandom::new();
        let mut entropy = [0u8; 61];
        rng.fill(&mut entropy).map_err(|_| DialFailure::general())?;
        let request = SessionKeys {
            iv: entropy[..16].try_into().unwrap(),
            key: entropy[16..32].try_into().unwrap(),
        };
        let marker = entropy[32];
        let nonce = entropy[37..45].try_into().unwrap();
        let padding = &entropy[46..46 + usize::from(entropy[45] & 0x0f)];
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DialFailure::general())?
            .as_secs();
        let auth_id = make_auth_id(
            &self.command_key,
            timestamp,
            entropy[33..37].try_into().unwrap(),
        );
        let header = request_header(request, marker, self.security, command, &target, padding);
        let wire = seal_request(&self.command_key, &auth_id, &nonce, &header)
            .map_err(|_| DialFailure::general())?;
        let response = request.response();
        let read = FrameReader::new(response, marker, self.security).map_err(dial_error)?;
        let write = ChunkCodec::new(request, self.security).map_err(dial_error)?;
        let stream = match &self.tls {
            Some(tls) => tls.wrap_stream(stream).await?,
            None => stream,
        };
        let mut stream = self.transport.wrap_stream(stream).await?;
        stream.write_all(&wire).await.map_err(dial_error)?;
        stream.flush().await.map_err(dial_error)?;
        Ok((stream, read, write))
    }
}

fn encode_target(target: &TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure::general());
    }
    let mut out = Vec::with_capacity(259);
    out.extend_from_slice(&target.port.to_be_bytes());
    match target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        TargetHost::Domain(name) => {
            if name.is_empty() || name.len() > 255 || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(DialFailure {
                    reply: Reply::AddressTypeNotSupported,
                    kind: FailureKind::ProtocolError,
                });
            }
            out.extend_from_slice(&[2, name.len() as u8]);
            out.extend_from_slice(name.as_bytes());
        }
        TargetHost::Ip(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(out)
}

fn command_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hash = Md5::new();
    Digest::update(&mut hash, uuid);
    Digest::update(&mut hash, CMD_KEY_SALT);
    hash.finalize().into()
}

// VMess wraps SHA-256 in HMAC under the root salt, then wraps that hash
// constructor in another HMAC for each path component in order.
fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut layers = [&[][..]; 4];
    layers[0] = b"VMess AEAD KDF";
    layers[1..1 + path.len()].copy_from_slice(path);
    nested_hmac(&layers[..path.len() + 1], &[key])
}

fn nested_hmac(layers: &[&[u8]], parts: &[&[u8]]) -> [u8; 32] {
    let Some((salt, lower)) = layers.split_last() else {
        let mut hash = Sha256::new();
        for part in parts {
            Digest::update(&mut hash, part);
        }
        return hash.finalize().into();
    };
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    // All VMess labels and binary path components fit in a SHA-256 block.
    for (i, &byte) in salt.iter().enumerate() {
        ipad[i] ^= byte;
        opad[i] ^= byte;
    }
    let mut inner_parts = [&[][..]; 5];
    inner_parts[0] = &ipad;
    inner_parts[1..=parts.len()].copy_from_slice(parts);
    let inner = nested_hmac(lower, &inner_parts[..parts.len() + 1]);
    nested_hmac(lower, &[&opad, &inner])
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5u32, |hash, &value| {
        (hash ^ u32::from(value)).wrapping_mul(0x0100_0193)
    })
}

fn make_auth_id(command_key: &[u8; 16], timestamp: u64, random: [u8; 4]) -> [u8; 16] {
    let mut block = [0; 16];
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(&random);
    let checksum = crc32(&block[..12]);
    block[12..].copy_from_slice(&checksum.to_be_bytes());
    let key = kdf(command_key, &[AUTH_ID_KEY]);
    let cipher = Aes128::new_from_slice(&key[..16]).expect("fixed AES-128 key size");
    let mut block = aes::Block::from(block);
    cipher.encrypt_block(&mut block);
    block.into()
}

#[derive(Clone, Copy)]
struct SessionKeys {
    key: [u8; 16],
    iv: [u8; 16],
}

impl SessionKeys {
    fn response(self) -> Self {
        Self {
            key: Sha256::digest(self.key)[..16].try_into().unwrap(),
            iv: Sha256::digest(self.iv)[..16].try_into().unwrap(),
        }
    }
}

fn request_header(
    session: SessionKeys,
    marker: u8,
    security: Security,
    command: u8,
    target: &[u8],
    padding: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(42 + target.len() + padding.len());
    out.push(1);
    out.extend_from_slice(&session.iv);
    out.extend_from_slice(&session.key);
    out.extend_from_slice(&[
        marker,
        security.options(),
        ((padding.len() as u8) << 4) | security as u8,
        0,
        command,
    ]);
    out.extend_from_slice(target);
    out.extend_from_slice(padding);
    out.extend_from_slice(&fnv1a(&out).to_be_bytes());
    out
}

fn header_cipher(key: &[u8], path: &[&[u8]]) -> Result<LessSafeKey, ring::error::Unspecified> {
    let key = kdf(key, path);
    Ok(LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16])?))
}

fn header_nonce(iv: &[u8], path: &[&[u8]]) -> Nonce {
    let iv = kdf(iv, path);
    Nonce::assume_unique_for_key(iv[..12].try_into().unwrap())
}

fn seal_request(
    command_key: &[u8; 16],
    auth_id: &[u8; 16],
    connection_nonce: &[u8; 8],
    header: &[u8],
) -> Result<Vec<u8>, ring::error::Unspecified> {
    let mut len = (header.len() as u16).to_be_bytes();
    let len_tag = header_cipher(command_key, &[REQUEST_LEN_KEY, auth_id, connection_nonce])?
        .seal_in_place_separate_tag(
            header_nonce(command_key, &[REQUEST_LEN_IV, auth_id, connection_nonce]),
            Aad::from(auth_id),
            &mut len,
        )?;
    let mut sealed_header = header.to_vec();
    header_cipher(command_key, &[REQUEST_KEY, auth_id, connection_nonce])?
        .seal_in_place_append_tag(
            header_nonce(command_key, &[REQUEST_IV, auth_id, connection_nonce]),
            Aad::from(auth_id),
            &mut sealed_header,
        )?;
    let mut wire = Vec::with_capacity(16 + 2 + TAG_LEN + 8 + sealed_header.len());
    wire.extend_from_slice(auth_id);
    wire.extend_from_slice(&len);
    wire.extend_from_slice(len_tag.as_ref());
    wire.extend_from_slice(connection_nonce);
    wire.extend_from_slice(&sealed_header);
    Ok(wire)
}

fn open_response<'a>(
    keys: SessionKeys,
    key_label: &[u8],
    iv_label: &[u8],
    data: &'a mut [u8],
) -> io::Result<&'a mut [u8]> {
    header_cipher(&keys.key, &[key_label])
        .and_then(|cipher| {
            cipher.open_in_place(header_nonce(&keys.iv, &[iv_label]), Aad::empty(), data)
        })
        .map_err(|_| invalid("invalid VMess response authentication"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn dial_error(error: io::Error) -> DialFailure {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => DialFailure::protocol(),
        _ => DialFailure::general(),
    }
}

struct ChunkCodec {
    mask: Shake128Reader,
    global_padding: bool,
    iv: [u8; 16],
    cipher: Option<LessSafeKey>,
    next_nonce: u32,
}

impl ChunkCodec {
    fn new(keys: SessionKeys, security: Security) -> io::Result<Self> {
        let mut shake = Shake128::default();
        Update::update(&mut shake, &keys.iv);
        let cipher = match security {
            Security::AesGcm => Some(UnboundKey::new(&AES_128_GCM, &keys.key)),
            Security::ChaCha => {
                let first = Md5::digest(keys.key);
                let second = Md5::digest(first);
                let mut key = [0u8; 32];
                key[..16].copy_from_slice(&first);
                key[16..].copy_from_slice(&second);
                Some(UnboundKey::new(&CHACHA20_POLY1305, &key))
            }
            Security::None => None,
        }
        .transpose()
        .map_err(|_| invalid("invalid VMess chunk key"))?
        .map(LessSafeKey::new);
        Ok(Self {
            mask: shake.finalize_xof(),
            global_padding: security.options() & GLOBAL_PADDING != 0,
            iv: keys.iv,
            cipher,
            next_nonce: 0,
        })
    }

    fn overhead(&self) -> usize {
        if self.cipher.is_some() {
            TAG_LEN
        } else {
            0
        }
    }

    fn max_payload(&self) -> usize {
        MAX_CHUNK_LEN - self.overhead() - if self.global_padding { MAX_PADDING } else { 0 }
    }

    fn mask_word(&mut self) -> u16 {
        let mut value = [0u8; 2];
        self.mask.read(&mut value);
        u16::from_be_bytes(value)
    }

    fn padding_len(&mut self) -> usize {
        if self.global_padding {
            usize::from(self.mask_word()) % (MAX_PADDING + 1)
        } else {
            0
        }
    }

    fn nonce(&mut self) -> io::Result<Nonce> {
        let counter =
            u16::try_from(self.next_nonce).map_err(|_| invalid("VMess chunk nonce exhausted"))?;
        self.next_nonce += 1;
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&counter.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn seal(&mut self, payload: &[u8], frame: &mut Vec<u8>) -> io::Result<()> {
        if payload.len() > self.max_payload() {
            return Err(invalid("VMess chunk exceeds the payload limit"));
        }
        // Reserve the final nonce for the authenticated end-of-stream frame.
        if self.cipher.is_some() && !payload.is_empty() && self.next_nonce >= u32::from(u16::MAX) {
            return Err(invalid("VMess chunk nonce exhausted"));
        }
        let padding = self.padding_len();
        let len = (payload.len() + self.overhead() + padding) as u16;
        frame.clear();
        frame.extend_from_slice(&(len ^ self.mask_word()).to_be_bytes());
        frame.extend_from_slice(payload);
        if self.cipher.is_some() {
            let nonce = self.nonce()?;
            let tag = self
                .cipher
                .as_ref()
                .unwrap()
                .seal_in_place_separate_tag(nonce, Aad::empty(), &mut frame[2..])
                .map_err(|_| invalid("VMess chunk sealing failed"))?;
            frame.extend_from_slice(tag.as_ref());
        }
        if padding != 0 {
            let end = frame.len();
            frame.resize(end + padding, 0);
            SystemRandom::new()
                .fill(&mut frame[end..])
                .map_err(|_| io::Error::other("VMess padding randomness unavailable"))?;
        }
        Ok(())
    }

    fn open(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.cipher.is_some() {
            let nonce = self.nonce()?;
            let plaintext = self
                .cipher
                .as_ref()
                .unwrap()
                .open_in_place(nonce, Aad::empty(), data)
                .map_err(|_| invalid("invalid VMess chunk authentication"))?;
            Ok(plaintext.len())
        } else {
            Ok(data.len())
        }
    }
}

#[derive(Clone, Copy)]
enum ReadPhase {
    ResponseLength,
    ResponseHeader,
    ChunkLength,
    Chunk { padding: usize },
    Payload { offset: usize },
    End,
    Failed,
}

struct FrameReader {
    phase: ReadPhase,
    response: SessionKeys,
    marker: u8,
    request_options: u8,
    codec: ChunkCodec,
    buf: Vec<u8>,
    filled: usize,
}

impl FrameReader {
    fn new(response: SessionKeys, marker: u8, security: Security) -> io::Result<Self> {
        Ok(Self {
            phase: ReadPhase::ResponseLength,
            response,
            marker,
            request_options: security.options(),
            codec: ChunkCodec::new(response, security)?,
            buf: vec![0; 2 + TAG_LEN],
            filled: 0,
        })
    }

    fn reset(&mut self, phase: ReadPhase, len: usize) {
        self.phase = phase;
        self.buf.resize(len, 0);
        self.filled = 0;
    }

    fn poll_frame<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        let result = self.poll_frame_inner(stream, cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.phase = ReadPhase::Failed;
        }
        result
    }

    fn poll_frame_inner<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        loop {
            match self.phase {
                ReadPhase::Payload { .. } => return Poll::Ready(Ok(true)),
                ReadPhase::End => return Poll::Ready(Ok(false)),
                ReadPhase::Failed => return Poll::Ready(Err(invalid("VMess reader failed"))),
                _ => {}
            }
            while self.filled < self.buf.len() {
                let mut read = ReadBuf::new(&mut self.buf[self.filled..]);
                ready!(Pin::new(&mut *stream).poll_read(cx, &mut read))?;
                if read.filled().is_empty() {
                    // A complete empty chunk is the VMess end-of-stream signal.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess frame",
                    )));
                }
                self.filled += read.filled().len();
            }
            match self.phase {
                ReadPhase::ResponseLength => {
                    let len = open_response(
                        self.response,
                        RESPONSE_LEN_KEY,
                        RESPONSE_LEN_IV,
                        &mut self.buf,
                    )?;
                    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                    if !(4..=4 + usize::from(u8::MAX)).contains(&len) {
                        return Poll::Ready(Err(invalid("invalid VMess response length")));
                    }
                    self.reset(ReadPhase::ResponseHeader, len + TAG_LEN);
                }
                ReadPhase::ResponseHeader => {
                    let header =
                        open_response(self.response, RESPONSE_KEY, RESPONSE_IV, &mut self.buf)?;
                    // Some peers echo the request options. The reuse bit is informational.
                    if header.len() != 4
                        || header[0] != self.marker
                        || (header[1] & !1 != 0 && header[1] != self.request_options)
                        || header[2..] != [0, 0]
                    {
                        return Poll::Ready(Err(invalid(
                            "unsupported or invalid VMess response header",
                        )));
                    }
                    self.reset(ReadPhase::ChunkLength, 2);
                }
                ReadPhase::ChunkLength => {
                    let padding = self.codec.padding_len();
                    let len = u16::from_be_bytes(self.buf[..2].try_into().unwrap());
                    let len = usize::from(len ^ self.codec.mask_word());
                    if len > MAX_CHUNK_LEN || len < self.codec.overhead() + padding {
                        return Poll::Ready(Err(invalid("invalid VMess chunk length")));
                    }
                    self.reset(ReadPhase::Chunk { padding }, len);
                }
                ReadPhase::Chunk { padding } => {
                    let encrypted_len = self.buf.len() - padding;
                    let len = self.codec.open(&mut self.buf[..encrypted_len])?;
                    self.buf.truncate(len);
                    if len == 0 {
                        self.phase = ReadPhase::End;
                        return Poll::Ready(Ok(false));
                    }
                    self.phase = ReadPhase::Payload { offset: 0 };
                    return Poll::Ready(Ok(true));
                }
                _ => unreachable!(),
            }
        }
    }
}

struct VmessStream {
    inner: BoxStream,
    read: FrameReader,
    write: ChunkCodec,
    pending: Vec<u8>,
    written: usize,
    closing: bool,
    failed: bool,
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if target.remaining() == 0 || !ready!(this.read.poll_frame(&mut this.inner, cx))? {
            return Poll::Ready(Ok(()));
        }
        let ReadPhase::Payload { offset } = this.read.phase else {
            unreachable!();
        };
        let end = offset + (this.read.buf.len() - offset).min(target.remaining());
        target.put_slice(&this.read.buf[offset..end]);
        if end == this.read.buf.len() {
            this.read.reset(ReadPhase::ChunkLength, 2);
        } else {
            this.read.phase = ReadPhase::Payload { offset: end };
        }
        Poll::Ready(Ok(()))
    }
}

impl VmessStream {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VMess writer failed",
            )));
        }
        while self.written < self.pending.len() {
            let result =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.written..]));
            match result {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess transport write returned zero",
                    )));
                }
                Ok(n) => self.written += n,
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    fn seal(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write
            .seal(payload, &mut self.pending)
            .inspect_err(|_| {
                self.failed = true;
            })
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closing {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VMess writer closed",
            )));
        }
        ready!(this.poll_pending(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(this.write.max_payload());
        this.seal(&data[..count])?;
        if let Poll::Ready(Err(err)) = this.poll_pending(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if !this.closing {
            this.closing = true;
            this.seal(&[])?;
            ready!(this.poll_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct VmessUdp {
    rx: Mutex<UdpRead>,
    tx: Mutex<UdpWrite>,
}

struct UdpRead {
    stream: ReadHalf<BoxStream>,
    read: FrameReader,
}

struct UdpWrite {
    stream: WriteHalf<BoxStream>,
    write: ChunkCodec,
    usable: bool,
}

impl VmessUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        let mut tx = self.tx.lock().await;
        // Empty frames are protocol EOF. Each datagram must fit in a single frame.
        if payload.is_empty() || payload.len() > tx.write.max_payload() {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        if !tx.usable {
            return Err(DialFailure::general());
        }
        // An interrupted write may already have sent part of a frame. Retire this half
        // on cancellation or I/O error instead of sending a new frame after it.
        tx.usable = false;
        let mut frame = Vec::new();
        tx.write.seal(payload, &mut frame).map_err(dial_error)?;
        tx.stream.write_all(&frame).await.map_err(dial_error)?;
        tx.stream.flush().await.map_err(dial_error)?;
        tx.usable = true;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut rx = self.rx.lock().await;
        let UdpRead { stream, read } = &mut *rx;
        if !poll_fn(|cx| read.poll_frame(stream, cx))
            .await
            .map_err(dial_error)?
        {
            return Err(DialFailure::general());
        }
        let packet = std::mem::take(&mut read.buf);
        read.reset(ReadPhase::ChunkLength, 2);
        Ok(packet)
    }
}

#[cfg(test)]
mod tests;
