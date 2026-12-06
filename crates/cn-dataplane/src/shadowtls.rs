//! ShadowTLS TCP carriers. The version selects a distinct handshake and data format.

mod legacy;

use crate::{
    outbound::{ConfigError, DialFailure},
    protocols::{parse_node_endpoint, BoxStream, UpstreamEndpoint},
};
use cn_ir::model::{OutboundNode, OutboundSettings};
use ring::hmac;
use rustls::{pki_types::ServerName, RootCertStore};
use rustls_shadowtls::{ClientConfig, ClientConnection};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Cursor},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};

const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const TLS_HEADER: usize = 5;
const TAG: usize = 4;
const MAX_RECORD: usize = 18_432;
const MAX_WRITE: usize = 16_384 - TAG;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone)]
pub(crate) struct ShadowTls {
    endpoint: UpstreamEndpoint,
    server_name: ServerName<'static>,
    mode: Mode,
}

#[derive(Clone)]
enum Mode {
    Legacy(legacy::Legacy),
    V3 {
        config: Arc<ClientConfig>,
        password: Arc<[u8]>,
    },
}

impl ShadowTls {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let OutboundSettings::ShadowTls {
            version,
            password,
            handshake_sni,
        } = &node.settings
        else {
            return Err(error(node, "type", "expected ShadowTLS settings"));
        };
        if !(1..=3).contains(version) || node.udp {
            return Err(error(
                node,
                "type",
                "ShadowTLS requires version 1, 2, or 3 over TCP",
            ));
        }
        let mut alpn = &[][..];
        if let Some(tls) = &node.tls {
            if !tls.enabled
                || tls.skip_cert_verify
                || tls.reality.is_some()
                || tls.utls_fingerprint.is_some()
                || tls.ech_config.is_some()
                || tls.sni.as_deref().is_some_and(|sni| sni != handshake_sni)
            {
                return Err(error(
                    node,
                    "tls",
                    "ShadowTLS requires verified TLS with its handshake SNI",
                ));
            }
            alpn = &tls.alpn;
        }
        Self::compile(node, *version, handshake_sni, password, alpn, roots)
    }

    pub(crate) fn from_plugin(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Option<Self>, ConfigError> {
        let OutboundSettings::Shadowsocks {
            plugin,
            plugin_opts,
            ..
        } = &node.settings
        else {
            return Ok(None);
        };
        if plugin.as_deref() != Some("shadow-tls") {
            return Ok(None);
        }
        if node.udp
            || node.tls.is_some()
            || plugin_opts
                .keys()
                .any(|key| !matches!(key.as_str(), "host" | "password" | "version"))
        {
            return Err(error(
                node,
                "plugin-opts",
                "ShadowTLS plugin requires plain TCP with host, password, and version",
            ));
        }
        let version = match plugin_opts.get("version").map(String::as_str) {
            Some("1") => 1,
            Some("2") => 2,
            Some("3") => 3,
            _ => {
                return Err(error(
                    node,
                    "plugin-opts.version",
                    "expected ShadowTLS version 1, 2, or 3",
                ))
            }
        };
        let host = plugin_opts.get("host").ok_or_else(|| {
            error(
                node,
                "plugin-opts.host",
                "ShadowTLS requires a handshake SNI",
            )
        })?;
        let password = plugin_opts
            .get("password")
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                error(
                    node,
                    "plugin-opts.password",
                    "ShadowTLS requires a password",
                )
            })?;
        let alpn = if version < 3 {
            vec!["h2".into(), "http/1.1".into()]
        } else {
            Vec::new()
        };
        Self::compile(node, version, host, password, &alpn, roots).map(Some)
    }

    fn compile(
        node: &OutboundNode,
        version: u8,
        sni: &str,
        password: &str,
        alpn: &[String],
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        if version != 1 && password.is_empty() {
            return Err(error(node, "password", "ShadowTLS requires a password"));
        }
        let name = ServerName::try_from(sni.to_owned())
            .ok()
            .filter(|name| matches!(name, ServerName::DnsName(_)))
            .ok_or_else(|| {
                error(
                    node,
                    "sni",
                    "ShadowTLS requires a DNS name for certificate verification",
                )
            })?;
        if alpn
            .iter()
            .any(|protocol| protocol.is_empty() || protocol.len() > 255)
            || (version < 3
                && alpn
                    .iter()
                    .map(|protocol| 1 + protocol.len())
                    .sum::<usize>()
                    > 4096)
        {
            return Err(error(node, "alpn", "invalid ShadowTLS ALPN"));
        }
        let endpoint = parse_node_endpoint(node, "ShadowTLS")?;
        if version < 3 {
            let mode = legacy::Legacy::new(version, password, alpn, roots)
                .map_err(|_| error(node, "tls", "could not configure ShadowTLS handshake"))?;
            return Ok(Self {
                endpoint,
                server_name: name,
                mode: Mode::Legacy(mode),
            });
        }
        // This isolated rustls build signs the legacy session ID before updating its transcript.
        #[allow(deprecated)]
        let mut provider = rustls_shadowtls::crypto::ring::default_provider();
        // X25519 is broadly supported by TLS 1.3 handshake peers.
        provider
            .kx_groups
            .sort_by_key(|group| group.name() != rustls_shadowtls::NamedGroup::X25519);
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls_shadowtls::version::TLS13])
            .map_err(|_| error(node, "tls", "could not configure ShadowTLS TLS 1.3"))?
            .with_root_certificates(rustls_shadowtls::RootCertStore {
                roots: roots.roots.clone(),
            })
            .with_no_client_auth();
        let signing_key = key(password.as_bytes());
        config.set_shadowtls_session_id_signer(move |hello| {
            hmac::sign(&signing_key, hello).as_ref()[..TAG]
                .try_into()
                .expect("four byte tag")
        });
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Ok(Self {
            endpoint,
            server_name: name,
            mode: Mode::V3 {
                config: Arc::new(config),
                password: Arc::from(password.as_bytes()),
            },
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) async fn wrap(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        let handshake = async {
            match &self.mode {
                Mode::Legacy(mode) => mode.handshake(stream, self.server_name.clone()).await,
                Mode::V3 { config, password } => self
                    .handshake_v3(stream, config, password)
                    .await
                    .map(|io| Box::new(io) as BoxStream),
            }
        };
        timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| DialFailure::general())?
            .map_err(|_| DialFailure::protocol())
    }

    async fn handshake_v3(
        &self,
        mut stream: BoxStream,
        config: &Arc<ClientConfig>,
        password: &[u8],
    ) -> io::Result<ShadowStream> {
        let mut conn = ClientConnection::new(config.clone(), self.server_name.clone())
            .map_err(|_| invalid_record())?;
        let mut hello = Vec::with_capacity(38);
        let mut state: Option<HandshakeAuth> = None;
        let mut buffered = Vec::new();
        loop {
            while conn.wants_write() {
                buffered.clear();
                conn.write_tls(&mut buffered)?;
                stream.write_all(&buffered).await?;
            }
            stream.flush().await?;
            if !conn.is_handshaking() {
                break;
            }
            let mut header = [0; TLS_HEADER];
            stream.read_exact(&mut header).await?;
            let length = record_length(&header)?;
            buffered.clear();
            buffered.resize(TLS_HEADER + length, 0);
            buffered[..TLS_HEADER].copy_from_slice(&header);
            stream.read_exact(&mut buffered[TLS_HEADER..]).await?;
            if header[0] == HANDSHAKE && state.is_none() {
                let count = (38 - hello.len()).min(length);
                hello.extend_from_slice(&buffered[TLS_HEADER..TLS_HEADER + count]);
                if hello.len() == 38 {
                    if hello[0] != 2 {
                        return Err(invalid_record());
                    }
                    let random: [u8; 32] = hello[6..38].try_into().expect("server hello random");
                    if random == HELLO_RETRY_RANDOM {
                        hello.clear();
                    } else {
                        state = Some(HandshakeAuth::new(password, random));
                    }
                }
            } else if header[0] == APPLICATION_DATA {
                let auth = state.as_mut().ok_or_else(invalid_record)?;
                auth.unwrap_record(&mut buffered)?;
            }
            let cursor = &mut Cursor::new(&buffered);
            while cursor.position() < buffered.len() as u64 {
                if conn.read_tls(cursor)? == 0 {
                    return Err(invalid_record());
                }
                conn.process_new_packets().map_err(|_| invalid_record())?;
            }
        }
        let auth = state
            .filter(|state| state.authenticated)
            .ok_or_else(invalid_record)?;
        Ok(ShadowStream {
            stream,
            read: RecordReader::default(),
            framing: Framing::V3 {
                read_auth: RollingTag::new(password, &auth.random, b"S"),
                handshake_auth: Some(auth.tag),
                write_auth: RollingTag::new(password, &auth.random, b"C"),
            },
            write_buffer: Vec::new(),
            write_offset: 0,
            failed: false,
        })
    }
}

fn error(node: &OutboundNode, field: &str, message: &'static str) -> ConfigError {
    ConfigError::new(format!("proxies[{}].{field}", node.name), message)
}

fn invalid_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid ShadowTLS record or peer authentication",
    )
}

fn record_length(header: &[u8; TLS_HEADER]) -> io::Result<usize> {
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[1..3] != [3, 3] || length == 0 || length > MAX_RECORD {
        return Err(invalid_record());
    }
    Ok(length)
}

fn key(password: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password)
}

struct RollingTag(hmac::Context);

impl RollingTag {
    fn new(password: &[u8], random: &[u8], direction: &[u8]) -> Self {
        let mut context = hmac::Context::with_key(&key(password));
        context.update(random);
        context.update(direction);
        Self(context)
    }

    fn append(&mut self, data: &[u8], chained: bool) -> [u8; TAG] {
        self.0.update(data);
        let digest = self.0.clone().sign();
        let tag: [u8; TAG] = digest.as_ref()[..TAG].try_into().expect("four byte tag");
        if chained {
            self.0.update(&tag);
        }
        tag
    }

    fn verify(&mut self, tag_and_data: &[u8], chained: bool) -> bool {
        if tag_and_data.len() <= TAG {
            return false;
        }
        let (tag, data) = tag_and_data.split_at(TAG);
        let mut next = Self(self.0.clone());
        let expected = next.append(data, chained);
        #[allow(deprecated)]
        if ring::constant_time::verify_slices_are_equal(tag, &expected).is_err() {
            return false;
        }
        *self = next;
        true
    }
}

struct HandshakeAuth {
    random: [u8; 32],
    tag: RollingTag,
    mask: [u8; 32],
    authenticated: bool,
}

impl HandshakeAuth {
    fn new(password: &[u8], random: [u8; 32]) -> Self {
        let mut digest = Sha256::new();
        digest.update(password);
        digest.update(random);
        Self {
            random,
            tag: RollingTag::new(password, &random, b""),
            mask: digest.finalize().into(),
            authenticated: false,
        }
    }

    fn unwrap_record(&mut self, record: &mut Vec<u8>) -> io::Result<()> {
        if !self.tag.verify(&record[TLS_HEADER..], false) {
            return Err(invalid_record());
        }
        let len = record.len() - TAG;
        record.copy_within(TLS_HEADER + TAG.., TLS_HEADER);
        record.truncate(len);
        record[3..5].copy_from_slice(&((len - TLS_HEADER) as u16).to_be_bytes());
        for (byte, mask) in record[TLS_HEADER..]
            .iter_mut()
            .zip(self.mask.iter().cycle())
        {
            *byte ^= mask;
        }
        self.authenticated = true;
        Ok(())
    }
}

#[derive(Default)]
struct RecordReader {
    header: [u8; TLS_HEADER],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    offset: usize,
}

impl RecordReader {
    fn reset(&mut self) {
        self.header_read = 0;
        self.body_read = 0;
        self.body.clear();
        self.offset = 0;
    }

    fn poll_record(
        &mut self,
        mut stream: Pin<&mut BoxStream>,
        cx: &mut Context<'_>,
        v2: bool,
    ) -> Poll<io::Result<bool>> {
        while self.header_read < TLS_HEADER {
            let mut buf = ReadBuf::new(&mut self.header[self.header_read..]);
            ready!(stream.as_mut().poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(if self.header_read == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.header_read += buf.filled().len();
        }
        if self.body.is_empty() {
            if self.header[0] != APPLICATION_DATA {
                return Poll::Ready(Err(invalid_record()));
            }
            let length = if v2 && self.header[1..3] == [3, 3] {
                // Vectored writes in sing-shadowtls can occupy the full u16 length.
                usize::from(u16::from_be_bytes([self.header[3], self.header[4]]))
            } else {
                record_length(&self.header)?
            };
            self.body.resize(length, 0);
        }
        while self.body_read < self.body.len() {
            let mut buf = ReadBuf::new(&mut self.body[self.body_read..]);
            ready!(stream.as_mut().poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.body_read += buf.filled().len();
        }
        Poll::Ready(Ok(true))
    }
}

enum Framing {
    V2(legacy::V2),
    V3 {
        read_auth: RollingTag,
        handshake_auth: Option<RollingTag>,
        write_auth: RollingTag,
    },
}

struct ShadowStream {
    stream: BoxStream,
    read: RecordReader,
    framing: Framing,
    write_buffer: Vec<u8>,
    write_offset: usize,
    failed: bool,
}

impl AsyncRead for ShadowStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(invalid_record()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(error)) = this.poll_pending(cx) {
            return Poll::Ready(Err(error));
        }
        // TLS 1.3 session tickets may arrive between the handshake and the first data record.
        for _ in 0..16 {
            if this.read.offset == 0 {
                let v2 = matches!(this.framing, Framing::V2(_));
                match ready!(this.read.poll_record(Pin::new(&mut this.stream), cx, v2)) {
                    Ok(false) => return Poll::Ready(Ok(())),
                    Ok(true) => {}
                    Err(error) => {
                        this.failed = true;
                        return Poll::Ready(Err(error));
                    }
                }
                match &mut this.framing {
                    Framing::V2(auth) => match auth.discard(&this.read) {
                        Ok(true) => {
                            this.read.reset();
                            continue;
                        }
                        Ok(false) => {}
                        Err(error) => {
                            this.failed = true;
                            return Poll::Ready(Err(error));
                        }
                    },
                    Framing::V3 {
                        read_auth,
                        handshake_auth,
                        ..
                    } => {
                        if handshake_auth
                            .as_mut()
                            .is_some_and(|tag| tag.verify(&this.read.body, false))
                        {
                            this.read.reset();
                            continue;
                        }
                        *handshake_auth = None;
                        if !read_auth.verify(&this.read.body, true) {
                            this.failed = true;
                            return Poll::Ready(Err(invalid_record()));
                        }
                        this.read.offset = TAG;
                    }
                }
            }
            let count = out.remaining().min(this.read.body.len() - this.read.offset);
            out.put_slice(&this.read.body[this.read.offset..this.read.offset + count]);
            this.read.offset += count;
            if this.read.offset == this.read.body.len() {
                this.read.reset();
            }
            return Poll::Ready(Ok(()));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl ShadowStream {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_record()));
        }
        while self.write_offset < self.write_buffer.len() {
            match ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.write_buffer[self.write_offset..])
            ) {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(count) => self.write_offset += count,
                Err(error) => {
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.write_buffer.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ShadowStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max = match &this.framing {
            Framing::V2(auth) => 16_384 - auth.prefix.as_ref().map_or(0, |p| p.len()),
            Framing::V3 { .. } => MAX_WRITE,
        };
        let data = &data[..data.len().min(max)];
        this.write_buffer
            .extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        this.write_buffer.extend_from_slice(&[0, 0]);
        match &mut this.framing {
            Framing::V2(auth) => {
                if let Some(prefix) = auth.prefix.take() {
                    this.write_buffer.extend_from_slice(&prefix);
                }
            }
            Framing::V3 { write_auth, .. } => this
                .write_buffer
                .extend_from_slice(&write_auth.append(data, true)),
        }
        let len = (this.write_buffer.len() - TLS_HEADER + data.len()) as u16;
        this.write_buffer[3..5].copy_from_slice(&len.to_be_bytes());
        this.write_buffer.extend_from_slice(data);
        // Drive the buffer here so callers can read a reply before an explicit flush.
        if let Poll::Ready(Err(error)) = this.poll_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.failed {
            ready!(this.poll_pending(cx))?;
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
