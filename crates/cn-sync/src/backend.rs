//! Zero-knowledge atomic file, hosted HTTPS, and user-owned WebDAV backends for `CNS1` vaults.

use crate::{decrypt, encrypt, VaultError, MAX_VAULT_LEN, MIN_VAULT_LEN, PREFIX};
use parking_lot::Mutex;
use rand::{rngs::OsRng, RngCore};
use ring::constant_time::verify_slices_are_equal;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

mod webdav;
pub use webdav::{WebDavAuth, WebDavClient, WebDavEtag, WebDavWrite};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const SYNC_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("vault cryptographic or format error")]
    Vault(#[from] VaultError),
    #[error("invalid CNS1 vault envelope or digest mismatch")]
    InvalidVault,
    #[error("vault does not exist yet")]
    NotFound,
    #[error("vault revision conflict (If-Match mismatch)")]
    Conflict,
    #[error("unauthorized sync request")]
    Unauthorized,
    #[error("non-loopback sync requires https:// transport")]
    InsecureTransport,
    #[error("WebDAV sync requires https:// transport")]
    WebDavRequiresHttps,
    #[error("WebDAV server does not provide a usable strong ETag; cannot sync safely")]
    Unversioned,
    #[error("invalid sync endpoint or option")]
    InvalidEndpoint,
    #[error("sync HTTP server returned status {0}")]
    HttpStatus(u16),
    #[error("sync I/O failed")]
    Io,
}

pub fn webpki_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    store
}

/// Validates that `vault` has a well-formed `CNS1\x01` envelope within size bounds
/// and returns its lowercase SHA-256 hex digest.
pub fn verify_vault_envelope(vault: &[u8]) -> Result<String, SyncError> {
    validate_vault_envelope(vault)?;
    Ok(hex::encode(Sha256::digest(vault)))
}

fn validate_vault_envelope(vault: &[u8]) -> Result<(), SyncError> {
    if !(MIN_VAULT_LEN..=MAX_VAULT_LEN).contains(&vault.len()) || !vault.starts_with(PREFIX) {
        return Err(SyncError::InvalidVault);
    }
    Ok(())
}

/// Atomic local-disk / shared-container store for `CNS1` encrypted vaults.
pub struct LocalVaultStore {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl LocalVaultStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically writes an already-encrypted `CNS1` vault, optionally requiring the
    /// previous vault's SHA-256 hex digest to match `expected_prev_sha256` (`""` requires absent).
    pub fn put_vault(
        &self,
        vault: &[u8],
        expected_prev_sha256: Option<&str>,
    ) -> Result<String, SyncError> {
        let new_sha = verify_vault_envelope(vault)?;
        let _guard = self.write_lock.lock();

        if let Some(expected) = expected_prev_sha256 {
            let trimmed = expected.trim().trim_matches('"');
            match self.read_unlocked() {
                Ok((_, current_sha)) => {
                    if !current_sha.eq_ignore_ascii_case(trimmed) {
                        return Err(SyncError::Conflict);
                    }
                }
                Err(SyncError::NotFound) => {
                    if !trimmed.is_empty() {
                        return Err(SyncError::Conflict);
                    }
                }
                Err(e) => return Err(e),
            }
        }

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|_| SyncError::Io)?;

        let mut nonce = [0u8; 8];
        let _ = OsRng.try_fill_bytes(&mut nonce);
        let file_stem = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.cns");
        let tmp_path = parent.join(format!(
            ".{file_stem}.tmp.{}.{}",
            std::process::id(),
            hex::encode(nonce)
        ));

        let write_res = (|| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(vault)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(SyncError::Io);
        }
        Ok(new_sha)
    }

    pub fn get_vault(&self) -> Result<(Vec<u8>, String), SyncError> {
        let _guard = self.write_lock.lock();
        self.read_unlocked()
    }

    fn read_unlocked(&self) -> Result<(Vec<u8>, String), SyncError> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(SyncError::NotFound),
            Err(_) => return Err(SyncError::Io),
        };
        let mut buf = Vec::new();
        file.take(MAX_VAULT_LEN as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| SyncError::Io)?;
        let sha = verify_vault_envelope(&buf)?;
        Ok((buf, sha))
    }

    pub fn push_plaintext(
        &self,
        plaintext: &[u8],
        password: &[u8],
        expected_prev_sha256: Option<&str>,
    ) -> Result<String, SyncError> {
        let vault = encrypt(plaintext, password)?;
        self.put_vault(&vault, expected_prev_sha256)
    }

    pub fn pull_plaintext(&self, password: &[u8]) -> Result<(Vec<u8>, String), SyncError> {
        let (vault, sha) = self.get_vault()?;
        let plaintext = decrypt(&vault, password)?;
        Ok((plaintext, sha))
    }
}

struct HttpEndpoint {
    connect_host: String,
    connect_port: u16,
    host_header: String,
    request_path: String,
    tls: Option<(ServerName<'static>, TlsConnector)>,
}

impl HttpEndpoint {
    fn new(
        parsed: Url,
        roots: RootCertStore,
        allow_loopback_http: bool,
    ) -> Result<Self, SyncError> {
        let host_raw = parsed.host_str().ok_or(SyncError::InvalidEndpoint)?;
        let connect_host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or(SyncError::InvalidEndpoint)?;
        if port == 0 {
            return Err(SyncError::InvalidEndpoint);
        }

        let tls = match parsed.scheme() {
            "https" => {
                let server_name = if let Ok(ip) = connect_host.parse::<IpAddr>() {
                    ServerName::IpAddress(ip.into())
                } else {
                    ServerName::try_from(connect_host.clone())
                        .map_err(|_| SyncError::InvalidEndpoint)?
                };
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|_| SyncError::InvalidEndpoint)?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Some((server_name, TlsConnector::from(Arc::new(cfg))))
            }
            "http" if allow_loopback_http => {
                let ip: IpAddr = connect_host
                    .parse()
                    .map_err(|_| SyncError::InsecureTransport)?;
                if !ip.is_loopback() {
                    return Err(SyncError::InsecureTransport);
                }
                None
            }
            "http" => return Err(SyncError::WebDavRequiresHttps),
            _ => return Err(SyncError::InvalidEndpoint),
        };

        let host_header = match parsed.port() {
            Some(explicit) => format!("{host_raw}:{explicit}"),
            None => host_raw.to_owned(),
        };
        let mut request_path = parsed.path().to_owned();
        if request_path.is_empty() {
            request_path.push('/');
        }
        if let Some(q) = parsed.query() {
            request_path.push('?');
            request_path.push_str(q);
        }

        Ok(Self {
            connect_host,
            connect_port: port,
            host_header,
            request_path,
            tls,
        })
    }

    async fn open_stream(
        &self,
    ) -> Result<Box<dyn AsyncStream>, SyncError> {
        let addr_spec = if self.connect_host.contains(':') {
            format!("[{}]:{}", self.connect_host, self.connect_port)
        } else {
            format!("{}:{}", self.connect_host, self.connect_port)
        };
        let tcp = TcpStream::connect(&addr_spec)
            .await
            .map_err(|_| SyncError::Io)?;
        match &self.tls {
            Some((sni, connector)) => {
                let tls_stream = connector
                    .connect(sni.clone(), tcp)
                    .await
                    .map_err(|_| SyncError::Io)?;
                Ok(Box::new(tls_stream))
            }
            None => Ok(Box::new(tcp)),
        }
    }
}

/// Zero-knowledge HTTPS (or loopback-only HTTP) `PUT` / `GET` hosted vault sync client.
pub struct HttpVaultClient {
    endpoint: HttpEndpoint,
    bearer_token: Option<String>,
}

impl HttpVaultClient {
    pub fn new(url: &str, bearer_token: Option<String>) -> Result<Self, SyncError> {
        Self::with_roots(url, bearer_token, webpki_roots())
    }

    pub fn with_roots(
        raw_url: &str,
        bearer_token: Option<String>,
        roots: RootCertStore,
    ) -> Result<Self, SyncError> {
        if let Some(tok) = &bearer_token {
            if tok.is_empty() || tok.bytes().any(|b| b == b'\r' || b == b'\n') {
                return Err(SyncError::InvalidEndpoint);
            }
        }
        let parsed = Url::parse(raw_url).map_err(|_| SyncError::InvalidEndpoint)?;
        Ok(Self {
            endpoint: HttpEndpoint::new(parsed, roots, true)?,
            bearer_token,
        })
    }

    pub async fn put_vault(
        &self,
        vault: &[u8],
        expected_prev_sha256: Option<&str>,
    ) -> Result<String, SyncError> {
        let sha = verify_vault_envelope(vault)?;
        timeout(SYNC_IO_TIMEOUT, async {
            let mut stream = self.endpoint.open_stream().await?;
            let mut head = format!(
                "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-ClashNext-Vault-SHA256: {}\r\nConnection: close\r\n",
                self.endpoint.request_path,
                self.endpoint.host_header,
                vault.len(),
                sha
            );
            if let Some(tok) = &self.bearer_token {
                head.push_str("Authorization: Bearer ");
                head.push_str(tok);
                head.push_str("\r\n");
            }
            if let Some(expected) = expected_prev_sha256 {
                let clean = expected.trim().trim_matches('"');
                if clean.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'"') {
                    return Err(SyncError::InvalidEndpoint);
                }
                head.push_str(&format!("If-Match: \"{clean}\"\r\n"));
            }
            head.push_str("\r\n");

            stream.write_all(head.as_bytes()).await.map_err(|_| SyncError::Io)?;
            stream.write_all(vault).await.map_err(|_| SyncError::Io)?;
            stream.flush().await.map_err(|_| SyncError::Io)?;

            let (code, _, _) = read_http_response(&mut stream).await?;
            match code {
                200 | 201 | 204 => Ok(sha),
                401 | 403 => Err(SyncError::Unauthorized),
                409 | 412 => Err(SyncError::Conflict),
                other => Err(SyncError::HttpStatus(other)),
            }
        })
        .await
        .map_err(|_| SyncError::Io)?
    }

    pub async fn get_vault(&self) -> Result<(Vec<u8>, String), SyncError> {
        timeout(SYNC_IO_TIMEOUT, async {
            let mut stream = self.endpoint.open_stream().await?;
            let mut head = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
                self.endpoint.request_path, self.endpoint.host_header
            );
            if let Some(tok) = &self.bearer_token {
                head.push_str("Authorization: Bearer ");
                head.push_str(tok);
                head.push_str("\r\n");
            }
            head.push_str("\r\n");

            stream.write_all(head.as_bytes()).await.map_err(|_| SyncError::Io)?;
            stream.flush().await.map_err(|_| SyncError::Io)?;

            let (code, server_sha, body) = read_http_response(&mut stream).await?;
            match code {
                200 => {
                    let computed_sha = verify_vault_envelope(&body)?;
                    if let Some(expected) = server_sha {
                        if !computed_sha.eq_ignore_ascii_case(&expected) {
                            return Err(SyncError::InvalidVault);
                        }
                    }
                    Ok((body, computed_sha))
                }
                401 | 403 => Err(SyncError::Unauthorized),
                404 => Err(SyncError::NotFound),
                other => Err(SyncError::HttpStatus(other)),
            }
        })
        .await
        .map_err(|_| SyncError::Io)?
    }

    pub async fn push_plaintext(
        &self,
        plaintext: &[u8],
        password: &[u8],
        expected_prev_sha256: Option<&str>,
    ) -> Result<String, SyncError> {
        let vault = encrypt(plaintext, password)?;
        self.put_vault(&vault, expected_prev_sha256).await
    }

    pub async fn pull_plaintext(&self, password: &[u8]) -> Result<(Vec<u8>, String), SyncError> {
        let (vault, sha) = self.get_vault().await?;
        let plain = decrypt(&vault, password)?;
        Ok((plain, sha))
    }
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

async fn read_http_head(stream: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>, SyncError> {
    let mut head = Vec::with_capacity(512);
    let mut bounded = stream.take(MAX_HTTP_HEADER_BYTES as u64);
    loop {
        let start = head.len();
        bounded
            .read_until(b'\n', &mut head)
            .await
            .map_err(|_| SyncError::Io)?;
        if !head[start..].ends_with(b"\r\n") {
            return Err(SyncError::Io);
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn http_status(line: &[u8]) -> Result<u16, SyncError> {
    let mut parts = line.split(|&b| b == b' ');
    match (parts.next(), parts.next()) {
        (Some(b"HTTP/1.0" | b"HTTP/1.1"), Some(code))
            if code.len() == 3 && code.iter().all(u8::is_ascii_digit) =>
        {
            let code = code.iter().fold(0, |n, &b| n * 10 + u16::from(b - b'0'));
            if (100..=599).contains(&code) {
                return Ok(code);
            }
        }
        _ => {}
    }
    Err(SyncError::Io)
}

async fn read_http_response(
    stream: &mut Box<dyn AsyncStream>,
) -> Result<(u16, Option<String>, Vec<u8>), SyncError> {
    let mut stream = BufReader::new(stream);
    let buf = read_http_head(&mut stream).await?;
    let head = std::str::from_utf8(&buf).map_err(|_| SyncError::Io)?;
    let mut lines = head.split("\r\n");
    let code = http_status(lines.next().ok_or(SyncError::Io)?.as_bytes())?;
    let mut content_length: Option<usize> = None;
    let mut sha_hdr: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                let len = vt.parse::<usize>().map_err(|_| SyncError::Io)?;
                if len > MAX_VAULT_LEN {
                    return Err(SyncError::InvalidVault);
                }
                content_length = Some(len);
            } else if kt.eq_ignore_ascii_case("x-clashnext-vault-sha256") {
                sha_hdr = Some(vt.to_owned());
            }
        }
    }

    let body = read_vault_body(&mut stream, content_length).await?;
    Ok((code, sha_hdr, body))
}

async fn read_vault_body(
    stream: &mut (impl AsyncRead + Unpin),
    content_length: Option<usize>,
) -> Result<Vec<u8>, SyncError> {
    let limit = content_length.unwrap_or(MAX_VAULT_LEN + 1);
    if content_length.is_some_and(|n| n > MAX_VAULT_LEN) {
        return Err(SyncError::InvalidVault);
    }
    let mut body = Vec::new();
    stream
        .take(limit as u64)
        .read_to_end(&mut body)
        .await
        .map_err(|_| SyncError::Io)?;
    if body.len() > MAX_VAULT_LEN {
        return Err(SyncError::InvalidVault);
    }
    if content_length.is_some_and(|n| n != body.len()) {
        return Err(SyncError::Io);
    }
    Ok(body)
}

/// Zero-knowledge `CNS1` vault server refusing non-encrypted payloads and enforcing
/// optional constant-time Bearer token auth and `If-Match` concurrency control.
pub struct VaultSyncServer {
    listener: TcpListener,
    store: Arc<LocalVaultStore>,
    bearer_token: Option<String>,
    tls_acceptor: Option<TlsAcceptor>,
}

impl VaultSyncServer {
    pub async fn bind_loopback(
        addr: SocketAddr,
        store: Arc<LocalVaultStore>,
        bearer_token: Option<String>,
    ) -> io::Result<Self> {
        Self::bind_internal(addr, store, bearer_token, None).await
    }

    pub async fn bind_loopback_tls(
        addr: SocketAddr,
        store: Arc<LocalVaultStore>,
        bearer_token: Option<String>,
        server_config: Arc<ServerConfig>,
    ) -> io::Result<Self> {
        Self::bind_internal(addr, store, bearer_token, Some(TlsAcceptor::from(server_config))).await
    }

    async fn bind_internal(
        addr: SocketAddr,
        store: Arc<LocalVaultStore>,
        bearer_token: Option<String>,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VaultSyncServer requires a loopback bind address",
            ));
        }
        if bearer_token.as_deref().is_some_and(str::is_empty) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VaultSyncServer bearer token must not be empty when set",
            ));
        }
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            store,
            bearer_token,
            tls_acceptor,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            listener,
            store,
            bearer_token,
            tls_acceptor,
        } = self;
        let token_arc = bearer_token.map(Arc::<str>::from);
        let mut jobs = JoinSet::new();
        tokio::pin!(shutdown);
        let res = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                accepted = listener.accept(), if jobs.len() < 32 => {
                    match accepted {
                        Ok((tcp, peer)) if peer.ip().is_loopback() => {
                            let st = Arc::clone(&store);
                            let tok = token_arc.clone();
                            let tls = tls_acceptor.clone();
                            jobs.spawn(async move {
                                let _ = timeout(SYNC_IO_TIMEOUT, async move {
                                    let stream: Box<dyn AsyncStream> = match tls {
                                        Some(acc) => match acc.accept(tcp).await {
                                            Ok(s) => Box::new(s),
                                            Err(_) => return,
                                        },
                                        None => Box::new(tcp),
                                    };
                                    serve_vault_conn(stream, st, tok).await;
                                }).await;
                            });
                        }
                        Ok(_) => {},
                        Err(err) => break Err(err),
                    }
                }
            }
        };
        drop(listener);
        jobs.shutdown().await;
        res
    }
}

async fn serve_vault_conn(
    mut stream: Box<dyn AsyncStream>,
    store: Arc<LocalVaultStore>,
    expected_token: Option<Arc<str>>,
) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = send_vault_reply(&mut stream, "431 Request Header Fields Too Large", None, &[]).await;
            return;
        }
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let Ok(head) = std::str::from_utf8(&buf[..header_end]) else {
        let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
        return;
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let _path = parts.next().unwrap_or("");
    let ver = parts.next().unwrap_or("");
    if parts.next().is_some() || !matches!(ver, "HTTP/1.1" | "HTTP/1.0") {
        let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
        return;
    }

    let mut content_len: usize = 0;
    let mut auth_hdr: Option<&str> = None;
    let mut if_match: Option<&str> = None;
    let mut client_sha: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
            return;
        };
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("content-length") {
            let Ok(parsed) = vt.parse::<usize>() else {
                let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
                return;
            };
            if parsed > MAX_VAULT_LEN {
                let _ = send_vault_reply(&mut stream, "413 Payload Too Large", None, &[]).await;
                return;
            }
            content_len = parsed;
        } else if kt.eq_ignore_ascii_case("authorization") {
            auth_hdr = Some(vt);
        } else if kt.eq_ignore_ascii_case("if-match") {
            if_match = Some(vt);
        } else if kt.eq_ignore_ascii_case("x-clashnext-vault-sha256") {
            client_sha = Some(vt);
        }
    }

    if let Some(expected) = &expected_token {
        let ok = auth_hdr
            .filter(|h| h.len() >= 7 && h[..7].eq_ignore_ascii_case("bearer "))
            .map(|h| h[7..].trim().as_bytes())
            .is_some_and(|tok| verify_slices_are_equal(tok, expected.as_bytes()).is_ok());
        if !ok {
            let _ = send_vault_reply(&mut stream, "401 Unauthorized", None, &[]).await;
            return;
        }
    }

    match method {
        "GET" => match store.get_vault() {
            Ok((vault_bytes, sha)) => {
                let _ = send_vault_reply(&mut stream, "200 OK", Some(&sha), &vault_bytes).await;
            }
            Err(SyncError::NotFound) => {
                let _ = send_vault_reply(&mut stream, "404 Not Found", None, &[]).await;
            }
            Err(_) => {
                let _ = send_vault_reply(&mut stream, "500 Internal Server Error", None, &[]).await;
            }
        },
        "PUT" => {
            let mut body = buf[header_end..].to_vec();
            if body.len() > content_len {
                body.truncate(content_len);
            } else {
                while body.len() < content_len {
                    let need = (content_len - body.len()).min(chunk.len());
                    let Ok(n) = stream.read(&mut chunk[..need]).await else {
                        return;
                    };
                    if n == 0 {
                        let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
                        return;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            }
            let Ok(actual_sha) = verify_vault_envelope(&body) else {
                let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
                return;
            };
            if let Some(expected_body_sha) = client_sha {
                if !actual_sha.eq_ignore_ascii_case(expected_body_sha) {
                    let _ = send_vault_reply(&mut stream, "400 Bad Request", None, &[]).await;
                    return;
                }
            }
            match store.put_vault(&body, if_match) {
                Ok(new_sha) => {
                    let _ = send_vault_reply(&mut stream, "200 OK", Some(&new_sha), &[]).await;
                }
                Err(SyncError::Conflict) => {
                    let _ = send_vault_reply(&mut stream, "412 Precondition Failed", None, &[]).await;
                }
                Err(_) => {
                    let _ =
                        send_vault_reply(&mut stream, "500 Internal Server Error", None, &[]).await;
                }
            }
        }
        _ => {
            let _ = send_vault_reply(&mut stream, "405 Method Not Allowed", None, &[]).await;
        }
    }
}

async fn send_vault_reply(
    stream: &mut Box<dyn AsyncStream>,
    status: &'static str,
    sha256: Option<&str>,
    body: &[u8],
) -> io::Result<()> {
    let sha_headers = sha256
        .map(|s| format!("ETag: \"{s}\"\r\nX-ClashNext-Vault-SHA256: {s}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\n{sha_headers}Connection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_dns::test_pki::issue_localhost_chain;
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn https_zero_knowledge_sync_round_trips_and_enforces_cas_auth_and_envelope_bounds() {
        let vault_file = std::env::temp_dir().join(format!(
            "clashnext-sync-test-{}.cns",
            std::process::id()
        ));
        let _ = fs::remove_file(&vault_file);
        let store = Arc::new(LocalVaultStore::new(&vault_file));

        // Plaintext HTTP to non-loopback must fail closed before dialing!
        assert!(matches!(
            HttpVaultClient::new("http://198.51.100.10:8443/vault", None),
            Err(SyncError::InsecureTransport)
        ));

        let chain = issue_localhost_chain("sync.tls.test", [71u8; 32], [72u8; 32]);
        let server = VaultSyncServer::bind_loopback_tls(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&store),
            Some("sync-bearer-key".to_string()),
            chain.server_config(),
        )
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel();
        let srv_task = tokio::spawn(server.serve(async move {
            let _ = stop_rx.await;
        }));

        // Note: connect to 127.0.0.1 over HTTPS using IP SAN in `issue_localhost_chain`!
        let url = format!("https://127.0.0.1:{}/v1/vault", addr.port());
        let unauth_client =
            HttpVaultClient::with_roots(&url, None, chain.root_store()).unwrap();
        assert!(matches!(
            unauth_client.push_plaintext(b"secret-profile", b"pw-1", None).await,
            Err(SyncError::Unauthorized)
        ));

        let client = HttpVaultClient::with_roots(
            &url,
            Some("sync-bearer-key".to_string()),
            chain.root_store(),
        )
        .unwrap();

        // Initial push with `expected_prev_sha256 = Some("")` (require empty store)
        let rev1 = client
            .push_plaintext(b"proxies: []\nrules: ['MATCH,DIRECT']\n", b"master-pass", Some(""))
            .await
            .unwrap();
        assert_eq!(rev1.len(), 64);

        // Verify raw file on server disk is strictly `CNS1\x01` ciphertext and contains zero plaintext!
        let on_disk = fs::read(&vault_file).unwrap();
        assert!(on_disk.starts_with(b"CNS1\x01"));
        assert!(!String::from_utf8_lossy(&on_disk).contains("MATCH,DIRECT"));

        // Pull with wrong password fails authentication locally
        assert!(matches!(
            client.pull_plaintext(b"wrong-pass").await,
            Err(SyncError::Vault(VaultError))
        ));

        // Pull with right password recovers exact plaintext + rev1 SHA-256
        let (pulled, pulled_sha) = client.pull_plaintext(b"master-pass").await.unwrap();
        assert_eq!(pulled, b"proxies: []\nrules: ['MATCH,DIRECT']\n");
        assert_eq!(pulled_sha, rev1);

        // Stale CAS revision fails with `SyncError::Conflict` (`412 Precondition Failed`)
        assert!(matches!(
            client
                .push_plaintext(b"updated", b"master-pass", Some("0000000000000000000000000000000000000000000000000000000000000000"))
                .await,
            Err(SyncError::Conflict)
        ));

        // Matching CAS revision succeeds and advances revision
        let rev2 = client
            .push_plaintext(b"updated-v2", b"master-pass", Some(&rev1))
            .await
            .unwrap();
        assert_ne!(rev2, rev1);
        let (pulled2, _) = client.pull_plaintext(b"master-pass").await.unwrap();
        assert_eq!(pulled2, b"updated-v2");

        let _ = stop_tx.send(());
        srv_task.await.unwrap().unwrap();
        let _ = fs::remove_file(&vault_file);
    }
}
