//! HTTP/1.x WebDAV transport for one user-owned encrypted object.

use super::{
    decrypt, encrypt, http_status, read_http_head, read_vault_body, validate_vault_envelope,
    webpki_roots, AsyncStream, HttpEndpoint, LocalVaultStore, SyncError, MAX_HTTP_HEADER_BYTES,
    MAX_VAULT_LEN, SYNC_IO_TIMEOUT,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::RootCertStore;
use std::fmt;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};
use url::Url;
use zeroize::Zeroizing;

const MAX_CREDENTIAL_BYTES: usize = 4096;
const MAX_CHUNK_LINE_BYTES: usize = 1024;

/// Credentials supplied separately from the WebDAV object URL and vault password.
pub struct WebDavAuth(Zeroizing<String>);

impl WebDavAuth {
    /// HTTP Basic with UTF-8 credentials; the username must not contain `:`.
    pub fn basic(username: &str, password: &str) -> Result<Self, SyncError> {
        if username.is_empty()
            || username.len().saturating_add(password.len()) >= MAX_CREDENTIAL_BYTES
            || username.contains(':')
            || username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
        {
            return Err(SyncError::InvalidEndpoint);
        }
        let pair = Zeroizing::new(format!("{username}:{password}"));
        let mut header = Zeroizing::new(String::from("Basic "));
        STANDARD.encode_string(pair.as_bytes(), &mut header);
        Ok(Self(header))
    }

    /// HTTP Bearer with an RFC 6750 token.
    pub fn bearer(token: &str) -> Result<Self, SyncError> {
        let unpadded = token.trim_end_matches('=');
        if token.len() > MAX_CREDENTIAL_BYTES
            || unpadded.is_empty()
            || !unpadded.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
            })
        {
            return Err(SyncError::InvalidEndpoint);
        }
        Ok(Self(Zeroizing::new(format!("Bearer {token}"))))
    }
}

impl fmt::Debug for WebDavAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebDavAuth([redacted])")
    }
}

/// An opaque strong HTTP entity tag, including its original quotes.
#[derive(Clone, PartialEq, Eq)]
pub struct WebDavEtag(Vec<u8>);

impl WebDavEtag {
    /// Reconstitutes a saved tag. Weak tags, lists, wildcards and unquoted values are rejected.
    pub fn from_bytes(tag: &[u8]) -> Option<Self> {
        if !(2..=MAX_HTTP_HEADER_BYTES).contains(&tag.len())
            || tag[0] != b'"'
            || tag[tag.len() - 1] != b'"'
            || !tag[1..tag.len() - 1]
                .iter()
                .all(|&b| matches!(b, 0x21 | 0x23..=0x7e | 0x80..=0xff))
        {
            return None;
        }
        Some(Self(tag.to_vec()))
    }

    /// Returns the original wire bytes, *not* a content digest. Keep them verbatim.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for WebDavEtag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebDavEtag([redacted])")
    }
}

/// Mandatory precondition for a WebDAV upload; there is no unconditional mode.
#[derive(Clone, Copy, Debug)]
pub enum WebDavWrite<'a> {
    /// Create this object only if it does not exist (`If-None-Match: *`).
    Create,
    /// Replace only the matching revision of this same object (`If-Match`).
    Update(&'a WebDavEtag),
}

/// A ciphertext-only WebDAV client. No ClashNext server is needed.
///
/// The parent collection must already exist. The origin must provide strong ETags on
/// GET and enforce conditional PUT atomically; a client cannot make a nonconforming
/// server safe. Credentials are sent only to the configured origin via verified TLS;
/// redirects are not followed. This client does not discover collections or use proxies.
pub struct WebDavClient {
    endpoint: HttpEndpoint,
    auth: Option<WebDavAuth>,
}

impl fmt::Debug for WebDavClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebDavClient { .. }")
    }
}

impl WebDavClient {
    /// Accepts an HTTPS object URL without userinfo, query or fragment.
    pub fn new(object_url: &str, auth: Option<WebDavAuth>) -> Result<Self, SyncError> {
        Self::with_roots(object_url, auth, webpki_roots())
    }

    /// Like [`Self::new`], with an explicit TLS trust store (e.g. for a private CA).
    pub fn with_roots(
        object_url: &str,
        auth: Option<WebDavAuth>,
        roots: RootCertStore,
    ) -> Result<Self, SyncError> {
        Self::from_url(object_url, auth, roots, false)
    }

    fn from_url(
        object_url: &str,
        auth: Option<WebDavAuth>,
        roots: RootCertStore,
        allow_loopback_http: bool,
    ) -> Result<Self, SyncError> {
        if object_url.len() > MAX_HTTP_HEADER_BYTES / 2
            || object_url
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\\'))
        {
            return Err(SyncError::InvalidEndpoint);
        }
        let (scheme, after_scheme) = object_url
            .split_once("://")
            .ok_or(SyncError::InvalidEndpoint)?;
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(SyncError::InvalidEndpoint);
        }
        // The URL parser can discard empty userinfo, so also check the raw authority.
        let authority = after_scheme.split('/').next().unwrap_or_default();
        let url = Url::parse(object_url).map_err(|_| SyncError::InvalidEndpoint)?;
        if authority.is_empty()
            || authority.contains('@')
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path().ends_with('/')
        {
            return Err(SyncError::InvalidEndpoint);
        }
        Ok(Self {
            endpoint: HttpEndpoint::new(url, roots, allow_loopback_http)?,
            auth,
        })
    }

    /// Uploads an already encrypted vault after checking its envelope and size.
    ///
    /// If a successful PUT omits a usable ETag, a fresh GET must return the same
    /// ciphertext and a strong ETag before a revision is returned. An error after
    /// sending PUT does not guarantee the remote object was unchanged; pull to
    /// reconcile before attempting any further update.
    pub async fn put_vault(
        &self,
        vault: &[u8],
        precondition: WebDavWrite<'_>,
    ) -> Result<WebDavEtag, SyncError> {
        validate_vault_envelope(vault)?;
        timeout(SYNC_IO_TIMEOUT, async {
            let response = self.request(Some((vault, precondition))).await?;
            match response.status {
                200 | 201 | 204 => {}
                401 | 403 => return Err(SyncError::Unauthorized),
                409 | 412 => return Err(SyncError::Conflict),
                other => return Err(SyncError::HttpStatus(other)),
            }
            if let Ok(etag) = response.revision() {
                return Ok(etag);
            }
            drop(response);
            match self.get_inner().await {
                Ok((current, etag)) if current == vault => Ok(etag),
                Ok(_) | Err(SyncError::NotFound) => Err(SyncError::Conflict),
                Err(err) => Err(err),
            }
        })
        .await
        .map_err(|_| SyncError::Io)?
    }

    /// Downloads bounded ciphertext with a valid CNS1 envelope and a strong revision.
    /// Use [`Self::pull_plaintext`] to also authenticate it with the vault password.
    pub async fn get_vault(&self) -> Result<(Vec<u8>, WebDavEtag), SyncError> {
        timeout(SYNC_IO_TIMEOUT, self.get_inner())
            .await
            .map_err(|_| SyncError::Io)?
    }

    async fn get_inner(&self) -> Result<(Vec<u8>, WebDavEtag), SyncError> {
        let mut response = self.request(None).await?;
        match response.status {
            200 => {}
            401 | 403 => return Err(SyncError::Unauthorized),
            404 => return Err(SyncError::NotFound),
            other => return Err(SyncError::HttpStatus(other)),
        }
        let etag = response.revision()?;
        let vault = response.read_body().await?;
        validate_vault_envelope(&vault)?;
        Ok((vault, etag))
    }

    /// Encrypts locally and uploads only the resulting CNS1 ciphertext.
    pub async fn push_plaintext(
        &self,
        plaintext: &[u8],
        password: &[u8],
        precondition: WebDavWrite<'_>,
    ) -> Result<WebDavEtag, SyncError> {
        let vault = encrypt(plaintext, password)?;
        self.put_vault(&vault, precondition).await
    }

    /// Downloads and authenticates locally without writing to disk.
    pub async fn pull_plaintext(
        &self,
        password: &[u8],
    ) -> Result<(Vec<u8>, WebDavEtag), SyncError> {
        let (vault, etag) = self.get_vault().await?;
        Ok((decrypt(&vault, password)?, etag))
    }

    /// Authenticates and restores ciphertext atomically into a local vault only if
    /// the local contents still match the expected SHA-256 (`""` requires absence).
    /// Returns the new *local* digest and the distinct *remote* ETag. Use the same
    /// `LocalVaultStore` instance for concurrent local writes to this path.
    pub async fn restore_to(
        &self,
        store: &LocalVaultStore,
        password: &[u8],
        expected_local_sha256: &str,
    ) -> Result<(String, WebDavEtag), SyncError> {
        let (vault, etag) = self.get_vault().await?;
        drop(Zeroizing::new(decrypt(&vault, password)?));
        let sha = store.put_vault(&vault, Some(expected_local_sha256))?;
        Ok((sha, etag))
    }

    async fn request(&self, put: Option<(&[u8], WebDavWrite<'_>)>) -> Result<Response, SyncError> {
        let method = if put.is_some() { "PUT" } else { "GET" };
        let mut head = Zeroizing::new(
            format!(
                "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\n",
                self.endpoint.request_path, self.endpoint.host_header,
            )
            .into_bytes(),
        );
        if let Some(auth) = &self.auth {
            head.extend_from_slice(b"Authorization: ");
            head.extend_from_slice(auth.0.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
        if let Some((vault, precondition)) = put {
            head.extend_from_slice(
                format!(
                    "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                    vault.len()
                )
                .as_bytes(),
            );
            match precondition {
                WebDavWrite::Create => head.extend_from_slice(b"If-None-Match: *\r\n"),
                WebDavWrite::Update(etag) => {
                    head.extend_from_slice(b"If-Match: ");
                    head.extend_from_slice(etag.as_bytes());
                    head.extend_from_slice(b"\r\n");
                }
            }
        }
        head.extend_from_slice(b"\r\n");
        if head.len() > MAX_HTTP_HEADER_BYTES {
            return Err(SyncError::InvalidEndpoint);
        }

        let mut stream = self.endpoint.open_stream().await?;
        stream.write_all(&head).await.map_err(|_| SyncError::Io)?;
        drop(head);
        if let Some((vault, _)) = put {
            stream.write_all(vault).await.map_err(|_| SyncError::Io)?;
        }
        stream.flush().await.map_err(|_| SyncError::Io)?;

        let mut reader = BufReader::new(stream);
        // Allow a small bounded number of informational responses, but never upgrade.
        for _ in 0..5 {
            let head = read_http_head(&mut reader).await?;
            let status_line = head.split(|&b| b == b'\n').next().ok_or(SyncError::Io)?;
            let status = http_status(status_line.strip_suffix(b"\r").ok_or(SyncError::Io)?)?;
            if status == 101 || status >= 200 {
                return Ok(Response {
                    status,
                    head,
                    reader,
                });
            }
        }
        Err(SyncError::Io)
    }
}

struct Response {
    status: u16,
    head: Vec<u8>,
    reader: BufReader<Box<dyn AsyncStream>>,
}

impl Response {
    fn revision(&self) -> Result<WebDavEtag, SyncError> {
        self.header(b"etag")
            .ok()
            .flatten()
            .and_then(WebDavEtag::from_bytes)
            .ok_or(SyncError::Unversioned)
    }

    fn header(&self, name: &[u8]) -> Result<Option<&[u8]>, SyncError> {
        let mut found = None;
        for line in self
            .head
            .split(|&b| b == b'\n')
            .skip(1)
            .take_while(|&l| l != b"\r")
        {
            let line = line.strip_suffix(b"\r").ok_or(SyncError::Io)?;
            let colon = line.iter().position(|&b| b == b':').ok_or(SyncError::Io)?;
            let key = &line[..colon];
            let value = &line[colon + 1..];
            if key.is_empty()
                || !key
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                || value.iter().any(|&b| b.is_ascii_control() && b != b'\t')
            {
                return Err(SyncError::Io);
            }
            if key.eq_ignore_ascii_case(name) && found.replace(trim_ows(value)).is_some() {
                return Err(SyncError::Io);
            }
        }
        Ok(found)
    }

    async fn read_body(&mut self) -> Result<Vec<u8>, SyncError> {
        if self
            .header(b"content-encoding")?
            .is_some_and(|s| !s.eq_ignore_ascii_case(b"identity"))
        {
            return Err(SyncError::Io);
        }
        let length = self.header(b"content-length")?;
        if let Some(transfer) = self.header(b"transfer-encoding")? {
            if !transfer.eq_ignore_ascii_case(b"chunked") || length.is_some() {
                return Err(SyncError::Io);
            }
            return read_chunked(&mut self.reader).await;
        }
        let length = length.map(parse_length).transpose()?;
        read_vault_body(&mut self.reader, length).await
    }
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some(b' ' | b'\t') = value.first() {
        value = &value[1..];
    }
    while let Some(b' ' | b'\t') = value.last() {
        value = &value[..value.len() - 1];
    }
    value
}

fn parse_length(bytes: &[u8]) -> Result<usize, SyncError> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(SyncError::Io);
    }
    std::str::from_utf8(bytes)
        .map_err(|_| SyncError::Io)?
        .parse()
        .map_err(|_| SyncError::InvalidVault)
}

async fn read_chunked(stream: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>, SyncError> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        read_bounded_line(stream, &mut line, MAX_CHUNK_LINE_BYTES).await?;
        // Chunk extensions do not affect framing. Only the hex length is used.
        let size = line.split(|&b| b == b';').next().ok_or(SyncError::Io)?;
        if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(SyncError::Io);
        }
        let size = usize::from_str_radix(std::str::from_utf8(size).map_err(|_| SyncError::Io)?, 16)
            .map_err(|_| SyncError::InvalidVault)?;
        if size == 0 {
            let mut budget = MAX_HTTP_HEADER_BYTES;
            loop {
                read_bounded_line(stream, &mut line, budget).await?;
                budget -= line.len() + 2;
                if line.is_empty() {
                    return Ok(body);
                }
            }
        }
        if size > MAX_VAULT_LEN - body.len() {
            return Err(SyncError::InvalidVault);
        }
        let count = (&mut *stream)
            .take(size as u64)
            .read_to_end(&mut body)
            .await
            .map_err(|_| SyncError::Io)?;
        let mut crlf = [0; 2];
        if count != size || stream.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
            return Err(SyncError::Io);
        }
    }
}

async fn read_bounded_line(
    stream: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<(), SyncError> {
    line.clear();
    stream
        .take(limit as u64)
        .read_until(b'\n', line)
        .await
        .map_err(|_| SyncError::Io)?;
    if !line.ends_with(b"\r\n") {
        return Err(SyncError::Io);
    }
    line.truncate(line.len() - 2);
    Ok(())
}

#[cfg(test)]
mod tests;
