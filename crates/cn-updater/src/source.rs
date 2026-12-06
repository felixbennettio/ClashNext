use anyhow::{ensure, Context, Result};
use reqwest::{blocking::Client, header, redirect, StatusCode};
use std::{fs, io::Read, path::Path, time::Duration};
use url::{Host, Url};

pub enum Source<'a> {
    Offline(&'a Path),
    Remote {
        manifest_url: &'a str,
        allow_loopback_http: bool,
    },
}

pub(crate) enum Reader<'a> {
    File(&'a Path),
    Network(Client, Url),
}

fn manifest_url(input: &str, allow_loopback_http: bool) -> Result<Url> {
    let url = Url::parse(input).context("invalid manifest URL")?;
    let numeric_loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    ensure!(
        url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "manifest URL requires a host and forbids credentials or fragments"
    );
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && allow_loopback_http && numeric_loopback),
        "HTTPS required except for explicitly allowed numeric loopback HTTP"
    );
    Ok(url)
}

impl<'a> Source<'a> {
    pub(crate) fn reader(self) -> Result<Reader<'a>> {
        match self {
            Self::Offline(path) => Ok(Reader::File(path)),
            Self::Remote {
                manifest_url: input,
                allow_loopback_http,
            } => {
                let url = manifest_url(input, allow_loopback_http)?;
                let client = Client::builder()
                    .use_rustls_tls()
                    .no_proxy()
                    .redirect(redirect::Policy::none())
                    .no_gzip()
                    .connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(30))
                    .build()?;
                Ok(Reader::Network(client, url))
            }
        }
    }
}

impl Reader<'_> {
    // The caller has signature-verified and validated the asset as one ASCII filename.
    pub(crate) fn read(&self, asset: Option<&str>, limit: u64) -> Result<Vec<u8>> {
        match self {
            Self::File(path) => {
                let sibling = asset.map(|name| path.with_file_name(name));
                let file = sibling.as_deref().unwrap_or(path);
                read_file(file, limit).with_context(|| format!("read {}", file.display()))
            }
            Self::Network(client, manifest) => {
                let url = match asset {
                    Some(name) => manifest.join(name)?,
                    None => manifest.clone(),
                };
                ensure!(url.origin() == manifest.origin(), "cross-origin asset URL");
                let response = client
                    .get(url)
                    .header(header::ACCEPT_ENCODING, "identity")
                    .send()
                    .map_err(|e| e.without_url())
                    .context("fetch update")?;
                ensure!(
                    response.status() == StatusCode::OK,
                    "update server returned {}",
                    response.status()
                );
                if let Some(encoding) = response.headers().get(header::CONTENT_ENCODING) {
                    ensure!(
                        encoding.as_bytes().eq_ignore_ascii_case(b"identity"),
                        "encoded updates are unsupported"
                    );
                }
                if let Some(length) = response.content_length() {
                    ensure!(length <= limit, "response exceeds length limit");
                }
                bounded_read(response, limit)
            }
        }
    }
}

pub(crate) fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    bounded_read(open_file(path, limit)?, limit)
}

pub(crate) fn open_file(path: &Path, limit: u64) -> Result<fs::File> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected regular file"
    );
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        // Enforce the leaf-file restriction at open time as well. A FIFO swapped
        // in after the metadata check must not stall the updater holding the lock.
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        fs::File::from(open(path, flags, Mode::empty())?)
    };
    #[cfg(not(unix))]
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit,
        "file exceeds length limit or is not regular"
    );
    Ok(file)
}

fn bounded_read(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "update exceeds length limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_policy() {
        for url in [
            "http://localhost/m",
            "http://192.0.2.1/m",
            "file:///tmp/m",
            "https://u:p@example.test/m",
            "https://example.test/m#x",
        ] {
            assert!(manifest_url(url, true).is_err(), "{url}");
        }
        assert!(manifest_url("http://127.0.0.1/m", false).is_err());
        assert!(manifest_url("http://[::1]/m", true).is_ok());
        assert!(manifest_url("https://example.test/m", false).is_ok());
    }

    #[test]
    fn body_limit_applies_without_length_header() {
        assert!(bounded_read(&b"12345"[..], 4).is_err());
        assert_eq!(bounded_read(&b"1234"[..], 4).unwrap(), b"1234");
    }
}
