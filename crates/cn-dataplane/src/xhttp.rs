//! XHTTP over verified HTTP/2.

mod packet_up;
#[cfg(test)]
mod tests;

use crate::{
    grpc::{open_http2, open_http2_split, Http2Mode},
    outbound::{ConfigError, DialFailure},
    protocols::BoxStream,
};
use http::{header, uri::Authority, HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, Version};
use ring::rand::{SecureRandom, SystemRandom};
use std::{collections::BTreeMap, fmt};

#[derive(Clone)]
pub(crate) struct XhttpConfig {
    uri: Uri,
    mode: Mode,
    headers: HeaderMap,
}

impl fmt::Debug for XhttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XhttpConfig").field("mode", &self.mode).finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

impl XhttpConfig {
    pub(crate) fn new(node: &str, host: &str, path: &str, mode: &str) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node}].xhttp-opts");
        let mode = match mode {
            "stream-one" => Mode::StreamOne,
            "stream-up" => Mode::StreamUp,
            "packet-up" | "auto" => Mode::PacketUp,
            _ => {
                return Err(ConfigError::new(
                    format!("{prefix}.mode"),
                    "unsupported XHTTP mode",
                ))
            }
        };
        if path.len() > 4096 || path.contains('#') {
            return Err(ConfigError::new(
                format!("{prefix}.path"),
                "invalid XHTTP path",
            ));
        }
        let authority: Authority = host
            .parse()
            .map_err(|_| ConfigError::new(format!("{prefix}.host"), "invalid XHTTP authority"))?;
        if authority.host().is_empty() || host.contains('@') {
            return Err(ConfigError::new(
                format!("{prefix}.host"),
                "invalid XHTTP authority",
            ));
        }
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(p, q)| (p, Some(q)));
        let mut normalized = String::with_capacity(path.len() + query.map_or(0, str::len) + 3);
        if !path.starts_with('/') {
            normalized.push('/');
        }
        normalized.push_str(path);
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        if let Some(query) = query.filter(|query| !query.is_empty()) {
            normalized.push('?');
            normalized.push_str(query);
        }
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(normalized)
            .build()
            .map_err(|_| ConfigError::new(format!("{prefix}.path"), "invalid XHTTP request URI"))?;
        Ok(Self { uri, mode, headers: HeaderMap::new() })
    }

    pub(crate) fn new_download(
        node: &str,
        host: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node}].xhttp-opts.download-settings");
        let mut config = Self::new(node, host, path, "stream-up").map_err(|_| {
            ConfigError::new(&prefix, "invalid XHTTP download authority or path")
        })?;
        let invalid = || ConfigError::new(format!("{prefix}.headers"), "invalid XHTTP download headers");
        let mut header_bytes = 0usize;
        for (name, value) in headers {
            let name: HeaderName = name.parse().map_err(|_| invalid())?;
            header_bytes = header_bytes.saturating_add(32 + name.as_str().len() + value.len());
            if header_bytes > 4096 || matches!(name.as_str(),
                "connection" | "proxy-connection" | "upgrade" | "keep-alive" | "transfer-encoding"
                    | "host" | "content-length" | "te" | "accept-encoding" | "referer")
                || config.headers.contains_key(&name)
            {
                return Err(invalid());
            }
            let mut value = HeaderValue::from_str(value).map_err(|_| invalid())?;
            value.set_sensitive(true);
            config.headers.insert(name, value);
        }
        Ok(config)
    }

    fn request(
        &self,
        method: Method,
        session_path: Option<&str>,
    ) -> Result<Request<()>, DialFailure> {
        let mut entropy = [0; 4];
        SystemRandom::new()
            .fill(&mut entropy)
            .map_err(|_| DialFailure::general())?;
        let len = 100 + (u32::from_be_bytes(entropy) % 901) as usize;
        let referer = format!(
            "https://{}{}?x_padding={}",
            self.uri.authority().ok_or_else(DialFailure::protocol)?,
            self.uri.path(),
            "X".repeat(len),
        );
        let mut referer = HeaderValue::from_str(&referer).map_err(|_| DialFailure::protocol())?;
        referer.set_sensitive(true);
        let uri = if let Some(session_path) = session_path {
            let mut parts = self.uri.clone().into_parts();
            let mut path = format!("{}{session_path}", self.uri.path());
            if let Some(query) = self.uri.query() {
                path.push('?');
                path.push_str(query);
            }
            parts.path_and_query = Some(path.parse().map_err(|_| DialFailure::protocol())?);
            Uri::from_parts(parts).map_err(|_| DialFailure::protocol())?
        } else {
            self.uri.clone()
        };
        let streaming_upload = method == Method::POST && !matches!(self.mode, Mode::PacketUp);
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .version(Version::HTTP_2)
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::REFERER, referer);
        if streaming_upload {
            request = request.header(header::CONTENT_TYPE, "application/grpc");
        }
        let mut request = request.body(()).map_err(|_| DialFailure::protocol())?;
        request.headers_mut().extend(self.headers.clone());
        Ok(request)
    }

    pub(crate) async fn wrap(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        self.wrap_split(stream, None).await
    }

    pub(crate) async fn wrap_split(
        &self,
        stream: BoxStream,
        download: Option<(&Self, BoxStream)>,
    ) -> Result<BoxStream, DialFailure> {
        if matches!(self.mode, Mode::StreamOne) {
            if download.is_some() {
                return Err(DialFailure::protocol());
            }
            return open_http2(stream, self.request(Method::POST, None)?, Http2Mode::Raw).await;
        }
        let session = uuid::Uuid::new_v4().to_string();
        let (download_config, download_stream) = match download {
            Some((config, stream)) => (config, Some(stream)),
            None => (self, None),
        };
        let get = download_config.request(Method::GET, Some(&session))?;
        match self.mode {
            Mode::StreamOne => unreachable!(),
            Mode::StreamUp => {
                let upload = self.request(Method::POST, Some(&session))?;
                open_http2_split(stream, upload, get, download_stream).await
            }
            Mode::PacketUp => packet_up::open(stream, self, session, get, download_stream).await,
        }
    }
}
