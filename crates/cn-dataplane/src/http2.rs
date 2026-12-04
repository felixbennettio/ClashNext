#[cfg(test)]
pub(crate) mod tests;

use crate::{
    grpc::{open_http2, Http2Mode},
    outbound::{ConfigError, DialFailure},
    protocols::BoxStream,
};
use http::{
    header, uri::Authority, HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, Version,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{collections::BTreeMap, fmt};

#[derive(Clone)]
pub(crate) struct H2Config {
    uris: Vec<Uri>,
    method: Method,
    headers: HeaderMap,
}

impl fmt::Debug for H2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2Config").finish_non_exhaustive()
    }
}

impl H2Config {
    pub(crate) fn new(
        node: &str,
        hosts: &[String],
        path: &str,
        method: Option<&str>,
        headers: &BTreeMap<String, Vec<String>>,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node}].h2-opts");
        if hosts.is_empty() || hosts.len() > 32 {
            return Err(ConfigError::new(&prefix, "HTTP/2 needs 1 to 32 hosts"));
        }
        let method: Method = method
            .unwrap_or("PUT")
            .parse()
            .map_err(|_| ConfigError::new(&prefix, "invalid HTTP/2 request method"))?;
        if method == Method::CONNECT {
            return Err(ConfigError::new(
                &prefix,
                "HTTP/2 stream uses a regular request method",
            ));
        }
        if !path.starts_with('/') || path.contains('#') || path.len() > 4096 {
            return Err(ConfigError::new(&prefix, "invalid HTTP/2 request path"));
        }
        let mut uris = Vec::with_capacity(hosts.len());
        for host in hosts {
            let authority: Authority = host
                .parse()
                .map_err(|_| ConfigError::new(&prefix, "invalid HTTP/2 authority"))?;
            if host.contains('@') || authority.host().is_empty() {
                return Err(ConfigError::new(&prefix, "invalid HTTP/2 authority"));
            }
            let uri = Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(path)
                .build()
                .map_err(|_| ConfigError::new(&prefix, "invalid HTTP/2 request URI"))?;
            uris.push(uri);
        }
        let mut out = HeaderMap::new();
        let mut header_bytes = 0usize;
        for (name, values) in headers {
            let name: HeaderName = name
                .parse()
                .map_err(|_| ConfigError::new(&prefix, "invalid HTTP/2 request header name"))?;
            if matches!(
                name.as_str(),
                "connection"
                    | "proxy-connection"
                    | "upgrade"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "host"
                    | "content-length"
                    | "te"
            ) {
                return Err(ConfigError::new(
                    &prefix,
                    "unsupported HTTP/2 request header",
                ));
            }
            for value in values {
                header_bytes = header_bytes.saturating_add(32 + name.as_str().len() + value.len());
                if header_bytes > 8192 {
                    return Err(ConfigError::new(
                        &prefix,
                        "HTTP/2 request headers exceed size limit",
                    ));
                }
                let value = HeaderValue::from_str(value).map_err(|_| {
                    ConfigError::new(&prefix, "invalid HTTP/2 request header value")
                })?;
                out.append(name.clone(), value);
            }
        }
        out.entry(header::ACCEPT_ENCODING)
            .or_insert(HeaderValue::from_static("identity"));
        Ok(Self {
            uris,
            method,
            headers: out,
        })
    }

    pub(crate) async fn wrap(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        let mut index = 0;
        if self.uris.len() > 1 {
            let mut bytes = [0; 4];
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| DialFailure::general())?;
            index = (u32::from_be_bytes(bytes) as usize) % self.uris.len();
        }
        let mut request = Request::new(());
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uris[index].clone();
        *request.version_mut() = Version::HTTP_2;
        *request.headers_mut() = self.headers.clone();
        open_http2(stream, request, Http2Mode::Raw).await
    }
}
