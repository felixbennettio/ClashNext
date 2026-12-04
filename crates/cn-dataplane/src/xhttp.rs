//! XHTTP stream-one over verified HTTP/2.

#[cfg(test)]
mod tests;

use crate::{
    grpc::{open_http2, Http2Mode},
    outbound::{ConfigError, DialFailure},
    protocols::BoxStream,
};
use http::{header, uri::Authority, HeaderValue, Request, Uri, Version};
use ring::rand::{SecureRandom, SystemRandom};

#[derive(Clone, Debug)]
pub(crate) struct XhttpConfig {
    uri: Uri,
}

impl XhttpConfig {
    pub(crate) fn new(node: &str, host: &str, path: &str, mode: &str) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node}].xhttp-opts");
        if mode != "stream-one" {
            return Err(ConfigError::new(
                format!("{prefix}.mode"),
                "native XHTTP currently requires explicit stream-one mode",
            ));
        }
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
        Ok(Self { uri })
    }

    fn request(&self) -> Result<Request<()>, DialFailure> {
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
        Request::post(self.uri.clone())
            .version(Version::HTTP_2)
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::REFERER, referer)
            .body(())
            .map_err(|_| DialFailure::protocol())
    }

    pub(crate) async fn wrap(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        open_http2(stream, self.request()?, Http2Mode::Raw).await
    }
}
