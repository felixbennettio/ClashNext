//! Active HTTP/HTTPS outbound latency prober (`UrlTest` / `Fallback` / `SmartEwma` / `/delay`).

use crate::{
    outbound::{TargetAddr, TargetHost},
    protocols::BoxStream,
    runtime::ProxyRuntime,
    telemetry::FailureKind,
};
use cn_dns::resolver::tls_connector_from_roots;
use rustls::pki_types::ServerName;
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
    time::timeout,
};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProbeError {
    #[error("unknown proxy or group `{0}`")]
    UnknownTarget(String),
    #[error("invalid probe URL: {0}")]
    InvalidUrl(&'static str),
    #[error("probe rejected by policy")]
    Rejected,
    #[error("probe timed out")]
    TimedOut,
    #[error("outbound connection failed")]
    ConnectFailed,
    #[error("probe TLS handshake failed")]
    TlsFailed,
    #[error("probe HTTP response invalid or error status")]
    BadHttpResponse,
}

impl ProxyRuntime {
    /// Measures end-to-end HTTP/HTTPS latency (`ms >= 1`) through `target_name`
    /// (node or policy group) to `url_str`, updating telemetry RTT/EWMA and health.
    pub async fn probe_delay(
        &self,
        target_name: &str,
        url_str: &str,
        timeout_dur: Duration,
    ) -> Result<u64, ProbeError> {
        if timeout_dur.is_zero() {
            return Err(ProbeError::InvalidUrl("timeout must be positive"));
        }
        let parsed = Url::parse(url_str).map_err(|_| ProbeError::InvalidUrl("malformed URL"))?;
        let is_https = match parsed.scheme() {
            "http" => false,
            "https" => true,
            _ => return Err(ProbeError::InvalidUrl("only http:// and https:// are supported")),
        };
        let host_raw = parsed
            .host_str()
            .ok_or(ProbeError::InvalidUrl("missing URL host"))?;
        let port = parsed
            .port_or_known_default()
            .ok_or(ProbeError::InvalidUrl("missing URL port"))?;

        let unbracketed = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw);
        let parsed_ip = unbracketed.parse::<IpAddr>().ok();

        let default_port = if is_https { 443 } else { 80 };
        let host_header = if port == default_port {
            host_raw.to_owned()
        } else {
            format!("{host_raw}:{port}")
        };
        let mut path_and_query = parsed.path().to_owned();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let policy = self.policy_arc();
        if !policy.outbounds.has_target(target_name) {
            return Err(ProbeError::UnknownTarget(target_name.to_owned()));
        }

        let started = Instant::now();
        let probe_fut = async {
            let target_addr = match parsed_ip {
                Some(ip) => TargetAddr {
                    host: TargetHost::Ip(ip),
                    port,
                },
                None => TargetAddr {
                    host: TargetHost::Domain(host_raw),
                    port,
                },
            };

            let (stream, leaf_name, _leases) =
                self.dial_named_target(&policy, target_name, target_addr).await?;

            let mut app_stream: BoxStream = if is_https {
                let connector = tls_connector_from_roots(self.tls_roots_clone())
                    .map_err(|_| ProbeError::TlsFailed)?;
                let sni = match parsed_ip {
                    Some(ip) => ServerName::IpAddress(ip.into()),
                    None => ServerName::try_from(host_raw.to_owned())
                        .map_err(|_| ProbeError::InvalidUrl("invalid TLS SNI host"))?,
                };
                match connector.connect(sni, stream).await {
                    Ok(tls) => Box::new(tls),
                    Err(_) => {
                        if let Some(leaf) = &leaf_name {
                            self.telemetry()
                                .record_node_failure(leaf, FailureKind::ProtocolError);
                        }
                        return Err(ProbeError::TlsFailed);
                    }
                }
            } else {
                stream
            };

            let req = format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ClashNext-Probe/0.1\r\nConnection: close\r\n\r\n"
            );
            if app_stream.write_all(req.as_bytes()).await.is_err()
                || app_stream.flush().await.is_err()
            {
                if let Some(leaf) = &leaf_name {
                    self.telemetry()
                        .record_node_failure(leaf, FailureKind::GeneralFailure);
                }
                return Err(ProbeError::BadHttpResponse);
            }

            let mut head_buf = [0u8; 256];
            let mut filled = 0usize;
            while filled < head_buf.len() {
                match app_stream.read(&mut head_buf[filled..]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        filled += n;
                        if head_buf[..filled].windows(2).any(|w| w == b"\r\n") {
                            break;
                        }
                    }
                    Err(_) => {
                        if let Some(leaf) = &leaf_name {
                            self.telemetry()
                                .record_node_failure(leaf, FailureKind::GeneralFailure);
                        }
                        return Err(ProbeError::BadHttpResponse);
                    }
                }
            }
            let _ = app_stream.shutdown().await;

            let line_end = head_buf[..filled]
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(filled);
            let status_line = std::str::from_utf8(&head_buf[..line_end])
                .map_err(|_| ProbeError::BadHttpResponse)?;
            let mut parts = status_line.split_whitespace();
            let http_ver = parts.next().unwrap_or("");
            let code: u16 = parts
                .next()
                .and_then(|c| c.parse().ok())
                .ok_or(ProbeError::BadHttpResponse)?;
            if !http_ver.starts_with("HTTP/1.") || !(100..400).contains(&code) {
                if let Some(leaf) = &leaf_name {
                    self.telemetry()
                        .record_node_failure(leaf, FailureKind::GeneralFailure);
                }
                return Err(ProbeError::BadHttpResponse);
            }

            let rtt = started.elapsed();
            if let Some(leaf) = &leaf_name {
                self.telemetry().record_probe_rtt(leaf, rtt);
            }
            let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX).max(1);
            Ok(ms)
        };

        match timeout(timeout_dur, probe_fut).await {
            Ok(res) => res,
            Err(_) => {
                // Record timeout against top candidate leaf node if applicable
                if let Some(leaf) = self.primary_candidate_leaf(&policy, target_name) {
                    self.telemetry()
                        .record_node_failure(&leaf, FailureKind::TimedOut);
                }
                Err(ProbeError::TimedOut)
            }
        }
    }

    /// Spawns a periodic background task probing all leaf proxy nodes referenced by
    /// automated health groups (`Fallback`, `UrlTest`, `LoadBalance`, `SmartEwma`).
    pub fn spawn_health_prober(
        self: &Arc<Self>,
        interval: Duration,
        override_url: Option<String>,
    ) -> JoinHandle<()> {
        let rt = Arc::clone(self);
        let period = interval.max(Duration::from_millis(200));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            loop {
                ticker.tick().await;
                let targets = rt.policy_arc().outbounds.auto_probe_targets();
                for (node_name, group_url) in targets {
                    let url = override_url.as_deref().unwrap_or(group_url.as_str());
                    let _ = rt
                        .probe_delay(&node_name, url, Duration::from_secs(5))
                        .await;
                }
            }
        })
    }
}
