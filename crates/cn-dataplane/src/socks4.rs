use crate::{
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{parse_node_endpoint, BoxStream, UpstreamEndpoint},
    telemetry::FailureKind,
    Reply,
};
use cn_ir::model::{OutboundNode, OutboundSettings};
use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
pub(crate) struct Socks4Upstream {
    endpoint: UpstreamEndpoint,
    user_id: Vec<u8>,
    remote_dns: bool,
}

impl Socks4Upstream {
    pub(crate) fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let (username, remote_dns) = match &node.settings {
            OutboundSettings::Socks {
                version: 4,
                username,
                password: None,
            } => (username, false),
            OutboundSettings::Socks4a { username } => (username, true),
            _ => {
                return Err(ConfigError::new(
                    format!("{prefix}.password"),
                    "SOCKS4 and SOCKS4a accept a user ID without a password",
                ));
            }
        };
        if node.udp || node.tls.as_ref().is_some_and(|tls| tls.enabled) {
            return Err(ConfigError::new(
                prefix,
                "SOCKS4 and SOCKS4a require plain TCP",
            ));
        }
        let user_id = username.as_deref().unwrap_or_default().as_bytes();
        if user_id.len() > 255 || user_id.contains(&0) {
            return Err(ConfigError::new(
                format!("{prefix}.username"),
                "invalid SOCKS4 user ID",
            ));
        }
        Ok(Self {
            endpoint: parse_node_endpoint(node, "SOCKS4")?,
            user_id: user_id.to_vec(),
            remote_dns,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn name(&self) -> &'static str {
        if self.remote_dns {
            "Socks4a"
        } else {
            "Socks4"
        }
    }

    pub(crate) async fn connect_over_stream(
        &self,
        mut stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        if target.port == 0 {
            return Err(DialFailure::protocol());
        }
        let (addr, domain) = match target.host {
            TargetHost::Ip(IpAddr::V4(ip)) if ip.octets()[..3] != [0, 0, 0] => (ip.octets(), None),
            TargetHost::Domain(domain)
                if self.remote_dns
                    && (1..=255).contains(&domain.len())
                    && domain.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    }) =>
            {
                ([0, 0, 0, 1], Some(domain))
            }
            _ => {
                return Err(DialFailure {
                    reply: Reply::AddressTypeNotSupported,
                    kind: FailureKind::ProtocolError,
                });
            }
        };
        let mut request = Vec::with_capacity(10 + self.user_id.len() + domain.map_or(0, str::len));
        request.extend_from_slice(&[4, 1]);
        request.extend_from_slice(&target.port.to_be_bytes());
        request.extend_from_slice(&addr);
        request.extend_from_slice(&self.user_id);
        request.push(0);
        if let Some(domain) = domain {
            request.extend_from_slice(domain.as_bytes());
            request.push(0);
        }
        stream
            .write_all(&request)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())?;
        let mut reply = [0; 8];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|_| DialFailure::protocol())?;
        match reply[..2] {
            [0, 90] => Ok(stream),
            [0, 91] => Err(DialFailure {
                reply: Reply::HostUnreachable,
                kind: FailureKind::HostUnreachable,
            }),
            [0, 92 | 93] => Err(DialFailure {
                reply: Reply::NotAllowed,
                kind: FailureKind::AuthenticationFailed,
            }),
            _ => Err(DialFailure::protocol()),
        }
    }
}
