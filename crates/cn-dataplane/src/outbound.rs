//! Validated static outbound table and SOCKS5 TCP CONNECT client.
//!
//! `DIRECT` stays restricted to loopback destinations in `lib.rs`; configured
//! `SOCKS5` upstreams must use explicit numeric endpoints and never fall back
//! to `DIRECT` on authentication, protocol, or transport failure.

use crate::Reply;
use cn_ir::model::{IrProfile, OutboundNode, OutboundSettings, RoutingMode};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const VERSION: u8 = 5;
const CONNECT: u8 = 1;
const NO_AUTH: u8 = 0;
const USER_PASS_AUTH: u8 = 2;
const AUTH_VERSION: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{path}: {reason}")]
pub struct ConfigError {
    pub path: String,
    pub reason: &'static str,
}

impl ConfigError {
    fn new(path: impl Into<String>, reason: &'static str) -> Self {
        Self {
            path: path.into(),
            reason,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetHost<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetAddr<'a> {
    pub host: TargetHost<'a>,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Credentials {
    username: String,
    password: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Upstream {
    endpoint: SocketAddr,
    auth: Option<Socks5Credentials>,
}

impl Socks5Upstream {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        if node.dialer_proxy.is_some() {
            return Err(ConfigError::new(
                format!("{prefix}.dialer-proxy"),
                "dialer-proxy chaining is not supported yet",
            ));
        }
        if node.tls.as_ref().is_some_and(|tls| tls.enabled) {
            return Err(ConfigError::new(
                format!("{prefix}.tls"),
                "TLS on SOCKS5 upstream is not supported yet",
            ));
        }
        if node.tfo || node.mptcp || node.interface_name.is_some() || node.routing_mark.is_some() {
            return Err(ConfigError::new(
                prefix,
                "custom socket options on SOCKS5 upstream are not supported yet",
            ));
        }
        let OutboundSettings::Socks {
            version,
            username,
            password,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "outbound protocol is not supported by this dataplane",
            ));
        };
        if *version != VERSION {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "only SOCKS5 upstreams are supported",
            ));
        }
        let ip: IpAddr = node.server.parse().map_err(|_| {
            ConfigError::new(
                format!("{prefix}.server"),
                "SOCKS5 upstream server must be a numeric IP address",
            )
        })?;
        if node.port == 0 || ip.is_unspecified() || ip.is_multicast() {
            return Err(ConfigError::new(
                format!("{prefix}.server"),
                "invalid SOCKS5 upstream endpoint",
            ));
        }
        let auth = match (username, password) {
            (None, None) => None,
            (Some(u), Some(p)) => {
                if !(1..=255).contains(&u.len()) || !(1..=255).contains(&p.len()) {
                    return Err(ConfigError::new(
                        prefix,
                        "SOCKS5 credentials must be 1..=255 bytes",
                    ));
                }
                Some(Socks5Credentials {
                    username: u.clone(),
                    password: p.clone(),
                })
            }
            _ => {
                return Err(ConfigError::new(
                    prefix,
                    "SOCKS5 authentication requires both username and password",
                ))
            }
        };
        Ok(Self {
            endpoint: SocketAddr::new(ip, node.port),
            auth,
        })
    }

    pub(crate) async fn connect(&self, target: TargetAddr<'_>) -> Result<TcpStream, Reply> {
        if target.port == 0 {
            return Err(Reply::GeneralFailure);
        }
        let mut request = Vec::with_capacity(262);
        request.extend_from_slice(&[VERSION, CONNECT, 0]);
        match target.host {
            TargetHost::Ip(IpAddr::V4(ip)) => {
                request.push(IPV4);
                request.extend_from_slice(&ip.octets());
            }
            TargetHost::Ip(IpAddr::V6(ip)) => {
                request.push(IPV6);
                request.extend_from_slice(&ip.octets());
            }
            TargetHost::Domain(name) => {
                let len = u8::try_from(name.len()).map_err(|_| Reply::AddressTypeNotSupported)?;
                if len == 0 || !name.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(Reply::AddressTypeNotSupported);
                }
                request.push(DOMAIN);
                request.push(len);
                request.extend_from_slice(name.as_bytes());
            }
        }
        request.extend_from_slice(&target.port.to_be_bytes());

        let mut stream = TcpStream::connect(self.endpoint)
            .await
            .map_err(crate::map_connect_error)?;

        let greeting: &[u8] = if self.auth.is_some() {
            &[VERSION, 2, NO_AUTH, USER_PASS_AUTH]
        } else {
            &[VERSION, 1, NO_AUTH]
        };
        stream
            .write_all(greeting)
            .await
            .map_err(|_| Reply::GeneralFailure)?;

        let mut choice = [0u8; 2];
        stream
            .read_exact(&mut choice)
            .await
            .map_err(|_| Reply::GeneralFailure)?;
        if choice[0] != VERSION {
            return Err(Reply::GeneralFailure);
        }
        match (choice[1], &self.auth) {
            (NO_AUTH, _) => {}
            (USER_PASS_AUTH, Some(creds)) => {
                let mut auth_frame =
                    Vec::with_capacity(3 + creds.username.len() + creds.password.len());
                auth_frame.push(AUTH_VERSION);
                auth_frame.push(creds.username.len() as u8);
                auth_frame.extend_from_slice(creds.username.as_bytes());
                auth_frame.push(creds.password.len() as u8);
                auth_frame.extend_from_slice(creds.password.as_bytes());
                stream
                    .write_all(&auth_frame)
                    .await
                    .map_err(|_| Reply::GeneralFailure)?;
                let mut status = [0u8; 2];
                stream
                    .read_exact(&mut status)
                    .await
                    .map_err(|_| Reply::GeneralFailure)?;
                if status[0] != AUTH_VERSION || status[1] != 0 {
                    return Err(Reply::NotAllowed);
                }
            }
            _ => return Err(Reply::NotAllowed),
        }

        stream
            .write_all(&request)
            .await
            .map_err(|_| Reply::GeneralFailure)?;
        read_connect_reply(&mut stream).await?;
        Ok(stream)
    }
}

async fn read_connect_reply(stream: &mut TcpStream) -> Result<(), Reply> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| Reply::GeneralFailure)?;
    let [version, reply_code, reserved, atyp] = header;
    if version != VERSION || reserved != 0 {
        return Err(Reply::GeneralFailure);
    }
    let tail_len = match atyp {
        IPV4 => 4 + 2,
        IPV6 => 16 + 2,
        DOMAIN => {
            let name_len = usize::from(
                stream
                    .read_u8()
                    .await
                    .map_err(|_| Reply::GeneralFailure)?,
            );
            name_len + 2
        }
        _ => return Err(Reply::GeneralFailure),
    };
    let mut discard = [0u8; 257];
    stream
        .read_exact(&mut discard[..tail_len])
        .await
        .map_err(|_| Reply::GeneralFailure)?;

    match reply_code {
        0 => Ok(()),
        2 => Err(Reply::NotAllowed),
        3 | 4 => Err(Reply::HostUnreachable),
        5 => Err(Reply::ConnectionRefused),
        7 => Err(Reply::CommandNotSupported),
        8 => Err(Reply::AddressTypeNotSupported),
        _ => Err(Reply::GeneralFailure),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RouteAction {
    Direct,
    Reject,
    Socks5(Socks5Upstream),
}

#[derive(Clone, Debug)]
pub struct OutboundTable {
    actions: HashMap<String, RouteAction>,
}

impl OutboundTable {
    /// Only permits `DIRECT` (loopback-bounded) and `REJECT`.
    pub fn direct_only() -> Self {
        let mut actions = HashMap::with_capacity(2);
        actions.insert("DIRECT".to_string(), RouteAction::Direct);
        actions.insert("REJECT".to_string(), RouteAction::Reject);
        Self { actions }
    }

    /// Compiles every route target referenced by `profile.rules` into a
    /// validated static action. Groups and unimplemented protocols fail before
    /// binding rather than degrading at runtime.
    pub fn from_profile(profile: &IrProfile) -> Result<Self, ConfigError> {
        if profile.mode != RoutingMode::Rule {
            return Err(ConfigError::new(
                "profile.mode",
                "proxy requires rule mode",
            ));
        }
        let mut table = Self::direct_only();
        for (index, rule) in profile.rules.iter().enumerate() {
            let target = rule.target.as_str();
            if table.actions.contains_key(target) {
                continue;
            }
            if profile.find_group(target).is_some() {
                return Err(ConfigError::new(
                    format!("rules[{index}].target"),
                    "proxy groups are not supported yet",
                ));
            }
            let Some(node) = profile.find_node(target) else {
                return Err(ConfigError::new(
                    format!("rules[{index}].target"),
                    "unknown route target",
                ));
            };
            let action = match &node.settings {
                OutboundSettings::Direct => {
                    if node.dialer_proxy.is_some()
                        || node.tfo
                        || node.mptcp
                        || node.interface_name.is_some()
                        || node.routing_mark.is_some()
                    {
                        return Err(ConfigError::new(
                            format!("proxies[{}]", node.name),
                            "custom socket options on DIRECT are not supported",
                        ));
                    }
                    RouteAction::Direct
                }
                OutboundSettings::Reject { .. } => RouteAction::Reject,
                OutboundSettings::Socks { .. } => {
                    RouteAction::Socks5(Socks5Upstream::from_node(node)?)
                }
                _ => {
                    return Err(ConfigError::new(
                        format!("proxies[{}].type", node.name),
                        "outbound protocol is not supported by this dataplane",
                    ))
                }
            };
            table.actions.insert(target.to_owned(), action);
        }
        Ok(table)
    }

    pub(crate) fn action(&self, name: &str) -> Option<&RouteAction> {
        self.actions.get(name)
    }

    pub(crate) fn ensure_not_listener(&self, listener: SocketAddr) -> io::Result<()> {
        for action in self.actions.values() {
            if let RouteAction::Socks5(upstream) = action {
                if upstream.endpoint() == listener {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SOCKS5 upstream points to listener",
                    ));
                }
            }
        }
        Ok(())
    }
}
