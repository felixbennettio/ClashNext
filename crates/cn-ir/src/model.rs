use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineTier {
    /// Executed directly inside ClashNext's zero-GC native Rust fast-path.
    RustNative,
    /// Routed via out-of-process Mihomo / Sing-box bridge provider (Direct Edition).
    BridgeProvider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtocolKind {
    Direct,
    Reject,
    RejectDrop,
    Http,
    Socks4,
    Socks4a,
    Socks5,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    Tuic,
    AnyTls,
    ShadowTls,
    NaiveProxy,
    Mieru,
    Juicity,
    Masque,
    Ssh,
    WireGuard,
    AmneziaWg,
    Tailscale,
}

impl ProtocolKind {
    pub fn display_badge(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::RejectDrop => "REJECT-DROP",
            Self::Http => "HTTP",
            Self::Socks4 => "SOCKS4",
            Self::Socks4a => "SOCKS4A",
            Self::Socks5 => "SOCKS5",
            Self::Shadowsocks => "SS",
            Self::ShadowsocksR => "SSR",
            Self::Snell => "SNELL",
            Self::Vmess => "VMESS",
            Self::Vless => "VLESS",
            Self::Trojan => "TROJAN",
            Self::Hysteria => "HY1",
            Self::Hysteria2 => "HY2",
            Self::Tuic => "TUIC",
            Self::AnyTls => "ANYTLS",
            Self::ShadowTls => "SHADOWTLS",
            Self::NaiveProxy => "NAIVE",
            Self::Mieru => "MIERU",
            Self::Juicity => "JUICITY",
            Self::Masque => "MASQUE",
            Self::Ssh => "SSH",
            Self::WireGuard => "WG",
            Self::AmneziaWg => "AWG",
            Self::Tailscale => "TAILSCALE",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VlessPacketEncoding {
    Fixed,
    #[default]
    Xudp,
    PacketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TransportOpts {
    #[default]
    Tcp,
    Ws {
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        max_early_data: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        early_data_header_name: Option<String>,
    },
    Grpc {
        service_name: String,
    },
    GrpcPath {
        path: String,
    },
    HttpUpgrade {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, Vec<String>>,
    },
    Xhttp {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default = "default_xhttp_mode")]
        mode: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        download: Option<Box<XhttpDownloadOpts>>,
    },
    H2 {
        path: String,
        #[serde(default)]
        hosts: Vec<String>,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, Vec<String>>,
    },
}

fn default_xhttp_mode() -> String {
    "auto".to_string()
}

/// Optional overrides for the separate XHTTP download connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct XhttpDownloadOpts {
    pub server: Option<String>,
    pub port: Option<u16>,
    pub tls: Option<bool>,
    pub sni: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: Option<bool>,
    pub reality: Option<RealityOpts>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityOpts {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub spider_x: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TlsOpts {
    pub enabled: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub utls_fingerprint: Option<String>,
    #[serde(default)]
    pub ech_config: Option<String>,
    #[serde(default)]
    pub reality: Option<RealityOpts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgOpts {
    /// Junk packet count before handshake initiation.
    pub jc: u16,
    /// Minimum junk packet byte size.
    pub jmin: u16,
    /// Maximum junk packet byte size.
    pub jmax: u16,
    /// Handshake initiation random prefix padding bytes.
    pub s1: u16,
    /// Handshake response random prefix padding bytes.
    pub s2: u16,
    /// Custom WireGuard message type magic headers (H1..=H4).
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
}

impl Default for AmneziaWgOpts {
    fn default() -> Self {
        Self {
            jc: 4,
            jmin: 40,
            jmax: 70,
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "kebab-case")]
pub enum OutboundSettings {
    Direct,
    Reject {
        #[serde(default)]
        drop_silently: bool,
    },
    Http {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Socks {
        #[serde(default = "default_socks_version")]
        version: u8,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    Socks4a {
        #[serde(default)]
        username: Option<String>,
    },
    Shadowsocks {
        cipher: String,
        password: String,
        #[serde(default)]
        plugin: Option<String>,
        #[serde(default)]
        plugin_opts: BTreeMap<String, String>,
    },
    ShadowsocksR {
        cipher: String,
        password: String,
        #[serde(rename = "ssr_protocol")]
        protocol: String,
        #[serde(default)]
        protocol_param: String,
        obfs: String,
        #[serde(default)]
        obfs_param: String,
    },
    Snell {
        psk: String,
        #[serde(default)]
        quic: bool,
        #[serde(default = "default_snell_version")]
        version: u8,
        #[serde(default)]
        obfs: Option<String>,
        /// Omitted hosts use the obfuscator's default (`bing.com` in Mihomo).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_host: Option<String>,
        #[serde(default)]
        reuse: bool,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
        #[serde(default)]
        transport: TransportOpts,
    },
    Vless {
        uuid: String,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        packet_encoding: VlessPacketEncoding,
        #[serde(default)]
        transport: TransportOpts,
    },
    Trojan {
        password: String,
        #[serde(default)]
        transport: TransportOpts,
    },
    Hysteria {
        auth_str: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_base64: Option<String>,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default = "default_up_mbps")]
        up_mbps: u32,
        #[serde(default = "default_down_mbps")]
        down_mbps: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port_hopping: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hop_interval_secs: Option<u32>,
    },
    Hysteria2 {
        password: String,
        #[serde(default)]
        obfs_salamander: Option<String>,
        #[serde(default)]
        up_mbps: Option<u32>,
        #[serde(default)]
        down_mbps: Option<u32>,
        #[serde(default)]
        port_hopping: Option<String>,
        #[serde(default = "default_hop_interval")]
        hop_interval_secs: u32,
    },
    Tuic {
        #[serde(default = "default_tuic_version")]
        version: u8,
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        token: Option<String>,
        #[serde(default = "default_bbr")]
        congestion_control: String,
        #[serde(default = "default_native_udp")]
        udp_relay_mode: String,
        #[serde(default)]
        zero_rtt: bool,
    },
    AnyTls {
        password: String,
        #[serde(default)]
        padding_scheme: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idle_session_check_interval_secs: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idle_session_timeout_secs: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_idle_session: Option<u8>,
    },
    ShadowTls {
        #[serde(default = "default_shadowtls_version")]
        version: u8,
        password: String,
        handshake_sni: String,
    },
    NaiveProxy {
        username: String,
        password: String,
        #[serde(default)]
        quic: bool,
        #[serde(default = "default_true")]
        padding: bool,
    },
    Mieru {
        username: String,
        password: String,
        /// Empty for a single port. A range uses zero in `OutboundNode::port`.
        #[serde(default)]
        port_range: String,
        #[serde(default = "default_mieru_transport")]
        transport: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplexing: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake_mode: Option<String>,
    },
    Juicity {
        uuid: String,
        password: String,
        #[serde(default = "default_bbr")]
        congestion_control: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pinned_certchain_sha256: Option<String>,
    },
    Masque {
        endpoint_url: String,
        #[serde(default)]
        connect_ip: bool,
        #[serde(default)]
        auth_token: Option<String>,
    },
    Ssh {
        username: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        host_keys: Vec<String>,
        #[serde(default)]
        private_key_passphrase: Option<String>,
    },
    WireGuard {
        private_key: String,
        peer_public_key: String,
        #[serde(default)]
        preshared_key: Option<String>,
        local_ipv4: String,
        #[serde(default)]
        allowed_ips: Vec<String>,
        #[serde(default)]
        local_ipv6: Option<String>,
        #[serde(default = "default_wg_mtu")]
        mtu: u16,
        #[serde(default = "default_wg_keepalive")]
        keepalive_secs: u16,
        /// Cloudflare WARP 3-byte client-id header.
        #[serde(default)]
        reserved: Option<[u8; 3]>,
        /// Optional AmneziaWG 1.5 obfuscation envelope.
        #[serde(default)]
        amnezia: Option<AmneziaWgOpts>,
    },
    Tailscale {
        #[serde(default = "default_tailscale_control")]
        control_url: String,
        #[serde(default)]
        auth_key: Option<String>,
        hostname: String,
        #[serde(default)]
        exit_node: Option<String>,
        #[serde(default = "default_true")]
        accept_routes: bool,
        #[serde(default = "default_true")]
        magic_dns: bool,
    },
}

fn default_mieru_transport() -> String {
    "TCP".into()
}

fn default_socks_version() -> u8 {
    5
}
fn default_snell_version() -> u8 {
    4
}
fn default_vmess_cipher() -> String {
    "auto".to_string()
}
pub(crate) fn default_up_mbps() -> u32 {
    50
}
pub(crate) fn default_down_mbps() -> u32 {
    200
}
pub fn default_hop_interval() -> u32 {
    30
}
fn default_tuic_version() -> u8 {
    5
}
fn default_bbr() -> String {
    "bbr".to_string()
}
fn default_native_udp() -> String {
    "native".to_string()
}
fn default_shadowtls_version() -> u8 {
    3
}

pub const SHADOWTLS_PLUGIN: &str = "shadow-tls";

pub(crate) fn is_shadowtls_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|byte| !byte.is_ascii_digit()))
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn default_true() -> bool {
    true
}
fn default_wg_mtu() -> u16 {
    1420
}
fn default_wg_keepalive() -> u16 {
    25
}
pub(crate) fn default_tailscale_control() -> String {
    "https://controlplane.tailscale.com".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundNode {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub tfo: bool,
    #[serde(default)]
    pub mptcp: bool,
    #[serde(default)]
    pub tls: Option<TlsOpts>,
    /// Upstream proxy/group name for multi-hop proxy chaining (`A -> B -> Target`).
    #[serde(default)]
    pub dialer_proxy: Option<String>,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    pub settings: OutboundSettings,
}

impl OutboundNode {
    pub fn direct() -> Self {
        Self {
            name: "DIRECT".to_string(),
            server: String::new(),
            port: 0,
            udp: true,
            tfo: false,
            mptcp: false,
            tls: None,
            dialer_proxy: None,
            interface_name: None,
            routing_mark: None,
            settings: OutboundSettings::Direct,
        }
    }

    pub fn reject() -> Self {
        Self {
            name: "REJECT".to_string(),
            server: String::new(),
            port: 0,
            udp: true,
            tfo: false,
            mptcp: false,
            tls: None,
            dialer_proxy: None,
            interface_name: None,
            routing_mark: None,
            settings: OutboundSettings::Reject {
                drop_silently: false,
            },
        }
    }

    pub fn reject_drop() -> Self {
        Self {
            name: "REJECT-DROP".into(),
            settings: OutboundSettings::Reject {
                drop_silently: true,
            },
            ..Self::reject()
        }
    }

    pub fn kind(&self) -> ProtocolKind {
        match &self.settings {
            OutboundSettings::Direct => ProtocolKind::Direct,
            OutboundSettings::Reject {
                drop_silently: false,
            } => ProtocolKind::Reject,
            OutboundSettings::Reject {
                drop_silently: true,
            } => ProtocolKind::RejectDrop,
            OutboundSettings::Http { .. } => ProtocolKind::Http,
            OutboundSettings::Socks { version: 4, .. } => ProtocolKind::Socks4,
            OutboundSettings::Socks4a { .. } => ProtocolKind::Socks4a,
            OutboundSettings::Socks { .. } => ProtocolKind::Socks5,
            OutboundSettings::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
            OutboundSettings::ShadowsocksR { .. } => ProtocolKind::ShadowsocksR,
            OutboundSettings::Snell { .. } => ProtocolKind::Snell,
            OutboundSettings::Vmess { .. } => ProtocolKind::Vmess,
            OutboundSettings::Vless { .. } => ProtocolKind::Vless,
            OutboundSettings::Trojan { .. } => ProtocolKind::Trojan,
            OutboundSettings::Hysteria { .. } => ProtocolKind::Hysteria,
            OutboundSettings::Hysteria2 { .. } => ProtocolKind::Hysteria2,
            OutboundSettings::Tuic { .. } => ProtocolKind::Tuic,
            OutboundSettings::AnyTls { .. } => ProtocolKind::AnyTls,
            OutboundSettings::ShadowTls { .. } => ProtocolKind::ShadowTls,
            OutboundSettings::NaiveProxy { .. } => ProtocolKind::NaiveProxy,
            OutboundSettings::Mieru { .. } => ProtocolKind::Mieru,
            OutboundSettings::Juicity { .. } => ProtocolKind::Juicity,
            OutboundSettings::Masque { .. } => ProtocolKind::Masque,
            OutboundSettings::Ssh { .. } => ProtocolKind::Ssh,
            OutboundSettings::WireGuard {
                amnezia: Some(_), ..
            } => ProtocolKind::AmneziaWg,
            OutboundSettings::WireGuard { amnezia: None, .. } => ProtocolKind::WireGuard,
            OutboundSettings::Tailscale { .. } => ProtocolKind::Tailscale,
        }
    }

    /// Supported authenticated, padded HTTP/2 subset. Shared by import, export and dial.
    pub fn validate_naive(&self) -> Result<(), &'static str> {
        let OutboundSettings::NaiveProxy {
            username,
            password,
            quic,
            padding,
        } = &self.settings
        else {
            return Err("expected NaiveProxy settings");
        };
        if self.udp || *quic || !*padding {
            return Err("NaiveProxy requires padded TCP over HTTP/2");
        }
        if username.trim().is_empty()
            || username.contains(':')
            || password.trim().is_empty()
            || username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
            || username.len().saturating_add(password.len()) > 4096
        {
            return Err("invalid NaiveProxy Basic credentials");
        }
        let tls = self
            .tls
            .as_ref()
            .filter(|tls| tls.enabled)
            .ok_or("NaiveProxy requires enabled TLS")?;
        if tls.skip_cert_verify
            || !tls.alpn.is_empty()
            || tls.reality.is_some()
            || tls.utls_fingerprint.is_some()
            || tls.ech_config.is_some()
        {
            return Err("NaiveProxy requires verified TLS with automatic h2 ALPN");
        }
        Ok(())
    }

    pub fn engine_tier(&self) -> EngineTier {
        match &self.settings {
            OutboundSettings::Direct
            | OutboundSettings::Reject { .. }
            | OutboundSettings::Http { .. }
            | OutboundSettings::Socks { .. }
            | OutboundSettings::Socks4a { .. }
            | OutboundSettings::Ssh { .. }
            | OutboundSettings::Trojan { .. }
            | OutboundSettings::Hysteria2 { .. }
            | OutboundSettings::Tuic { version: 5, .. }
            | OutboundSettings::Juicity { .. }
            | OutboundSettings::AnyTls { .. }
            | OutboundSettings::WireGuard { .. }
            | OutboundSettings::Tailscale { .. } => EngineTier::RustNative,
            OutboundSettings::NaiveProxy { .. } if self.validate_naive().is_ok() => {
                EngineTier::RustNative
            }
            OutboundSettings::Masque { connect_ip, .. } if *connect_ip || self.udp => {
                EngineTier::RustNative
            }
            OutboundSettings::Shadowsocks { plugin: None, .. } => EngineTier::RustNative,
            OutboundSettings::Snell {
                psk,
                version: version @ 1..=5,
                obfs,
                obfs_host,
                reuse,
                quic,
            } if !psk.trim().is_empty()
                && !(*reuse && *version < 4)
                && !(*quic && (*version != 5 || !self.udp || self.dialer_proxy.is_some()))
                && !(self.udp && *version < 3)
                && self.tls.is_none()
                && matches!(obfs.as_deref(), None | Some("http" | "tls"))
                && !(obfs.is_none() && obfs_host.is_some())
                && obfs_host.as_deref().map_or(true, |h| {
                    !h.is_empty() && !h.chars().any(|c| c.is_whitespace() || c.is_control())
                }) =>
            {
                EngineTier::RustNative
            }
            OutboundSettings::ShadowTls { version: 1..=3, .. } if !self.udp => {
                EngineTier::RustNative
            }
            OutboundSettings::Hysteria { .. } if self.dialer_proxy.is_none() => {
                EngineTier::RustNative
            }
            OutboundSettings::Tuic { version: 4, .. } if self.dialer_proxy.is_none() => {
                EngineTier::RustNative
            }
            OutboundSettings::Shadowsocks {
                plugin: Some(plugin),
                plugin_opts,
                ..
            } if plugin == SHADOWTLS_PLUGIN
                && !self.udp
                && matches!(
                    plugin_opts.get("version").map(String::as_str),
                    Some("2" | "3")
                ) =>
            {
                EngineTier::RustNative
            }
            OutboundSettings::Vless { transport, .. }
            | OutboundSettings::Vmess { transport, .. } => match transport {
                TransportOpts::Xhttp { mode, .. }
                    if !matches!(
                        mode.as_str(),
                        "auto" | "stream-one" | "stream-up" | "packet-up"
                    ) =>
                {
                    EngineTier::BridgeProvider
                }
                _ => EngineTier::RustNative,
            },
            OutboundSettings::Shadowsocks {
                plugin: Some(_), ..
            }
            | OutboundSettings::ShadowsocksR { .. }
            | OutboundSettings::Snell { .. }
            | OutboundSettings::Hysteria { .. }
            | OutboundSettings::Tuic { .. }
            | OutboundSettings::ShadowTls { .. }
            | OutboundSettings::NaiveProxy { .. }
            | OutboundSettings::Mieru { .. }
            | OutboundSettings::Masque { .. } => EngineTier::BridgeProvider,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    SmartEwma,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundGroup {
    pub name: String,
    pub kind: GroupKind,
    pub proxies: Vec<String>,
    #[serde(default = "default_probe_url")]
    pub test_url: String,
    #[serde(default = "default_probe_interval")]
    pub interval_secs: u32,
    #[serde(default = "default_tolerance")]
    pub tolerance_ms: u16,
    #[serde(default)]
    pub selected: Option<String>,
}

pub(crate) fn default_probe_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}
pub(crate) fn default_probe_interval() -> u32 {
    180
}
pub(crate) fn default_tolerance() -> u16 {
    35
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    Geosite,
    IpCidr,
    IpCidr6,
    Geoip,
    IpAsn,
    ProcessName,
    ProcessPath,
    DstPort,
    SrcPort,
    Network,
    RuleSet,
    TailscaleMagic,
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub rule_type: RuleType,
    pub payload: String,
    pub target: String,
    #[serde(default)]
    pub no_resolve: bool,
}

impl RuleSpec {
    pub fn to_clash_line(&self) -> String {
        match self.rule_type {
            RuleType::Match => format!("MATCH,{}", self.target),
            _ => {
                let kind = serde_json::to_value(self.rule_type)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "DOMAIN".to_string());
                if self.no_resolve {
                    format!("{kind},{},{},no-resolve", self.payload, self.target)
                } else {
                    format!("{kind},{},{}", self.payload, self.target)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetBehavior {
    Domain,
    Ipcidr,
    Classical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProviderSpec {
    pub behavior: RuleSetBehavior,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub payload: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_fake_ip_v4")]
    pub fake_ip_range_v4: String,
    #[serde(default = "default_fake_ip_v6")]
    pub fake_ip_range_v6: String,
    #[serde(default = "default_fake_ip_bypass")]
    pub fake_ip_filter: Vec<String>,
    #[serde(default = "default_direct_nameservers")]
    pub direct_nameservers: Vec<String>,
    #[serde(default = "default_proxy_nameservers")]
    pub proxy_nameservers: Vec<String>,
    #[serde(default = "default_magic_dns_suffix")]
    pub tailscale_magic_domain: String,
    #[serde(default)]
    pub magic_nameserver: Option<String>,
    #[serde(default)]
    pub domestic_suffixes: Vec<String>,
    #[serde(default)]
    pub hosts: BTreeMap<String, String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            ipv6: true,
            listen: default_dns_listen(),
            fake_ip_enabled: true,
            fake_ip_range_v4: default_fake_ip_v4(),
            fake_ip_range_v6: default_fake_ip_v6(),
            fake_ip_filter: default_fake_ip_bypass(),
            direct_nameservers: default_direct_nameservers(),
            proxy_nameservers: default_proxy_nameservers(),
            tailscale_magic_domain: default_magic_dns_suffix(),
            magic_nameserver: None,
            domestic_suffixes: Vec::new(),
            hosts: BTreeMap::new(),
        }
    }
}

fn default_dns_listen() -> String {
    "127.0.0.1:1053".to_string()
}
fn default_fake_ip_v4() -> String {
    "198.18.0.0/15".to_string()
}
fn default_fake_ip_v6() -> String {
    "fc00::/18".to_string()
}
fn default_fake_ip_bypass() -> Vec<String> {
    vec![
        "*.lan".to_string(),
        "*.local".to_string(),
        "localhost.ptlogin2.qq.com".to_string(),
        "+.msftconnecttest.com".to_string(),
        "+.msftncsi.com".to_string(),
        "time.*.com".to_string(),
    ]
}
fn default_direct_nameservers() -> Vec<String> {
    vec![
        "https://223.5.5.5/dns-query".to_string(),
        "https://doh.pub/dns-query".to_string(),
    ]
}
fn default_proxy_nameservers() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".to_string(),
        "https://dns.google/dns-query".to_string(),
    ]
}
fn default_magic_dns_suffix() -> String {
    "ts.net".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_tun_stack")]
    pub stack: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_true")]
    pub auto_route: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default)]
    pub include_packages: Vec<String>,
    #[serde(default)]
    pub exclude_packages: Vec<String>,
    #[serde(default)]
    pub bypass_processes: Vec<String>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            stack: default_tun_stack(),
            mtu: default_tun_mtu(),
            auto_route: true,
            auto_detect_interface: true,
            strict_route: true,
            include_packages: Vec::new(),
            exclude_packages: Vec::new(),
            bypass_processes: vec![
                "tailscaled".to_string(),
                "EasyAntiCheat.exe".to_string(),
                "vgc.exe".to_string(),
            ],
        }
    }
}

fn default_tun_stack() -> String {
    "mixed-smoltcp".to_string()
}
fn default_tun_mtu() -> u16 {
    1420
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrProfile {
    #[serde(default = "default_profile_name")]
    pub name: String,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub mode: RoutingMode,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default = "default_controller_addr")]
    pub external_controller: String,
    #[serde(default)]
    pub controller_secret: Option<String>,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub nodes: Vec<OutboundNode>,
    #[serde(default)]
    pub groups: Vec<OutboundGroup>,
    #[serde(default)]
    pub rule_providers: BTreeMap<String, RuleProviderSpec>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

impl Default for IrProfile {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            mixed_port: default_mixed_port(),
            allow_lan: false,
            mode: RoutingMode::Rule,
            log_level: default_log_level(),
            ipv6: true,
            external_controller: default_controller_addr(),
            controller_secret: None,
            dns: DnsConfig::default(),
            tun: TunConfig::default(),
            nodes: vec![
                OutboundNode::direct(),
                OutboundNode::reject(),
                OutboundNode::reject_drop(),
            ],
            groups: Vec::new(),
            rule_providers: BTreeMap::new(),
            rules: vec![RuleSpec {
                rule_type: RuleType::Match,
                payload: String::new(),
                target: "DIRECT".to_string(),
                no_resolve: false,
            }],
        }
    }
}

impl IrProfile {
    pub fn ensure_builtins(&mut self) {
        if !self.nodes.iter().any(|n| n.name == "DIRECT") {
            self.nodes.insert(0, OutboundNode::direct());
        }
        if !self.nodes.iter().any(|n| n.name == "REJECT") {
            self.nodes
                .insert(1.min(self.nodes.len()), OutboundNode::reject());
        }
        if !self.nodes.iter().any(|n| n.name == "REJECT-DROP") {
            self.nodes
                .insert(2.min(self.nodes.len()), OutboundNode::reject_drop());
        }
    }

    pub fn requires_bridge_provider(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| n.engine_tier() == EngineTier::BridgeProvider)
    }

    pub fn find_node(&self, name: &str) -> Option<&OutboundNode> {
        self.nodes.iter().find(|n| n.name == name)
    }

    pub fn find_group(&self, name: &str) -> Option<&OutboundGroup> {
        self.groups.iter().find(|g| g.name == name)
    }
}

fn default_profile_name() -> String {
    "Default Instrument Profile".to_string()
}
fn default_mixed_port() -> u16 {
    7890
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_controller_addr() -> String {
    "127.0.0.1:9090".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_ssh_ir_defaults_host_keys_and_passphrase() {
        let node: OutboundNode = serde_json::from_str(
            r#"{
                "name":"edge", "server":"192.0.2.1", "port":22, "udp":false,
                "settings":{"protocol":"ssh", "username":"alice", "password":"fixture"}
            }"#,
        )
        .unwrap();
        assert_eq!(node.kind(), ProtocolKind::Ssh);
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert_eq!(
            node.settings,
            OutboundSettings::Ssh {
                username: "alice".into(),
                password: Some("fixture".into()),
                private_key: None,
                host_keys: Vec::new(),
                private_key_passphrase: None,
            }
        );
    }
}
