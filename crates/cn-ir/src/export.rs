//! Canonical Clash / Mihomo YAML exporter from [`IrProfile`].

use crate::{
    clash::{
        has_mihomo_ws_early_data_query, has_mrs_extension, validate_clash_snell, AMNEZIA_WG_OPTION,
    },
    model::*,
};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{path}: {reason}")]
pub struct ExportError {
    pub path: String,
    pub reason: &'static str,
}

impl ExportError {
    pub(crate) fn new(path: impl Into<String>, reason: &'static str) -> Self {
        Self {
            path: path.into(),
            reason,
        }
    }
}

fn key(s: &str) -> Value {
    Value::String(s.to_owned())
}

fn put(map: &mut Mapping, k: &str, v: impl Into<Value>) {
    map.insert(key(k), v.into());
}

fn is_default_builtin(node: &OutboundNode) -> bool {
    node == &OutboundNode::direct()
        || node == &OutboundNode::reject()
        || node == &OutboundNode::reject_drop()
}

pub fn export_clash_yaml(profile: &IrProfile) -> Result<String, ExportError> {
    if !profile.dns.hosts.is_empty() {
        return Err(ExportError::new(
            "dns.hosts",
            "static DNS hosts export is not supported yet",
        ));
    }

    let mut root = Mapping::new();
    put(&mut root, "mixed-port", u64::from(profile.mixed_port));
    put(&mut root, "allow-lan", profile.allow_lan);
    put(
        &mut root,
        "mode",
        match profile.mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        },
    );
    put(&mut root, "log-level", profile.log_level.clone());
    put(&mut root, "ipv6", profile.ipv6);
    put(
        &mut root,
        "external-controller",
        profile.external_controller.clone(),
    );
    if let Some(secret) = &profile.controller_secret {
        put(&mut root, "secret", secret.clone());
    }

    // DNS section
    let mut dns = Mapping::new();
    put(&mut dns, "enable", profile.dns.enable);
    put(&mut dns, "listen", profile.dns.listen.clone());
    put(&mut dns, "ipv6", profile.dns.ipv6);
    put(
        &mut dns,
        "enhanced-mode",
        if profile.dns.fake_ip_enabled {
            "fake-ip"
        } else {
            "redir-host"
        },
    );
    put(
        &mut dns,
        "fake-ip-range",
        profile.dns.fake_ip_range_v4.clone(),
    );
    put(
        &mut dns,
        "fake-ip-range6",
        profile.dns.fake_ip_range_v6.clone(),
    );
    put(
        &mut dns,
        "fake-ip-filter",
        Value::Sequence(
            profile
                .dns
                .fake_ip_filter
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    put(
        &mut dns,
        "nameserver",
        Value::Sequence(
            profile
                .dns
                .proxy_nameservers
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    put(
        &mut dns,
        "direct-nameserver",
        Value::Sequence(
            profile
                .dns
                .direct_nameservers
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    if !profile.dns.domestic_suffixes.is_empty() {
        put(
            &mut dns,
            "x-clashnext-domestic-suffixes",
            Value::Sequence(
                profile
                    .dns
                    .domestic_suffixes
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    if profile.dns.tailscale_magic_domain != "ts.net" {
        put(
            &mut dns,
            "x-clashnext-magic-domain",
            profile.dns.tailscale_magic_domain.clone(),
        );
    }
    if let Some(magic_ns) = &profile.dns.magic_nameserver {
        put(&mut dns, "x-clashnext-magic-nameserver", magic_ns.clone());
    }
    root.insert(key("dns"), Value::Mapping(dns));

    // Proxies
    let mut proxies = Vec::new();
    for (idx, node) in profile
        .nodes
        .iter()
        .filter(|n| !is_default_builtin(n))
        .enumerate()
    {
        proxies.push(Value::Mapping(export_clash_node(node, idx)?));
    }
    if !proxies.is_empty() {
        root.insert(key("proxies"), Value::Sequence(proxies));
    }

    // Proxy groups
    if !profile.groups.is_empty() {
        let mut groups = Vec::with_capacity(profile.groups.len());
        for group in &profile.groups {
            let mut g = Mapping::new();
            put(&mut g, "name", group.name.clone());
            put(
                &mut g,
                "type",
                match group.kind {
                    GroupKind::Select => "select",
                    GroupKind::UrlTest => "url-test",
                    GroupKind::Fallback => "fallback",
                    GroupKind::LoadBalance => "load-balance",
                    GroupKind::SmartEwma => "smart-ewma",
                },
            );
            put(
                &mut g,
                "proxies",
                Value::Sequence(group.proxies.iter().cloned().map(Value::String).collect()),
            );
            if group.test_url != default_probe_url() {
                put(&mut g, "url", group.test_url.clone());
            }
            if group.interval_secs != default_probe_interval() {
                put(&mut g, "interval", u64::from(group.interval_secs));
            }
            if group.tolerance_ms != default_tolerance() {
                put(&mut g, "tolerance", u64::from(group.tolerance_ms));
            }
            groups.push(Value::Mapping(g));
        }
        root.insert(key("proxy-groups"), Value::Sequence(groups));
    }

    // Rule providers
    if !profile.rule_providers.is_empty() {
        let mut providers = Mapping::new();
        for (name, spec) in &profile.rule_providers {
            let p_prefix = format!("rule-providers.{name}");
            if name.trim().is_empty() {
                return Err(ExportError::new(
                    &p_prefix,
                    "provider name must not be blank",
                ));
            }
            let mut pm = Mapping::new();
            let p_type = if !spec.payload.is_empty() && spec.url.is_none() && spec.path.is_none() {
                Some("inline")
            } else if spec.url.is_some() {
                Some("http")
            } else if spec.path.is_some() {
                Some("file")
            } else {
                None
            };
            if let Some(t) = p_type {
                put(&mut pm, "type", t);
            }
            put(
                &mut pm,
                "behavior",
                match spec.behavior {
                    RuleSetBehavior::Domain => "domain",
                    RuleSetBehavior::Ipcidr => "ipcidr",
                    RuleSetBehavior::Classical => "classical",
                },
            );
            match spec.format.as_str() {
                "" => {}
                "yaml" | "text" => put(&mut pm, "format", spec.format.clone()),
                "mrs" => {
                    return Err(ExportError::new(
                        format!("{p_prefix}.format"),
                        "binary mrs rule-provider format cannot be exported",
                    ))
                }
                _ => {
                    return Err(ExportError::new(
                        format!("{p_prefix}.format"),
                        "unsupported rule-provider format",
                    ))
                }
            }
            if let Some(path) = &spec.path {
                if path.trim().is_empty() || has_mrs_extension(path) {
                    return Err(ExportError::new(
                        format!("{p_prefix}.path"),
                        "invalid or unsupported rule-provider path",
                    ));
                }
                put(&mut pm, "path", path.clone());
            }
            if let Some(url) = &spec.url {
                if url.trim().is_empty() || has_mrs_extension(url) {
                    return Err(ExportError::new(
                        format!("{p_prefix}.url"),
                        "invalid or unsupported rule-provider url",
                    ));
                }
                put(&mut pm, "url", url.clone());
            }
            if !spec.payload.is_empty() {
                put(
                    &mut pm,
                    "payload",
                    Value::Sequence(spec.payload.iter().cloned().map(Value::String).collect()),
                );
            }
            providers.insert(key(name), Value::Mapping(pm));
        }
        root.insert(key("rule-providers"), Value::Mapping(providers));
    }

    // Rules
    let rule_lines: Vec<Value> = profile
        .rules
        .iter()
        .map(|r| Value::String(r.to_clash_line()))
        .collect();
    root.insert(key("rules"), Value::Sequence(rule_lines));

    serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|_| ExportError::new("profile", "failed to serialize Clash YAML"))
}

pub(crate) fn export_tuic_credentials<'a>(
    prefix: &str,
    version: u8,
    uuid: Option<&'a str>,
    password: Option<&'a str>,
    token: Option<&str>,
) -> Result<(&'a str, &'a str), ExportError> {
    if version != 5 {
        return Err(ExportError::new(
            format!("{prefix}.version"),
            "only TUIC v5 can be exported",
        ));
    }
    if token.is_some() {
        return Err(ExportError::new(
            format!("{prefix}.token"),
            "TUIC v5 does not support token authentication",
        ));
    }
    let required = |value: Option<&'a str>, field: &str| {
        value
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ExportError::new(format!("{prefix}.{field}"), "required for TUIC v5"))
    };
    Ok((required(uuid, "uuid")?, required(password, "password")?))
}

pub(crate) fn validate_anytls_export(
    node: &OutboundNode,
    password: &str,
    padding_scheme: &[String],
    prefix: &str,
    padding_field: &str,
) -> Result<(), ExportError> {
    if password.trim().is_empty() {
        return Err(ExportError::new(
            format!("{prefix}.password"),
            "must not be blank",
        ));
    }
    if !padding_scheme.is_empty() {
        return Err(ExportError::new(
            format!("{prefix}.{padding_field}"),
            "custom client padding cannot be exported for AnyTLS",
        ));
    }
    if let Some(tls) = &node.tls {
        if tls.skip_cert_verify {
            return Err(ExportError::new(
                format!("{prefix}.tls"),
                "AnyTLS requires TLS certificate verification",
            ));
        }
        if tls.utls_fingerprint.is_some() || tls.reality.is_some() || tls.ech_config.is_some() {
            return Err(ExportError::new(
                format!("{prefix}.tls"),
                "AnyTLS does not support uTLS, REALITY, or ECH",
            ));
        }
    }
    Ok(())
}

fn export_shadowtls_plugin_opts(
    node: &OutboundNode,
    opts: &BTreeMap<String, String>,
    prefix: &str,
) -> Result<Mapping, ExportError> {
    if node.udp {
        return Err(ExportError::new(
            format!("{prefix}.udp"),
            "the ShadowTLS plugin supports only TCP",
        ));
    }
    if node.tls.is_some() {
        return Err(ExportError::new(
            format!("{prefix}.tls"),
            "the ShadowTLS plugin uses plugin-opts for its TLS handshake",
        ));
    }
    let prefix = format!("{prefix}.plugin-opts");
    if opts
        .keys()
        .any(|key| !matches!(key.as_str(), "host" | "password" | "version"))
    {
        return Err(ExportError::new(prefix, "contains unsupported options"));
    }
    let host = opts
        .get("host")
        .filter(|host| is_shadowtls_dns_name(host))
        .ok_or_else(|| ExportError::new(format!("{prefix}.host"), "expected a DNS name"))?;
    let password = opts
        .get("password")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ExportError::new(format!("{prefix}.password"), "must not be blank"))?;
    let version = opts
        .get("version")
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|v| (1..=3).contains(v))
        .ok_or_else(|| {
            ExportError::new(
                format!("{prefix}.version"),
                "expected ShadowTLS version 1, 2, or 3",
            )
        })?;
    let mut out = Mapping::new();
    put(&mut out, "host", host.clone());
    put(&mut out, "password", password.clone());
    put(&mut out, "version", u64::from(version));
    Ok(out)
}

fn export_clash_node(node: &OutboundNode, index: usize) -> Result<Mapping, ExportError> {
    let prefix = format!("proxies[{index}]");
    let mut m = Mapping::new();
    put(&mut m, "name", node.name.clone());

    if let OutboundSettings::Tailscale {
        control_url,
        auth_key,
        hostname,
        exit_node,
        accept_routes,
        magic_dns,
    } = &node.settings
    {
        crate::clash::validate_tail_settings(&node.settings, &prefix)
            .map_err(|e| ExportError::new(e.path, e.reason))?;
        if node.port != 0
            || !node.server.is_empty()
            || node.tls.is_some()
            || node.tfo
            || node.mptcp
            || node.dialer_proxy.is_some()
            || node.interface_name.is_some()
            || node.routing_mark.is_some()
        {
            return Err(ExportError::new(
                &prefix,
                "unsupported Tailscale endpoint options",
            ));
        }
        put(&mut m, "type", "tailscale");
        put(&mut m, "control-url", control_url.clone());
        put(&mut m, "hostname", hostname.clone());
        put(&mut m, "accept-routes", *accept_routes);
        put(&mut m, "udp", node.udp);
        if !*magic_dns {
            put(&mut m, "x-clashnext-magic-dns", false);
        }
        if let Some(key) = auth_key {
            put(&mut m, "auth-key", key.clone());
        }
        if let Some(exit) = exit_node {
            put(&mut m, "exit-node", exit.clone());
        }
        return Ok(m);
    }

    let implicit_tls = matches!(
        node.settings,
        OutboundSettings::Tuic { .. } | OutboundSettings::AnyTls { .. }
    );
    let mandatory_tls = implicit_tls
        || matches!(
            node.settings,
            OutboundSettings::Trojan { .. }
                | OutboundSettings::Hysteria2 { .. }
                | OutboundSettings::Hysteria { .. }
        );
    let supports_tls = match &node.settings {
        OutboundSettings::Http { username, password } => {
            put(&mut m, "type", "http");
            if let Some(u) = username {
                put(&mut m, "username", u.clone());
            }
            if let Some(p) = password {
                put(&mut m, "password", p.clone());
            }
            true
        }
        OutboundSettings::Socks {
            version,
            username,
            password,
        } => {
            let kind = match version {
                4 => "socks4",
                5 => "socks5",
                _ => {
                    return Err(ExportError::new(
                        format!("{prefix}.version"),
                        "unsupported SOCKS version for Clash export",
                    ))
                }
            };
            put(&mut m, "type", kind);
            if let Some(u) = username {
                put(&mut m, "username", u.clone());
            }
            if let Some(p) = password {
                put(&mut m, "password", p.clone());
            }
            *version == 5
        }
        OutboundSettings::Socks4a { username } => {
            put(&mut m, "type", "socks4a");
            if let Some(username) = username {
                put(&mut m, "username", username.clone());
            }
            false
        }
        OutboundSettings::Ssh {
            username,
            password,
            private_key,
            host_keys,
            private_key_passphrase,
        } => {
            if node.udp {
                return Err(ExportError::new(
                    format!("{prefix}.udp"),
                    "SSH supports only TCP",
                ));
            }
            if node.tls.is_some() {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "SSH does not support TLS",
                ));
            }
            put(&mut m, "type", "ssh");
            put(&mut m, "username", username.clone());
            if !host_keys.is_empty() {
                put(
                    &mut m,
                    "host-key",
                    Value::Sequence(host_keys.iter().cloned().map(Value::String).collect()),
                );
            }
            if let Some(password) = password {
                put(&mut m, "password", password.clone());
            }
            if let Some(private_key) = private_key {
                put(&mut m, "private-key", private_key.clone());
            }
            if let Some(passphrase) = private_key_passphrase {
                put(&mut m, "private-key-passphrase", passphrase.clone());
            }
            false
        }
        OutboundSettings::Shadowsocks {
            cipher,
            password,
            plugin,
            plugin_opts,
        } => {
            put(&mut m, "type", "ss");
            put(&mut m, "cipher", cipher.clone());
            put(&mut m, "password", password.clone());
            if let Some(pl) = plugin {
                put(&mut m, "plugin", pl.clone());
            }
            if plugin.as_deref() == Some(SHADOWTLS_PLUGIN) {
                let opts = export_shadowtls_plugin_opts(node, plugin_opts, &prefix)?;
                put(&mut m, "plugin-opts", Value::Mapping(opts));
                put(&mut m, "udp", false);
            } else if !plugin_opts.is_empty() {
                let mut opts = Mapping::new();
                for (k, v) in plugin_opts {
                    put(&mut opts, k, v.clone());
                }
                m.insert(key("plugin-opts"), Value::Mapping(opts));
            }
            false
        }
        OutboundSettings::ShadowsocksR {
            cipher,
            password,
            protocol,
            protocol_param,
            obfs,
            obfs_param,
        } => {
            put(&mut m, "type", "ssr");
            put(&mut m, "cipher", cipher.clone());
            put(&mut m, "password", password.clone());
            put(&mut m, "protocol", protocol.clone());
            if !protocol_param.is_empty() {
                put(&mut m, "protocol-param", protocol_param.clone());
            }
            put(&mut m, "obfs", obfs.clone());
            if !obfs_param.is_empty() {
                put(&mut m, "obfs-param", obfs_param.clone());
            }
            false
        }
        OutboundSettings::Snell {
            psk,
            version,
            obfs,
            obfs_host,
            reuse,
            quic,
        } => {
            validate_clash_snell(node, &prefix).map_err(|e| ExportError::new(e.path, e.reason))?;
            put(&mut m, "type", "snell");
            put(&mut m, "psk", psk.clone());
            if *quic {
                put(&mut m, "udp-mode", "quic");
            }
            if *reuse {
                put(&mut m, "reuse", true);
            }
            put(&mut m, "version", u64::from(*version));
            if let Some(mode) = obfs {
                let mut opts = Mapping::new();
                put(&mut opts, "mode", mode.clone());
                if let Some(host) = obfs_host {
                    put(&mut opts, "host", host.clone());
                }
                put(&mut m, "obfs-opts", Value::Mapping(opts));
            }
            false
        }
        OutboundSettings::Vmess {
            uuid,
            alter_id,
            cipher,
            transport,
        } => {
            if matches!(transport, TransportOpts::Xhttp { .. }) {
                return Err(ExportError::new(
                    format!("{prefix}.network"),
                    "Mihomo VMess does not support network xhttp",
                ));
            }
            put(&mut m, "type", "vmess");
            put(&mut m, "uuid", uuid.clone());
            put(&mut m, "alterId", u64::from(*alter_id));
            put(&mut m, "cipher", cipher.clone());
            export_clash_transport(&mut m, transport, &prefix)?;
            true
        }
        OutboundSettings::Vless {
            uuid,
            flow,
            packet_encoding,
            transport,
        } => {
            put(&mut m, "type", "vless");
            put(&mut m, "uuid", uuid.clone());
            match packet_encoding {
                VlessPacketEncoding::Xudp => put(&mut m, "packet-encoding", "xudp"),
                VlessPacketEncoding::PacketAddr => put(&mut m, "packet-encoding", "packetaddr"),
                VlessPacketEncoding::Fixed if node.udp => {
                    return Err(ExportError::new(
                        format!("{prefix}.packet-encoding"),
                        "Mihomo VLESS cannot encode fixed-destination UDP without XUDP",
                    ))
                }
                VlessPacketEncoding::Fixed => (),
            }
            if let Some(fl) = flow {
                put(&mut m, "flow", fl.clone());
            }
            export_clash_transport(&mut m, transport, &prefix)?;
            true
        }
        OutboundSettings::Trojan {
            password,
            transport,
        } => {
            if matches!(
                transport,
                TransportOpts::H2 { .. } | TransportOpts::Xhttp { .. }
            ) {
                return Err(ExportError::new(
                    format!("{prefix}.network"),
                    "Mihomo Trojan does not support network h2 or xhttp",
                ));
            }
            put(&mut m, "type", "trojan");
            put(&mut m, "password", password.clone());
            export_clash_transport(&mut m, transport, &prefix)?;
            true
        }
        OutboundSettings::AnyTls {
            password,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
        } => {
            validate_anytls_export(node, password, padding_scheme, &prefix, "padding-scheme")?;
            put(&mut m, "type", "anytls");
            put(&mut m, "password", password.clone());
            if let Some(interval) = idle_session_check_interval_secs {
                put(&mut m, "idle-session-check-interval", u64::from(*interval));
            }
            if let Some(timeout) = idle_session_timeout_secs {
                put(&mut m, "idle-session-timeout", u64::from(*timeout));
            }
            if let Some(min) = min_idle_session {
                put(&mut m, "min-idle-session", u64::from(*min));
            }
            true
        }
        OutboundSettings::Hysteria {
            auth_str,
            auth_base64,
            obfs,
            up_mbps,
            down_mbps,
            port_hopping,
            hop_interval_secs,
        } => {
            put(&mut m, "type", "hysteria");
            if let Some(ports) = port_hopping {
                put(&mut m, "ports", ports.clone());
            }
            if let Some(interval) = hop_interval_secs {
                put(&mut m, "hop-interval", u64::from(*interval));
            }
            if let Some(encoded) = auth_base64 {
                if !auth_str.is_empty() {
                    return Err(ExportError::new(
                        &prefix,
                        "choose one Hysteria 1 authentication field",
                    ));
                }
                put(&mut m, "auth", encoded.clone());
            } else if !auth_str.is_empty() {
                put(&mut m, "auth-str", auth_str.clone());
            }
            if let Some(obfs) = obfs {
                put(&mut m, "obfs", obfs.clone());
            }
            put(&mut m, "up", format!("{up_mbps} Mbps"));
            put(&mut m, "down", format!("{down_mbps} Mbps"));
            true
        }

        OutboundSettings::Hysteria2 {
            password,
            obfs_salamander,
            up_mbps,
            down_mbps,
            port_hopping,
            hop_interval_secs,
        } => {
            put(&mut m, "type", "hysteria2");
            put(&mut m, "password", password.clone());
            if let Some(obfs_password) = obfs_salamander {
                put(&mut m, "obfs", "salamander");
                put(&mut m, "obfs-password", obfs_password.clone());
            }
            if let Some(up) = up_mbps {
                put(&mut m, "up", u64::from(*up));
            }
            if let Some(down) = down_mbps {
                put(&mut m, "down", u64::from(*down));
            }
            if let Some(ports) = port_hopping {
                put(&mut m, "ports", ports.clone());
            }
            if *hop_interval_secs != super::model::default_hop_interval() {
                put(&mut m, "hop-interval", u64::from(*hop_interval_secs));
            }
            if !node.udp {
                put(&mut m, "udp", false);
            }
            true
        }
        OutboundSettings::Tuic {
            version,
            uuid,
            password,
            token,
            congestion_control,
            udp_relay_mode,
            zero_rtt,
        } => {
            put(&mut m, "type", "tuic");
            if *version == 4 {
                if uuid.is_some() || password.is_some() {
                    return Err(ExportError::new(
                        format!("{prefix}.token"),
                        "TUIC v4 requires token authentication",
                    ));
                }
                let token = token
                    .as_deref()
                    .filter(|value| !value.trim().is_empty() && value.len() <= 4096)
                    .ok_or_else(|| {
                        ExportError::new(format!("{prefix}.token"), "invalid TUIC v4 token")
                    })?;
                put(&mut m, "token", token);
            } else {
                let (uuid, password) = export_tuic_credentials(
                    &prefix,
                    *version,
                    uuid.as_deref(),
                    password.as_deref(),
                    token.as_deref(),
                )?;
                put(&mut m, "uuid", uuid);
                put(&mut m, "password", password);
            }
            put(&mut m, "congestion-controller", congestion_control.clone());
            put(&mut m, "udp-relay-mode", udp_relay_mode.clone());
            if *zero_rtt {
                put(&mut m, "reduce-rtt", true);
            }
            if *version == 4 || !node.udp {
                put(&mut m, "udp", node.udp);
            }
            true
        }
        OutboundSettings::Juicity {
            uuid,
            password,
            congestion_control,
            pinned_certchain_sha256,
        } => {
            if node
                .tls
                .as_ref()
                .is_some_and(|tls| !tls.enabled || tls.skip_cert_verify)
            {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "Juicity requires TLS certificate verification",
                ));
            }
            put(&mut m, "type", "juicity");
            put(&mut m, "uuid", uuid.clone());
            put(&mut m, "password", password.clone());
            put(&mut m, "congestion-controller", congestion_control.clone());
            if let Some(pin) = pinned_certchain_sha256 {
                put(&mut m, "pinned-certchain-sha256", pin.clone());
            }
            true
        }
        OutboundSettings::Mieru {
            username,
            password,
            port_range,
            transport,
            multiplexing,
            handshake_mode,
        } => {
            crate::clash::validate_mieru(node, &prefix)
                .map_err(|e| ExportError::new(e.path, e.reason))?;
            put(&mut m, "type", "mieru");
            put(&mut m, "username", username.clone());
            put(&mut m, "password", password.clone());
            put(&mut m, "transport", transport.clone());
            if !port_range.is_empty() {
                put(&mut m, "port-range", port_range.clone());
            }
            if let Some(level) = multiplexing {
                put(&mut m, "multiplexing", level.clone());
            }
            if let Some(mode) = handshake_mode {
                put(&mut m, "handshake-mode", mode.clone());
            }
            false
        }
        OutboundSettings::Masque {
            endpoint_url,
            connect_ip,
            auth_token,
        } => {
            if endpoint_url.trim().is_empty() {
                return Err(ExportError::new(
                    format!("{prefix}.endpoint-url"),
                    "must not be blank",
                ));
            }
            put(&mut m, "type", "masque");
            put(&mut m, "endpoint-url", endpoint_url.clone());
            if *connect_ip {
                put(&mut m, "connect-ip", true);
            }
            if let Some(token) = auth_token {
                put(&mut m, "auth-token", token.clone());
            }
            true
        }
        OutboundSettings::WireGuard {
            private_key,
            peer_public_key,
            preshared_key,
            local_ipv4,
            allowed_ips,
            local_ipv6,
            mtu,
            keepalive_secs,
            reserved,
            amnezia,
        } => {
            put(&mut m, "type", "wireguard");
            put(&mut m, "private-key", private_key.clone());
            put(&mut m, "public-key", peer_public_key.clone());
            if let Some(psk) = preshared_key {
                put(&mut m, "pre-shared-key", psk.clone());
            }
            put(&mut m, "ip", local_ipv4.clone());
            if let Some(v6) = local_ipv6 {
                put(&mut m, "ipv6", v6.clone());
            }
            if !allowed_ips.is_empty() {
                put(
                    &mut m,
                    "allowed-ips",
                    Value::Sequence(allowed_ips.iter().cloned().map(Value::String).collect()),
                );
            }
            put(&mut m, "mtu", u64::from(*mtu));
            if *keepalive_secs != 0 {
                put(&mut m, "persistent-keepalive", u64::from(*keepalive_secs));
            }
            if let Some(res) = reserved {
                put(
                    &mut m,
                    "reserved",
                    Value::Sequence(res.iter().map(|&b| Value::from(u64::from(b))).collect()),
                );
            }
            if let Some(opts) = amnezia {
                let value = serde_yaml::to_value(opts).map_err(|_| {
                    ExportError::new(
                        format!("{prefix}.{AMNEZIA_WG_OPTION}"),
                        "failed to serialize AmneziaWG options",
                    )
                })?;
                put(&mut m, AMNEZIA_WG_OPTION, value);
            }
            false
        }
        OutboundSettings::ShadowTls { .. } => {
            return Err(ExportError::new(
                format!("{prefix}.type"),
                "standalone ShadowTLS and its detour chains cannot be exported as a Mihomo Shadowsocks plugin",
            ));
        }
        _ => {
            return Err(ExportError::new(
                format!("{prefix}.type"),
                "outbound protocol cannot be exported to Clash YAML",
            ))
        }
    };

    put(&mut m, "server", node.server.clone());
    if node.port != 0 || !matches!(node.settings, OutboundSettings::Mieru { .. }) {
        put(&mut m, "port", u64::from(node.port));
    }
    if node.udp
        || matches!(
            node.settings,
            OutboundSettings::Masque { .. } | OutboundSettings::Juicity { .. }
        )
    {
        put(&mut m, "udp", node.udp);
    }
    if node.tfo {
        put(&mut m, "tfo", true);
    }
    if node.mptcp {
        put(&mut m, "mptcp", true);
    }
    if let Some(dp) = &node.dialer_proxy {
        put(&mut m, "dialer-proxy", dp.clone());
    }
    if let Some(iface) = &node.interface_name {
        put(&mut m, "interface-name", iface.clone());
    }
    if let Some(mark) = node.routing_mark {
        put(&mut m, "routing-mark", u64::from(mark));
    }

    let tls_enabled = node.tls.as_ref().is_some_and(|t| t.enabled);
    if mandatory_tls && !tls_enabled {
        return Err(ExportError::new(
            format!("{prefix}.tls"),
            "TLS is required for this protocol",
        ));
    }
    if let Some(tls) = &node.tls {
        if tls.enabled {
            if !supports_tls {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "protocol does not support TLS in Clash YAML export",
                ));
            }
            if tls.ech_config.is_some() {
                return Err(ExportError::new(
                    format!("{prefix}.tls.ech"),
                    "ECH config export to Clash YAML is not supported yet",
                ));
            }
            if !implicit_tls {
                put(&mut m, "tls", true);
            }
            if let Some(sni) = &tls.sni {
                put(&mut m, "sni", sni.clone());
            }
            if !tls.alpn.is_empty() {
                put(
                    &mut m,
                    "alpn",
                    Value::Sequence(tls.alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            if tls.skip_cert_verify {
                put(&mut m, "skip-cert-verify", true);
            }
            if let Some(fp) = &tls.utls_fingerprint {
                put(&mut m, "client-fingerprint", fp.clone());
            }
            if let Some(reality) = &tls.reality {
                if reality.spider_x.is_some() {
                    return Err(ExportError::new(
                        format!("{prefix}.reality-opts.spider-x"),
                        "Reality spider-x export to Clash YAML is not supported yet",
                    ));
                }
                let mut rm = Mapping::new();
                put(&mut rm, "public-key", reality.public_key.clone());
                if !reality.short_id.is_empty() {
                    put(&mut rm, "short-id", reality.short_id.clone());
                }
                m.insert(key("reality-opts"), Value::Mapping(rm));
            }
        }
    }

    Ok(m)
}

fn export_clash_transport(
    m: &mut Mapping,
    transport: &TransportOpts,
    prefix: &str,
) -> Result<(), ExportError> {
    match transport {
        TransportOpts::Tcp => Ok(()),
        TransportOpts::Ws {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            if has_mihomo_ws_early_data_query(path) {
                return Err(ExportError::new(
                    format!("{prefix}.ws-opts.path"),
                    "Mihomo would reinterpret the ed query as WebSocket early data",
                ));
            }
            put(m, "network", "ws");
            let mut ws = Mapping::new();
            put(&mut ws, "path", path.clone());
            if !headers.is_empty() {
                let mut hm = Mapping::new();
                for (k, v) in headers {
                    put(&mut hm, k, v.clone());
                }
                ws.insert(key("headers"), Value::Mapping(hm));
            }
            if *max_early_data != 0 {
                put(&mut ws, "max-early-data", u64::from(*max_early_data));
            }
            if let Some(name) = early_data_header_name {
                put(&mut ws, "early-data-header-name", name.clone());
            }
            m.insert(key("ws-opts"), Value::Mapping(ws));
            Ok(())
        }
        TransportOpts::H2 {
            path,
            hosts,
            method,
            headers,
        } => {
            if method.as_deref().is_some_and(|method| method != "PUT") || !headers.is_empty() {
                return Err(ExportError::new(
                    format!("{prefix}.h2-opts"),
                    "Clash HTTP/2 cannot represent custom request methods or headers",
                ));
            }
            put(m, "network", "h2");
            let mut h2 = Mapping::new();
            put(&mut h2, "path", path.clone());
            h2.insert(
                key("host"),
                Value::Sequence(hosts.iter().cloned().map(Value::String).collect()),
            );
            m.insert(key("h2-opts"), Value::Mapping(h2));
            Ok(())
        }
        TransportOpts::Xhttp {
            path,
            host,
            mode,
            download,
        } => {
            put(m, "network", "xhttp");
            let mut xhttp = Mapping::new();
            if let Some(host) = host {
                put(&mut xhttp, "host", host.clone());
            }
            put(&mut xhttp, "path", path.clone());
            put(&mut xhttp, "mode", mode.clone());
            if let Some(download) = download {
                let field = format!("{prefix}.xhttp-opts.download-settings");
                if mode == "stream-one" {
                    return Err(ExportError::new(
                        field,
                        "stream-one has no download request",
                    ));
                }
                let mut settings = Mapping::new();
                for (key, value) in [
                    ("host", &download.host),
                    ("path", &download.path),
                    ("server", &download.server),
                    ("servername", &download.sni),
                ] {
                    if let Some(value) = value {
                        put(&mut settings, key, value.clone());
                    }
                }
                if let Some(port) = download.port {
                    put(&mut settings, "port", port);
                }
                if let Some(tls) = download.tls {
                    put(&mut settings, "tls", tls);
                }
                if let Some(skip) = download.skip_cert_verify {
                    put(&mut settings, "skip-cert-verify", skip);
                }
                if let Some(alpn) = &download.alpn {
                    settings.insert(
                        key("alpn"),
                        Value::Sequence(alpn.iter().cloned().map(Value::String).collect()),
                    );
                }
                if let Some(reality) = &download.reality {
                    if reality.spider_x.is_some() {
                        return Err(ExportError::new(
                            format!("{field}.reality-opts.spider-x"),
                            "Clash cannot represent this REALITY option",
                        ));
                    }
                    let mut value = Mapping::new();
                    put(&mut value, "public-key", reality.public_key.clone());
                    put(&mut value, "short-id", reality.short_id.clone());
                    settings.insert(key("reality-opts"), Value::Mapping(value));
                }
                if !download.headers.is_empty() {
                    let mut headers = Mapping::new();
                    for (name, value) in &download.headers {
                        put(&mut headers, name.as_str(), value.clone());
                    }
                    settings.insert(key("headers"), Value::Mapping(headers));
                }
                xhttp.insert(key("download-settings"), Value::Mapping(settings));
            }
            m.insert(key("xhttp-opts"), Value::Mapping(xhttp));
            Ok(())
        }
        TransportOpts::Grpc { service_name } | TransportOpts::GrpcPath { path: service_name } => {
            let name = match transport {
                TransportOpts::GrpcPath { .. } if service_name.starts_with('/') => {
                    service_name.as_str()
                }
                TransportOpts::Grpc { .. } if service_name.is_empty() => "//Tun",
                TransportOpts::Grpc { .. } if !service_name.starts_with('/') => {
                    service_name.as_str()
                }
                _ => {
                    return Err(ExportError::new(
                        format!("{prefix}.grpc-opts.grpc-service-name"),
                        "gRPC service name or path cannot be represented in Clash YAML",
                    ))
                }
            };
            put(m, "network", "grpc");
            let mut grpc = Mapping::new();
            put(&mut grpc, "grpc-service-name", name.to_owned());
            m.insert(key("grpc-opts"), Value::Mapping(grpc));
            Ok(())
        }
        _ => Err(ExportError::new(
            format!("{prefix}.network"),
            "transport cannot be exported to Clash YAML",
        )),
    }
}
