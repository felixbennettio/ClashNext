//! Bidirectional Sing-box JSON importer and exporter for [`IrProfile`].

use crate::{
    clash::{validate_outbounds, ImportError},
    export::{export_tuic_credentials, validate_anytls_export, ExportError},
    model::*,
};
use ipnet::IpNet;
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

type ImportResult<T> = Result<T, ImportError>;

fn import_err(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

struct JsonFields {
    path: String,
    map: Map<String, Value>,
}

impl JsonFields {
    fn optional<T: DeserializeOwned>(&mut self, key: &str) -> ImportResult<Option<T>> {
        self.map
            .remove(key)
            .map(|v| {
                serde_json::from_value(v)
                    .map_err(|_| import_err(format!("{}.{key}", self.path), "invalid value"))
            })
            .transpose()
    }

    fn required<T: DeserializeOwned>(&mut self, key: &str) -> ImportResult<T> {
        self.optional(key)?
            .ok_or_else(|| import_err(format!("{}.{key}", self.path), "missing field"))
    }

    fn text(&mut self, key: &str) -> ImportResult<String> {
        let value: String = self.required(key)?;
        if value.trim().is_empty() {
            return Err(import_err(
                format!("{}.{key}", self.path),
                "must not be blank",
            ));
        }
        Ok(value)
    }

    fn finish(&self) -> ImportResult<()> {
        if self.map.is_empty() {
            Ok(())
        } else {
            Err(import_err(&self.path, "contains unsupported options"))
        }
    }
}

/// Imports the static Sing-box JSON configuration subset (`log`, `inbounds`, `outbounds`, `route`)
/// into [`IrProfile`]. Unknown or unrepresentable fields fail explicitly rather than altering routing silently.
pub fn import_singbox_json(input: &str) -> ImportResult<IrProfile> {
    let root_val: Value =
        serde_json::from_str(input).map_err(|_| import_err("JSON", "invalid JSON document"))?;
    let Value::Object(map) = root_val else {
        return Err(import_err("JSON", "expected top-level JSON object"));
    };
    let mut root = JsonFields {
        path: "config".into(),
        map,
    };

    let mut profile = IrProfile::default();

    if let Some(log_map) = root.optional::<Map<String, Value>>("log")? {
        let mut log = JsonFields {
            path: "config.log".into(),
            map: log_map,
        };
        if let Some(level) = log.optional::<String>("level")? {
            profile.log_level = level;
        }
        let _ = log.optional::<bool>("timestamp")?;
        let _ = log.optional::<bool>("disabled")?;
        log.finish()?;
    }

    if let Some(inbounds) = root.optional::<Vec<Map<String, Value>>>("inbounds")? {
        for (i, map) in inbounds.into_iter().enumerate() {
            let mut inb = JsonFields {
                path: format!("inbounds[{i}]"),
                map,
            };
            let kind = inb.text("type")?;
            let _ = inb.optional::<String>("tag")?;
            match kind.as_str() {
                "mixed" | "socks" | "http" => {
                    if let Some(listen) = inb.optional::<String>("listen")? {
                        profile.allow_lan = matches!(listen.as_str(), "0.0.0.0" | "::");
                    }
                    if let Some(port) = inb.optional::<u16>("listen_port")? {
                        profile.mixed_port = port;
                    }
                    inb.finish()?;
                }
                _ => {
                    return Err(import_err(
                        format!("inbounds[{i}].type"),
                        "unsupported Sing-box inbound type",
                    ))
                }
            }
        }
    }

    let builtin_count = profile.nodes.len();
    let mut names: HashMap<String, usize> = profile
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.name.clone(), i))
        .collect();

    let mut raw_groups = Vec::new();
    let mut seen_builtin_direct = false;
    let mut seen_builtin_reject = false;

    if let Some(outbounds) = root.optional::<Vec<Map<String, Value>>>("outbounds")? {
        for (i, map) in outbounds.into_iter().enumerate() {
            let path = format!("outbounds[{i}]");
            let mut f = JsonFields {
                path: path.clone(),
                map,
            };
            let kind = f.text("type")?;
            let tag = f.text("tag")?;
            match kind.as_str() {
                "direct" => {
                    f.finish()?;
                    if tag == "DIRECT" {
                        if seen_builtin_direct {
                            return Err(import_err(format!("{path}.tag"), "duplicate tag"));
                        }
                        seen_builtin_direct = true;
                    } else {
                        let mut node = OutboundNode::direct();
                        node.name = tag.clone();
                        let id = names.len();
                        if names.insert(tag, id).is_some() {
                            return Err(import_err(format!("{path}.tag"), "duplicate tag"));
                        }
                        profile.nodes.push(node);
                    }
                }
                "block" => {
                    f.finish()?;
                    if tag == "REJECT" {
                        if seen_builtin_reject {
                            return Err(import_err(format!("{path}.tag"), "duplicate tag"));
                        }
                        seen_builtin_reject = true;
                    } else {
                        let mut node = OutboundNode::reject();
                        node.name = tag.clone();
                        let id = names.len();
                        if names.insert(tag, id).is_some() {
                            return Err(import_err(format!("{path}.tag"), "duplicate tag"));
                        }
                        profile.nodes.push(node);
                    }
                }
                "selector" | "urltest" => {
                    let group = parse_singbox_group(&kind, tag, &mut f)?;
                    f.finish()?;
                    raw_groups.push((path, group));
                }
                _ => {
                    let node = parse_singbox_node(&kind, tag.clone(), &mut f)?;
                    f.finish()?;
                    let id = names.len();
                    if names.insert(tag, id).is_some() {
                        return Err(import_err(
                            format!("{path}.tag"),
                            "duplicate or reserved tag",
                        ));
                    }
                    profile.nodes.push(node);
                }
            }
        }
    }

    for (path, group) in raw_groups {
        let id = names.len();
        if names.insert(group.name.clone(), id).is_some() {
            return Err(import_err(
                format!("{path}.tag"),
                "duplicate or reserved tag",
            ));
        }
        profile.groups.push(group);
    }

    if let Some(route_map) = root.optional::<Map<String, Value>>("route")? {
        let mut route = JsonFields {
            path: "route".into(),
            map: route_map,
        };
        if let Some(rule_sets) = route.optional::<Vec<Map<String, Value>>>("rule_set")? {
            for (i, rs_map) in rule_sets.into_iter().enumerate() {
                let rs_path = format!("route.rule_set[{i}]");
                let (tag, spec) = parse_singbox_rule_set(rs_map, &rs_path)?;
                if profile.rule_providers.insert(tag, spec).is_some() {
                    return Err(import_err(
                        format!("{rs_path}.tag"),
                        "duplicate rule_set tag",
                    ));
                }
            }
        }
        let mut compiled_rules = Vec::new();
        if let Some(rules) = route.optional::<Vec<Map<String, Value>>>("rules")? {
            for (i, rmap) in rules.into_iter().enumerate() {
                parse_singbox_rule(rmap, &format!("route.rules[{i}]"), &mut compiled_rules)?;
            }
        }
        if let Some(final_tag) = route.optional::<String>("final")? {
            if final_tag.trim().is_empty() {
                return Err(import_err("route.final", "must not be blank"));
            }
            compiled_rules.push(RuleSpec {
                rule_type: RuleType::Match,
                payload: String::new(),
                target: final_tag,
                no_resolve: false,
            });
        }
        route.finish()?;
        profile.rules = compiled_rules;
    }

    root.finish()?;
    validate_outbounds(&profile, &names, builtin_count)?;
    for (i, r) in profile.rules.iter().enumerate() {
        if !names.contains_key(&r.target) {
            return Err(import_err(
                format!("route.rules[{i}]"),
                "unknown route target",
            ));
        }
    }
    Ok(profile)
}

fn parse_singbox_group(kind: &str, tag: String, f: &mut JsonFields) -> ImportResult<OutboundGroup> {
    let proxies: Vec<String> = f.required("outbounds")?;
    if proxies.is_empty() {
        return Err(import_err(
            format!("{}.outbounds", f.path),
            "expected at least one outbound member",
        ));
    }
    match kind {
        "selector" => {
            let selected = f.optional::<String>("default")?;
            if let Some(sel) = &selected {
                if !proxies.contains(sel) {
                    return Err(import_err(
                        format!("{}.default", f.path),
                        "default member is not in outbounds",
                    ));
                }
            }
            let _ = f.optional::<bool>("interrupt_exist_connections")?;
            Ok(OutboundGroup {
                name: tag,
                kind: GroupKind::Select,
                proxies,
                test_url: default_probe_url(),
                interval_secs: default_probe_interval(),
                tolerance_ms: default_tolerance(),
                selected,
            })
        }
        "urltest" => {
            let test_url = f.optional("url")?.unwrap_or_else(default_probe_url);
            let interval_secs = match f.optional::<String>("interval")? {
                Some(raw) => parse_duration_secs(&raw).ok_or_else(|| {
                    import_err(format!("{}.interval", f.path), "invalid duration")
                })?,
                None => default_probe_interval(),
            };
            let tolerance_ms = f.optional("tolerance")?.unwrap_or_else(default_tolerance);
            let _ = f.optional::<bool>("interrupt_exist_connections")?;
            Ok(OutboundGroup {
                name: tag,
                kind: GroupKind::UrlTest,
                proxies,
                test_url,
                interval_secs,
                tolerance_ms,
                selected: None,
            })
        }
        _ => unreachable!(),
    }
}

fn parse_duration_secs(raw: &str) -> Option<u32> {
    if let Some(s) = raw.strip_suffix('s') {
        s.parse().ok()
    } else if let Some(m) = raw.strip_suffix('m') {
        m.parse::<u32>().ok()?.checked_mul(60)
    } else if let Some(h) = raw.strip_suffix('h') {
        h.parse::<u32>().ok()?.checked_mul(3600)
    } else {
        raw.parse().ok()
    }
}

fn parse_singbox_tls(f: &mut JsonFields, mandatory: bool) -> ImportResult<Option<TlsOpts>> {
    let Some(map) = f.optional::<Map<String, Value>>("tls")? else {
        if mandatory {
            return Err(import_err(
                format!("{}.tls", f.path),
                "TLS is required for this protocol",
            ));
        }
        return Ok(None);
    };
    let mut tf = JsonFields {
        path: format!("{}.tls", f.path),
        map,
    };
    let enabled = tf.optional::<bool>("enabled")?.unwrap_or(true);
    if mandatory && !enabled {
        return Err(import_err(
            &tf.path,
            "TLS cannot be disabled for this protocol",
        ));
    }
    if !enabled {
        tf.finish()?;
        return Ok(None);
    }
    let sni = tf.optional::<String>("server_name")?;
    let skip_cert_verify = tf.optional::<bool>("insecure")?.unwrap_or(false);
    let alpn = tf.optional::<Vec<String>>("alpn")?.unwrap_or_default();

    let utls_fingerprint = if let Some(umap) = tf.optional::<Map<String, Value>>("utls")? {
        let mut uf = JsonFields {
            path: format!("{}.utls", tf.path),
            map: umap,
        };
        let u_enabled = uf.optional::<bool>("enabled")?.unwrap_or(false);
        let fp = uf.optional::<String>("fingerprint")?;
        uf.finish()?;
        u_enabled.then(|| {
            fp.filter(|fp| !fp.is_empty())
                .unwrap_or_else(|| "chrome".into())
        })
    } else {
        None
    };

    let reality = if let Some(rmap) = tf.optional::<Map<String, Value>>("reality")? {
        let mut rf = JsonFields {
            path: format!("{}.reality", tf.path),
            map: rmap,
        };
        let r_enabled = rf.optional::<bool>("enabled")?.unwrap_or(true);
        let pub_key = rf.text("public_key")?;
        let short_id = rf.optional::<String>("short_id")?.unwrap_or_default();
        rf.finish()?;
        if r_enabled {
            Some(RealityOpts {
                public_key: pub_key,
                short_id,
                spider_x: None,
            })
        } else {
            None
        }
    } else {
        None
    };

    tf.finish()?;
    Ok(Some(TlsOpts {
        enabled: true,
        sni,
        alpn,
        skip_cert_verify,
        utls_fingerprint,
        ech_config: None,
        reality,
    }))
}

fn parse_anytls_singbox_tls(f: &mut JsonFields) -> ImportResult<TlsOpts> {
    let mut tls = JsonFields {
        path: format!("{}.tls", f.path),
        map: f.required("tls")?,
    };
    if !tls.optional::<bool>("enabled")?.unwrap_or(false) {
        return Err(import_err(&tls.path, "AnyTLS requires enabled TLS"));
    }
    if tls.optional::<bool>("insecure")?.unwrap_or(false) {
        return Err(import_err(
            format!("{}.insecure", tls.path),
            "AnyTLS requires TLS certificate verification",
        ));
    }
    let opts = TlsOpts {
        enabled: true,
        sni: tls
            .optional::<String>("server_name")?
            .filter(|name| !name.is_empty()),
        alpn: tls
            .optional::<OneOrMany<String>>("alpn")?
            .map(OneOrMany::into_vec)
            .unwrap_or_default(),
        ..Default::default()
    };
    tls.finish()?;
    Ok(opts)
}

fn parse_shadowtls_singbox_tls(
    f: &mut JsonFields,
    server: &str,
) -> ImportResult<(String, TlsOpts)> {
    let mut tls = JsonFields {
        path: format!("{}.tls", f.path),
        map: f.required("tls")?,
    };
    if !tls.optional::<bool>("enabled")?.unwrap_or(false) {
        return Err(import_err(&tls.path, "ShadowTLS requires enabled TLS"));
    }
    if tls.optional::<bool>("insecure")?.unwrap_or(false) {
        return Err(import_err(
            format!("{}.insecure", tls.path),
            "ShadowTLS requires TLS certificate verification",
        ));
    }
    let sni = tls
        .optional::<String>("server_name")?
        .unwrap_or_else(|| server.into());
    if !is_shadowtls_dns_name(&sni) {
        return Err(import_err(
            format!("{}.server_name", tls.path),
            "ShadowTLS requires a DNS name for the TLS handshake",
        ));
    }
    let alpn = tls
        .optional::<OneOrMany<String>>("alpn")?
        .map(OneOrMany::into_vec)
        .unwrap_or_default();
    // Reject TLS features the native client cannot honor, including uTLS, ECH and REALITY.
    tls.finish()?;
    let opts = TlsOpts {
        enabled: true,
        sni: Some(sni.clone()),
        alpn,
        ..Default::default()
    };
    Ok((sni, opts))
}

// Accept Go duration components when the total is a bounded whole number of seconds.
fn anytls_duration_secs(raw: &str) -> Option<u32> {
    const SECOND: u128 = 1_000_000_000;
    let mut remaining = raw.strip_prefix('+').unwrap_or(raw);
    if remaining == "0" {
        return Some(0);
    }
    if remaining.is_empty() {
        return None;
    }
    let mut nanos = 0u128;
    while !remaining.is_empty() {
        let number_end = remaining.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (number, units) = remaining.split_at(number_end);
        let unit_end = units
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(units.len());
        let (unit, rest) = units.split_at(unit_end);
        remaining = rest;
        let scale = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => SECOND,
            "m" => 60 * SECOND,
            "h" => 3600 * SECOND,
            _ => return None,
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        if !whole.is_empty() {
            nanos = nanos.checked_add(whole.parse::<u128>().ok()?.checked_mul(scale)?)?;
        }
        let fraction = fraction.trim_end_matches('0');
        if !fraction.is_empty() {
            let denominator = 10u128.checked_pow(u32::try_from(fraction.len()).ok()?)?;
            let scaled = fraction.parse::<u128>().ok()?.checked_mul(scale)?;
            if scaled % denominator != 0 {
                return None;
            }
            nanos = nanos.checked_add(scaled / denominator)?;
        }
    }
    if nanos % SECOND != 0 {
        return None;
    }
    u32::try_from(nanos / SECOND).ok()
}

fn parse_anytls_singbox_duration(f: &mut JsonFields, key: &str) -> ImportResult<Option<u32>> {
    f.optional::<String>(key)?
        .map(|raw| {
            anytls_duration_secs(&raw).ok_or_else(|| {
                import_err(
                    format!("{}.{key}", f.path),
                    "expected a nonnegative duration in whole seconds within the u32 range",
                )
            })
        })
        .transpose()
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum HttpHeaderValues {
    Single(String),
    Multiple(Vec<String>),
}

fn parse_singbox_http_headers(
    transport: &mut JsonFields,
) -> ImportResult<BTreeMap<String, Vec<String>>> {
    Ok(transport
        .optional::<BTreeMap<String, HttpHeaderValues>>("headers")?
        .unwrap_or_default()
        .into_iter()
        .map(|(name, values)| {
            let values = match values {
                HttpHeaderValues::Single(value) => vec![value],
                HttpHeaderValues::Multiple(values) => values,
            };
            (name, values)
        })
        .collect())
}

fn parse_singbox_transport(
    f: &mut JsonFields,
    tls: Option<&TlsOpts>,
) -> ImportResult<TransportOpts> {
    let Some(map) = f.optional::<Map<String, Value>>("transport")? else {
        return Ok(TransportOpts::Tcp);
    };
    let mut tr = JsonFields {
        path: format!("{}.transport", f.path),
        map,
    };
    let kind = tr.text("type")?;
    let out = match kind.as_str() {
        "ws" => {
            let path = tr.optional::<String>("path")?.unwrap_or_else(|| "/".into());
            let headers = tr
                .optional::<BTreeMap<String, String>>("headers")?
                .unwrap_or_default();
            let max_early_data = tr.optional::<u32>("max_early_data")?.unwrap_or(0);
            TransportOpts::Ws {
                path,
                headers,
                max_early_data,
                early_data_header_name: tr.optional("early_data_header_name")?,
            }
        }
        "http" => {
            if !tls.is_some_and(|options| options.enabled) {
                return Err(import_err(
                    &tr.path,
                    "Sing-box HTTP without TLS uses HTTP/1.1",
                ));
            }
            let mut hosts = tr.optional::<Vec<String>>("host")?.unwrap_or_default();
            if hosts.is_empty() {
                hosts.push("www.example.com".into());
            }
            TransportOpts::H2 {
                path: tr
                    .optional::<String>("path")?
                    .filter(|path| !path.is_empty())
                    .map(|path| {
                        if path.starts_with('/') {
                            path
                        } else {
                            format!("/{path}")
                        }
                    })
                    .unwrap_or_else(|| "/".into()),
                hosts,
                method: tr
                    .optional::<String>("method")?
                    .filter(|method| !method.is_empty()),
                headers: parse_singbox_http_headers(&mut tr)?,
            }
        }
        "grpc" => TransportOpts::Grpc {
            service_name: tr.optional("service_name")?.unwrap_or_default(),
        },
        "httpupgrade" => TransportOpts::HttpUpgrade {
            path: tr.optional::<String>("path")?.unwrap_or_else(|| "/".into()),
            host: tr.optional::<String>("host")?,
            headers: parse_singbox_http_headers(&mut tr)?,
        },
        _ => {
            return Err(import_err(
                format!("{}.type", tr.path),
                "unsupported Sing-box transport",
            ))
        }
    };
    tr.finish()?;
    Ok(out)
}

fn parse_singbox_node(kind: &str, tag: String, f: &mut JsonFields) -> ImportResult<OutboundNode> {
    let server = f.text("server")?;
    let port: u16 = f.required("server_port")?;
    if port == 0 {
        return Err(import_err(
            format!("{}.server_port", f.path),
            "port must be nonzero",
        ));
    }
    let dialer_proxy = f.optional::<String>("detour")?;
    let interface_name = f.optional::<String>("bind_interface")?;
    let routing_mark = f.optional::<u32>("routing_mark")?;
    let tfo = f.optional::<bool>("tcp_fast_open")?.unwrap_or(false);
    let mptcp = f.optional::<bool>("tcp_multi_path")?.unwrap_or(false);
    let net_mode = f.optional::<String>("network")?;
    let mut udp = match net_mode.as_deref() {
        Some(_) if kind == "anytls" => {
            return Err(import_err(
                format!("{}.network", f.path),
                "Sing-box AnyTLS has no network option",
            ))
        }
        None if matches!(kind, "shadowtls" | "naive") => false,
        Some(_) if kind == "naive" => {
            return Err(import_err(
                format!("{}.network", f.path),
                "Sing-box NaiveProxy has no network option",
            ));
        }
        Some(_) if kind == "shadowtls" => {
            return Err(import_err(
                format!("{}.network", f.path),
                "Sing-box ShadowTLS is TCP-only and has no network option",
            ));
        }
        None if kind == "ssh" => false,
        Some("udp" | "tcp_and_udp") if kind == "ssh" => {
            return Err(import_err(
                format!("{}.network", f.path),
                "SSH supports only TCP",
            ))
        }
        Some("udp") if kind == "hysteria2" => {
            return Err(import_err(
                format!("{}.network", f.path),
                "UDP-only Hysteria2 nodes are unsupported",
            ))
        }
        Some("udp") if matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks") => {
            return Err(import_err(
                format!("{}.network", f.path),
                "UDP-only outbounds cannot be represented for this protocol",
            ));
        }
        None | Some("tcp_and_udp") | Some("udp") => true,
        Some("tcp") => false,
        Some(_) => {
            return Err(import_err(
                format!("{}.network", f.path),
                "invalid outbound network",
            ))
        }
    };

    let (settings, tls) = match kind {
        "http" => {
            let username = f.optional::<String>("username")?;
            let password = f.optional::<String>("password")?;
            let tls = parse_singbox_tls(f, false)?;
            (OutboundSettings::Http { username, password }, tls)
        }
        "socks" => {
            let version = match f.optional::<String>("version")?.as_deref() {
                None | Some("5") => "5",
                Some("4") => "4",
                Some("4a") => "4a",
                Some(_) => {
                    return Err(import_err(
                        format!("{}.version", f.path),
                        "unsupported SOCKS version",
                    ))
                }
            };
            let username = f.optional::<String>("username")?;
            let password = f.optional::<String>("password")?;
            if version == "5" {
                (
                    OutboundSettings::Socks {
                        version: 5,
                        username,
                        password,
                    },
                    parse_singbox_tls(f, false)?,
                )
            } else {
                if password.is_some() || (net_mode.is_some() && udp) {
                    return Err(import_err(
                        &f.path,
                        "SOCKS4 and SOCKS4a accept a user ID over TCP",
                    ));
                }
                udp = false;
                let settings = if version == "4a" {
                    OutboundSettings::Socks4a { username }
                } else {
                    OutboundSettings::Socks {
                        version: 4,
                        username,
                        password: None,
                    }
                };
                (settings, None)
            }
        }
        "ssh" => {
            // Sing-box accepts the inline key as a string or an array of lines.
            let private_key = f
                .optional::<OneOrMany<String>>("private_key")?
                .map(|key| key.into_vec().join("\n"));
            (
                OutboundSettings::Ssh {
                    username: f.text("user")?,
                    password: f.optional("password")?,
                    private_key,
                    host_keys: f.optional("host_key")?.unwrap_or_default(),
                    private_key_passphrase: f.optional("private_key_passphrase")?,
                },
                None,
            )
        }
        "shadowsocks" => {
            let cipher = f.text("method")?;
            let password = f.text("password")?;
            let plugin = f.optional::<String>("plugin")?;
            if plugin.as_deref() == Some(SHADOWTLS_PLUGIN) {
                return Err(import_err(
                    format!("{}.plugin", f.path),
                    "Sing-box requires a standalone ShadowTLS outbound and detour, not a Shadowsocks plugin",
                ));
            }
            let plugin_opts = f
                .optional::<BTreeMap<String, String>>("plugin_opts")?
                .unwrap_or_default();
            (
                OutboundSettings::Shadowsocks {
                    cipher,
                    password,
                    plugin,
                    plugin_opts,
                },
                None,
            )
        }
        "trojan" => {
            let password = f.text("password")?;
            let tls = parse_singbox_tls(f, true)?;
            let transport = parse_singbox_transport(f, tls.as_ref())?;
            (
                OutboundSettings::Trojan {
                    password,
                    transport,
                },
                tls,
            )
        }
        "naive" => {
            if f.optional::<Value>("udp_over_tcp")?
                .is_some_and(|v| v != Value::Bool(false))
            {
                return Err(import_err(
                    format!("{}.udp_over_tcp", f.path),
                    "NaiveProxy UDP-over-TCP is unsupported",
                ));
            }
            let mut tls = JsonFields {
                path: format!("{}.tls", f.path),
                map: f.required("tls")?,
            };
            let opts = TlsOpts {
                enabled: tls.optional("enabled")?.unwrap_or(false),
                sni: tls.optional("server_name")?,
                skip_cert_verify: tls.optional("insecure")?.unwrap_or(false),
                ..Default::default()
            };
            tls.finish()?;
            (
                OutboundSettings::NaiveProxy {
                    username: f.text("username")?,
                    password: f.text("password")?,
                    quic: f.optional("quic")?.unwrap_or(false),
                    padding: true,
                },
                Some(opts),
            )
        }
        "anytls" => {
            if f.optional::<Value>("padding_scheme")?.is_some() {
                return Err(import_err(
                    format!("{}.padding_scheme", f.path),
                    "padding_scheme is only a Sing-box AnyTLS inbound option",
                ));
            }
            (
                OutboundSettings::AnyTls {
                    password: f.text("password")?,
                    padding_scheme: Vec::new(),
                    idle_session_check_interval_secs: parse_anytls_singbox_duration(
                        f,
                        "idle_session_check_interval",
                    )?,
                    idle_session_timeout_secs: parse_anytls_singbox_duration(
                        f,
                        "idle_session_timeout",
                    )?,
                    min_idle_session: f.optional("min_idle_session")?,
                },
                Some(parse_anytls_singbox_tls(f)?),
            )
        }
        "shadowtls" => {
            // Sing-box defaults an unspecified version to v1.
            let version = f.optional::<u8>("version")?.unwrap_or(1);
            if !(1..=3).contains(&version) {
                return Err(import_err(
                    format!("{}.version", f.path),
                    "expected ShadowTLS version 1, 2, or 3",
                ));
            }
            let password = if version == 1 {
                f.optional("password")?.unwrap_or_default()
            } else {
                f.text("password")?
            };
            let (handshake_sni, tls) = parse_shadowtls_singbox_tls(f, &server)?;
            (
                OutboundSettings::ShadowTls {
                    version,
                    password,
                    handshake_sni,
                },
                Some(tls),
            )
        }
        "vmess" => {
            let uuid = f.text("uuid")?;
            let alter_id = f.optional::<u16>("alter_id")?.unwrap_or(0);
            let cipher = f
                .optional::<String>("security")?
                .unwrap_or_else(|| "auto".into());
            let tls = parse_singbox_tls(f, false)?;
            let transport = parse_singbox_transport(f, tls.as_ref())?;
            (
                OutboundSettings::Vmess {
                    uuid,
                    alter_id,
                    cipher,
                    transport,
                },
                tls,
            )
        }
        "hysteria2" => {
            let password = f.text("password")?;
            let tls = parse_singbox_tls(f, true)?;
            let obfs_salamander = if let Some(map) = f.optional::<Map<String, Value>>("obfs")? {
                let mut obfs = JsonFields {
                    path: format!("{}.obfs", f.path),
                    map,
                };
                if obfs.text("type")? != "salamander" {
                    return Err(import_err(&obfs.path, "unsupported Hysteria2 obfuscation"));
                }
                let password = obfs.text("password")?;
                obfs.finish()?;
                Some(password)
            } else {
                None
            };
            let hop_interval_secs = match f.optional::<String>("hop_interval")? {
                Some(raw) => parse_duration_secs(&raw)
                    .filter(|&secs| secs != 0)
                    .ok_or_else(|| {
                        import_err(format!("{}.hop_interval", f.path), "invalid hop interval")
                    })?,
                None => super::model::default_hop_interval(),
            };
            let port_hopping = f
                .optional::<Vec<String>>("server_ports")?
                .map(|ports| ports.join(",").replace(':', "-"));
            (
                OutboundSettings::Hysteria2 {
                    password,
                    obfs_salamander,
                    up_mbps: f.optional("up_mbps")?,
                    down_mbps: f.optional("down_mbps")?,
                    port_hopping,
                    hop_interval_secs,
                },
                tls,
            )
        }
        "tuic" => {
            if net_mode.as_deref() == Some("udp") {
                return Err(import_err(
                    format!("{}.network", f.path),
                    "UDP-only TUIC nodes are unsupported",
                ));
            }
            (
                OutboundSettings::Tuic {
                    version: 5,
                    uuid: Some(f.text("uuid")?),
                    password: Some(f.text("password")?),
                    token: None,
                    congestion_control: f
                        .optional("congestion_control")?
                        .unwrap_or_else(|| "cubic".into()),
                    udp_relay_mode: f
                        .optional("udp_relay_mode")?
                        .unwrap_or_else(|| "native".into()),
                    zero_rtt: f.optional("zero_rtt_handshake")?.unwrap_or(false),
                },
                parse_singbox_tls(f, true)?,
            )
        }
        "vless" => {
            let uuid = f.text("uuid")?;
            let flow = f.optional::<String>("flow")?;
            let packet_encoding = match f.optional::<String>("packet_encoding")?.as_deref() {
                None | Some("xudp") => VlessPacketEncoding::Xudp,
                Some("") => VlessPacketEncoding::Fixed,
                Some("packetaddr") => VlessPacketEncoding::PacketAddr,
                Some(_) => {
                    return Err(import_err(
                        format!("{}.packet_encoding", f.path),
                        "unsupported VLESS packet encoding",
                    ))
                }
            };
            let tls = parse_singbox_tls(f, false)?;
            let transport = parse_singbox_transport(f, tls.as_ref())?;
            (
                OutboundSettings::Vless {
                    uuid,
                    flow,
                    packet_encoding,
                    transport,
                },
                tls,
            )
        }
        "wireguard" => {
            let private_key = f.text("private_key")?;
            let peer_public_key = f.text("peer_public_key")?;
            let preshared_key = f.optional::<String>("pre_shared_key")?;
            let addrs: Vec<String> = f.required("local_address")?;
            let mut local_ipv4 = None;
            let mut local_ipv6 = None;
            for a in addrs {
                // Validate a CIDR before normalization drops the IPv4 prefix.
                if a.contains('/') && a.parse::<IpNet>().is_err() {
                    return Err(import_err(
                        format!("{}.local_address", f.path),
                        "invalid WireGuard local address CIDR",
                    ));
                }
                let bare = a.split('/').next().unwrap_or(&a);
                if bare.contains(':') {
                    local_ipv6 = Some(a);
                } else {
                    local_ipv4 = Some(bare.to_owned());
                }
            }
            let Some(local_ipv4) = local_ipv4 else {
                return Err(import_err(
                    format!("{}.local_address", f.path),
                    "WireGuard requires an IPv4 local_address",
                ));
            };
            let allowed_ips = f
                .optional::<Vec<String>>("allowed_ips")?
                .unwrap_or_default();
            let mtu = f.optional::<u16>("mtu")?.unwrap_or(1420);
            let keepalive_secs = f
                .optional::<u16>("persistent_keepalive_interval")?
                .unwrap_or(0);
            let reserved = f.optional::<[u8; 3]>("reserved")?;
            (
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
                    amnezia: None,
                },
                None,
            )
        }
        _ => {
            return Err(import_err(
                format!("{}.type", f.path),
                "unsupported Sing-box outbound protocol",
            ))
        }
    };

    let node = OutboundNode {
        name: tag,
        server,
        port,
        udp,
        tfo,
        mptcp,
        tls,
        dialer_proxy,
        interface_name,
        routing_mark,
        settings,
    };
    if kind == "naive" {
        node.validate_naive()
            .map_err(|reason| import_err(&f.path, reason))?;
    }
    Ok(node)
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(v) => vec![v],
            Self::Many(v) => v,
        }
    }
}

fn parse_singbox_rule(
    map: Map<String, Value>,
    path: &str,
    out: &mut Vec<RuleSpec>,
) -> ImportResult<()> {
    let mut f = JsonFields {
        path: path.into(),
        map,
    };
    let action = f.optional::<String>("action")?;
    let outbound = match (action.as_deref(), f.optional::<String>("outbound")?) {
        (None | Some("route"), Some(tag)) if !tag.trim().is_empty() => tag,
        (Some("reject"), None) => match f.optional::<String>("method")?.as_deref() {
            None | Some("default") => "REJECT".to_string(),
            Some("drop") => "REJECT-DROP".to_string(),
            _ => {
                return Err(import_err(
                    format!("{path}.method"),
                    "unsupported reject method",
                ))
            }
        },
        _ => {
            return Err(import_err(
                path,
                "expected route outbound tag or reject action",
            ))
        }
    };
    let no_resolve = f.optional::<bool>("no_resolve")?.unwrap_or(false);

    let mut extracted: Vec<(RuleType, String)> = Vec::new();
    let mut matched_kinds = 0usize;

    for (field, rtype) in [
        ("domain", RuleType::Domain),
        ("domain_suffix", RuleType::DomainSuffix),
        ("domain_keyword", RuleType::DomainKeyword),
        ("domain_regex", RuleType::DomainRegex),
        ("process_name", RuleType::ProcessName),
        ("process_path", RuleType::ProcessPath),
        ("network", RuleType::Network),
        ("rule_set", RuleType::RuleSet),
    ] {
        if let Some(vals) = f.optional::<OneOrMany<String>>(field)? {
            matched_kinds += 1;
            for v in vals.into_vec() {
                if v.trim().is_empty() {
                    return Err(import_err(format!("{path}.{field}"), "empty rule value"));
                }
                extracted.push((rtype, v));
            }
        }
    }

    if let Some(cidrs) = f.optional::<OneOrMany<String>>("ip_cidr")? {
        matched_kinds += 1;
        for c in cidrs.into_vec() {
            let net: IpNet = c
                .parse()
                .map_err(|_| import_err(format!("{path}.ip_cidr"), "invalid CIDR"))?;
            let rtype = if net.addr().is_ipv6() {
                RuleType::IpCidr6
            } else {
                RuleType::IpCidr
            };
            extracted.push((rtype, c));
        }
    }

    for (num_field, range_field, rtype) in [
        ("port", "port_range", RuleType::DstPort),
        ("source_port", "source_port_range", RuleType::SrcPort),
    ] {
        if let Some(ports) = f.optional::<OneOrMany<u16>>(num_field)? {
            matched_kinds += 1;
            for p in ports.into_vec() {
                extracted.push((rtype, p.to_string()));
            }
        }
        if let Some(ranges) = f.optional::<OneOrMany<String>>(range_field)? {
            matched_kinds += 1;
            for r in ranges.into_vec() {
                let normalized = r.replace(':', "-");
                extracted.push((rtype, normalized));
            }
        }
    }

    f.finish()?;
    if matched_kinds == 0 && outbound == "REJECT-DROP" && action.as_deref() == Some("reject") {
        extracted.push((RuleType::Match, String::new()));
        matched_kinds = 1;
    }
    if matched_kinds != 1 || extracted.is_empty() {
        return Err(import_err(
            path,
            "each Sing-box rule must specify exactly one predicate category",
        ));
    }

    for (rule_type, payload) in extracted {
        out.push(RuleSpec {
            rule_type,
            payload,
            target: outbound.clone(),
            no_resolve,
        });
    }
    Ok(())
}

fn has_binary_ruleset_ext(raw: &str) -> bool {
    let lower = raw
        .split(['?', '#'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    lower.ends_with(".srs") || lower.ends_with(".mrs")
}

fn parse_singbox_inline_rule_item(
    map: Map<String, Value>,
    path: &str,
    out: &mut Vec<String>,
) -> ImportResult<()> {
    let mut f = JsonFields {
        path: path.into(),
        map,
    };
    let before = out.len();
    for (field, prefix) in [
        ("domain", "DOMAIN"),
        ("domain_suffix", "DOMAIN-SUFFIX"),
        ("domain_keyword", "DOMAIN-KEYWORD"),
        ("domain_regex", "DOMAIN-REGEX"),
    ] {
        if let Some(vals) = f.optional::<OneOrMany<String>>(field)? {
            for raw in vals.into_vec() {
                let cleaned = if field == "domain_suffix" {
                    raw.trim().strip_prefix('.').unwrap_or(raw.trim())
                } else {
                    raw.trim()
                };
                if cleaned.is_empty() || (field != "domain_regex" && cleaned.contains(',')) {
                    return Err(import_err(format!("{path}.{field}"), "invalid rule value"));
                }
                if field == "domain_regex" && regex::Regex::new(cleaned).is_err() {
                    return Err(import_err(
                        format!("{path}.domain_regex"),
                        "invalid domain regex",
                    ));
                }
                out.push(format!("{prefix},{cleaned}"));
            }
        }
    }
    if let Some(cidrs) = f.optional::<OneOrMany<String>>("ip_cidr")? {
        for c in cidrs.into_vec() {
            let trimmed = c.trim();
            let net: IpNet = trimmed
                .parse()
                .map_err(|_| import_err(format!("{path}.ip_cidr"), "invalid CIDR"))?;
            let prefix = if net.addr().is_ipv6() {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            };
            out.push(format!("{prefix},{trimmed}"));
        }
    }
    f.finish()?;
    if out.len() == before {
        return Err(import_err(
            path,
            "inline rule_set item must specify at least one predicate",
        ));
    }
    Ok(())
}

fn parse_singbox_rule_set(
    map: Map<String, Value>,
    path: &str,
) -> ImportResult<(String, RuleProviderSpec)> {
    let mut f = JsonFields {
        path: path.into(),
        map,
    };
    let tag = f.text("tag")?;
    let kind = f.text("type")?;
    let format = match f.optional::<String>("format")? {
        None => String::new(),
        Some(fmt) => match fmt.trim().to_ascii_lowercase().as_str() {
            "source" | "json" => String::new(),
            "yaml" => "yaml".into(),
            "text" => "text".into(),
            "binary" | "srs" | "mrs" => {
                return Err(import_err(
                    format!("{path}.format"),
                    "binary srs rule_set format is unsupported",
                ))
            }
            _ => {
                return Err(import_err(
                    format!("{path}.format"),
                    "unsupported rule_set format",
                ))
            }
        },
    };
    let spec = match kind.as_str() {
        "inline" => {
            let items: Vec<Map<String, Value>> = f.required("rules")?;
            let mut payload = Vec::new();
            for (j, item) in items.into_iter().enumerate() {
                parse_singbox_inline_rule_item(item, &format!("{path}.rules[{j}]"), &mut payload)?;
            }
            f.finish()?;
            RuleProviderSpec {
                behavior: RuleSetBehavior::Classical,
                format,
                path: None,
                url: None,
                payload,
            }
        }
        "local" => {
            let file_path = f.text("path")?;
            if has_binary_ruleset_ext(&file_path) {
                return Err(import_err(
                    format!("{path}.path"),
                    "binary srs rule_set format is unsupported",
                ));
            }
            f.finish()?;
            RuleProviderSpec {
                behavior: RuleSetBehavior::Classical,
                format,
                path: Some(file_path),
                url: None,
                payload: Vec::new(),
            }
        }
        "remote" => {
            let url = f.text("url")?;
            if has_binary_ruleset_ext(&url) {
                return Err(import_err(
                    format!("{path}.url"),
                    "binary srs rule_set format is unsupported",
                ));
            }
            let _ = f.optional::<String>("download_detour")?;
            let _ = f.optional::<String>("update_interval")?;
            f.finish()?;
            RuleProviderSpec {
                behavior: RuleSetBehavior::Classical,
                format,
                path: None,
                url: Some(url),
                payload: Vec::new(),
            }
        }
        _ => {
            return Err(import_err(
                format!("{path}.type"),
                "unsupported Sing-box rule_set type",
            ))
        }
    };
    Ok((tag, spec))
}

/// Compiles [`IrProfile`] into a formatted Sing-box JSON configuration document.
pub fn export_singbox_json(profile: &IrProfile) -> Result<String, ExportError> {
    if profile.mode != RoutingMode::Rule {
        return Err(ExportError::new(
            "mode",
            "Sing-box export requires rule routing mode",
        ));
    }

    let listen_ip = if profile.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen_ip,
        "listen_port": profile.mixed_port,
    })];

    let mut outbounds = Vec::new();
    for (idx, node) in profile.nodes.iter().enumerate() {
        if node.dialer_proxy.as_deref() == Some("REJECT-DROP") {
            return Err(ExportError::new(
                format!("nodes[{idx}].detour"),
                "Sing-box reject/drop cannot be an outbound detour",
            ));
        }
        if node != &OutboundNode::reject_drop() {
            outbounds.push(export_singbox_node(node, idx)?);
        }
    }
    for (idx, group) in profile.groups.iter().enumerate() {
        if group.proxies.iter().any(|p| p == "REJECT-DROP") {
            return Err(ExportError::new(
                format!("groups[{idx}].proxies"),
                "Sing-box reject/drop is a route action and cannot be a group member",
            ));
        }
        outbounds.push(export_singbox_group(group, idx)?);
    }

    let mut rules_json = Vec::new();
    let mut final_tag: Option<String> = None;
    for (i, rule) in profile.rules.iter().enumerate() {
        if rule.rule_type == RuleType::Match {
            if i + 1 == profile.rules.len() {
                if rule.target == "REJECT-DROP" {
                    rules_json.push(json!({"action": "reject", "method": "drop"}));
                } else {
                    final_tag = Some(rule.target.clone());
                }
                break;
            } else {
                return Err(ExportError::new(
                    format!("rules[{i}]"),
                    "MATCH rule must appear last when exporting to Sing-box route.final",
                ));
            }
        }
        rules_json.push(export_singbox_rule(rule, i)?);
    }

    let mut route_obj = Map::new();
    route_obj.insert("rules".to_string(), Value::Array(rules_json));
    if let Some(ft) = final_tag {
        route_obj.insert("final".to_string(), Value::String(ft));
    }

    let doc = json!({
        "log": { "level": profile.log_level },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": Value::Object(route_obj),
    });

    serde_json::to_string_pretty(&doc)
        .map_err(|_| ExportError::new("profile", "failed to serialize Sing-box JSON"))
}

fn validate_shadowtls_singbox_export(
    node: &OutboundNode,
    version: u8,
    password: &str,
    handshake_sni: &str,
    prefix: &str,
) -> Result<(), ExportError> {
    if node.udp {
        return Err(ExportError::new(
            format!("{prefix}.network"),
            "ShadowTLS supports only TCP",
        ));
    }
    if !(1..=3).contains(&version) {
        return Err(ExportError::new(
            format!("{prefix}.version"),
            "expected ShadowTLS version 1, 2, or 3",
        ));
    }
    if version != 1 && password.trim().is_empty() {
        return Err(ExportError::new(
            format!("{prefix}.password"),
            "must not be blank",
        ));
    }
    let tls = node.tls.as_ref().filter(|tls| tls.enabled).ok_or_else(|| {
        ExportError::new(format!("{prefix}.tls"), "ShadowTLS requires enabled TLS")
    })?;
    if tls.skip_cert_verify {
        return Err(ExportError::new(
            format!("{prefix}.tls.insecure"),
            "ShadowTLS requires TLS certificate verification",
        ));
    }
    if tls.utls_fingerprint.is_some() || tls.ech_config.is_some() || tls.reality.is_some() {
        return Err(ExportError::new(
            format!("{prefix}.tls"),
            "ShadowTLS does not support uTLS, ECH, or REALITY",
        ));
    }
    if !is_shadowtls_dns_name(handshake_sni) {
        return Err(ExportError::new(
            format!("{prefix}.tls.server_name"),
            "ShadowTLS requires a DNS name for the TLS handshake",
        ));
    }
    if tls.sni.as_deref().is_some_and(|sni| sni != handshake_sni) {
        return Err(ExportError::new(
            format!("{prefix}.tls.server_name"),
            "conflicts with the ShadowTLS handshake name",
        ));
    }
    Ok(())
}

fn export_singbox_node(node: &OutboundNode, index: usize) -> Result<Value, ExportError> {
    let prefix = format!("nodes[{index}]");
    match &node.settings {
        OutboundSettings::Direct => return Ok(json!({"type": "direct", "tag": node.name})),
        OutboundSettings::Reject {
            drop_silently: false,
        } => return Ok(json!({"type": "block", "tag": node.name})),
        OutboundSettings::Reject {
            drop_silently: true,
        } => {
            return Err(ExportError::new(
                prefix,
                "named silent-drop outbound cannot be exported to Sing-box",
            ))
        }
        _ => {}
    }

    let mandatory_tls = matches!(
        node.settings,
        OutboundSettings::Trojan { .. }
            | OutboundSettings::Hysteria2 { .. }
            | OutboundSettings::Tuic { .. }
            | OutboundSettings::AnyTls { .. }
    );
    let mut m = Map::new();
    let (kind, tls_allowed) = match &node.settings {
        OutboundSettings::Http { username, password } => {
            if let Some(u) = username {
                m.insert("username".into(), Value::String(u.clone()));
            }
            if let Some(p) = password {
                m.insert("password".into(), Value::String(p.clone()));
            }
            ("http", true)
        }
        OutboundSettings::Socks {
            version,
            username,
            password,
        } => {
            let ver = match version {
                4 => "4",
                5 => "5",
                _ => {
                    return Err(ExportError::new(
                        format!("{prefix}.version"),
                        "unsupported SOCKS version",
                    ))
                }
            };
            m.insert("version".into(), Value::String(ver.into()));
            if let Some(u) = username {
                m.insert("username".into(), Value::String(u.clone()));
            }
            if let Some(p) = password {
                m.insert("password".into(), Value::String(p.clone()));
            }
            ("socks", *version == 5)
        }
        OutboundSettings::Socks4a { username } => {
            m.insert("version".into(), Value::String("4a".into()));
            if let Some(username) = username {
                m.insert("username".into(), Value::String(username.clone()));
            }
            ("socks", false)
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
                    format!("{prefix}.network"),
                    "SSH supports only TCP",
                ));
            }
            if node.tls.is_some() {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "SSH does not support TLS",
                ));
            }
            m.insert("user".into(), Value::String(username.clone()));
            if !host_keys.is_empty() {
                m.insert("host_key".into(), json!(host_keys));
            }
            if let Some(password) = password {
                m.insert("password".into(), Value::String(password.clone()));
            }
            if let Some(private_key) = private_key {
                m.insert("private_key".into(), Value::String(private_key.clone()));
            }
            if let Some(passphrase) = private_key_passphrase {
                m.insert(
                    "private_key_passphrase".into(),
                    Value::String(passphrase.clone()),
                );
            }
            ("ssh", false)
        }
        OutboundSettings::Shadowsocks {
            cipher,
            password,
            plugin,
            plugin_opts,
        } => {
            if plugin.as_deref() == Some(SHADOWTLS_PLUGIN) {
                return Err(ExportError::new(
                    format!("{prefix}.plugin"),
                    "the Mihomo ShadowTLS plugin cannot be exported to Sing-box without rewriting the outbound as a detour chain",
                ));
            }
            m.insert("method".into(), Value::String(cipher.clone()));
            m.insert("password".into(), Value::String(password.clone()));
            if let Some(pl) = plugin {
                m.insert("plugin".into(), Value::String(pl.clone()));
            }
            if !plugin_opts.is_empty() {
                m.insert(
                    "plugin_opts".into(),
                    serde_json::to_value(plugin_opts).unwrap(),
                );
            }
            ("shadowsocks", false)
        }
        OutboundSettings::Trojan {
            password,
            transport,
        } => {
            m.insert("password".into(), Value::String(password.clone()));
            if let Some(tr) = export_singbox_transport(transport, node.tls.as_ref(), &prefix)? {
                m.insert("transport".into(), tr);
            }
            ("trojan", true)
        }
        OutboundSettings::NaiveProxy {
            username, password, ..
        } => {
            node.validate_naive()
                .map_err(|reason| ExportError::new(&prefix, reason))?;
            m.insert("username".into(), Value::String(username.clone()));
            m.insert("password".into(), Value::String(password.clone()));
            ("naive", true)
        }
        OutboundSettings::AnyTls {
            password,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
        } => {
            validate_anytls_export(node, password, padding_scheme, &prefix, "padding_scheme")?;
            if !node.udp {
                return Err(ExportError::new(
                    format!("{prefix}.network"),
                    "Sing-box AnyTLS cannot disable UDP relay",
                ));
            }
            m.insert("password".into(), Value::String(password.clone()));
            if let Some(interval) = idle_session_check_interval_secs {
                m.insert(
                    "idle_session_check_interval".into(),
                    Value::String(format!("{interval}s")),
                );
            }
            if let Some(timeout) = idle_session_timeout_secs {
                m.insert(
                    "idle_session_timeout".into(),
                    Value::String(format!("{timeout}s")),
                );
            }
            if let Some(min) = min_idle_session {
                m.insert("min_idle_session".into(), Value::from(*min));
            }
            ("anytls", true)
        }
        OutboundSettings::ShadowTls {
            version,
            password,
            handshake_sni,
        } => {
            validate_shadowtls_singbox_export(node, *version, password, handshake_sni, &prefix)?;
            m.insert("version".into(), Value::from(*version));
            if !password.is_empty() {
                m.insert("password".into(), Value::String(password.clone()));
            }
            ("shadowtls", true)
        }
        OutboundSettings::Vmess {
            uuid,
            alter_id,
            cipher,
            transport,
        } => {
            m.insert("uuid".into(), Value::String(uuid.clone()));
            if *alter_id != 0 {
                m.insert("alter_id".into(), Value::from(*alter_id));
            }
            m.insert("security".into(), Value::String(cipher.clone()));
            if let Some(tr) = export_singbox_transport(transport, node.tls.as_ref(), &prefix)? {
                m.insert("transport".into(), tr);
            }
            ("vmess", true)
        }
        OutboundSettings::Hysteria2 {
            password,
            obfs_salamander,
            up_mbps,
            down_mbps,
            port_hopping,
            hop_interval_secs,
        } => {
            m.insert("password".into(), Value::String(password.clone()));
            if let Some(obfs_password) = obfs_salamander {
                m.insert(
                    "obfs".into(),
                    json!({"type": "salamander", "password": obfs_password}),
                );
            }
            if let Some(up) = up_mbps {
                m.insert("up_mbps".into(), Value::from(*up));
            }
            if let Some(down) = down_mbps {
                m.insert("down_mbps".into(), Value::from(*down));
            }
            if let Some(ports) = port_hopping {
                let ports: Vec<_> = ports
                    .split(',')
                    .map(|range| range.trim().replace('-', ":"))
                    .collect();
                m.insert("server_ports".into(), json!(ports));
            }
            if *hop_interval_secs != super::model::default_hop_interval() {
                m.insert(
                    "hop_interval".into(),
                    Value::String(format!("{hop_interval_secs}s")),
                );
            }
            ("hysteria2", true)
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
            let (uuid, password) = export_tuic_credentials(
                &prefix,
                *version,
                uuid.as_deref(),
                password.as_deref(),
                token.as_deref(),
            )?;
            m.insert("uuid".into(), Value::String(uuid.into()));
            m.insert("password".into(), Value::String(password.into()));
            m.insert(
                "congestion_control".into(),
                Value::String(congestion_control.clone()),
            );
            m.insert(
                "udp_relay_mode".into(),
                Value::String(udp_relay_mode.clone()),
            );
            if *zero_rtt {
                m.insert("zero_rtt_handshake".into(), Value::Bool(true));
            }
            ("tuic", true)
        }
        OutboundSettings::Vless {
            uuid,
            flow,
            packet_encoding,
            transport,
        } => {
            m.insert("uuid".into(), Value::String(uuid.clone()));
            let packet_encoding = match packet_encoding {
                VlessPacketEncoding::Fixed => "",
                VlessPacketEncoding::Xudp => "xudp",
                VlessPacketEncoding::PacketAddr => "packetaddr",
            };
            m.insert(
                "packet_encoding".into(),
                Value::String(packet_encoding.into()),
            );
            if let Some(fl) = flow {
                m.insert("flow".into(), Value::String(fl.clone()));
            }
            if let Some(tr) = export_singbox_transport(transport, node.tls.as_ref(), &prefix)? {
                m.insert("transport".into(), tr);
            }
            ("vless", true)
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
            if amnezia.is_some() {
                return Err(ExportError::new(
                    format!("{prefix}.amnezia"),
                    "AmneziaWG options cannot be exported to standard Sing-box JSON",
                ));
            }
            m.insert("private_key".into(), Value::String(private_key.clone()));
            m.insert(
                "peer_public_key".into(),
                Value::String(peer_public_key.clone()),
            );
            if let Some(psk) = preshared_key {
                m.insert("pre_shared_key".into(), Value::String(psk.clone()));
            }
            let mut local_addrs = vec![if local_ipv4.contains('/') {
                local_ipv4.clone()
            } else {
                format!("{local_ipv4}/32")
            }];
            if let Some(v6) = local_ipv6 {
                local_addrs.push(v6.clone());
            }
            m.insert(
                "local_address".into(),
                serde_json::to_value(local_addrs).unwrap(),
            );
            if !allowed_ips.is_empty() {
                m.insert(
                    "allowed_ips".into(),
                    serde_json::to_value(allowed_ips).unwrap(),
                );
            }
            m.insert("mtu".into(), Value::from(*mtu));
            if *keepalive_secs != 0 {
                m.insert(
                    "persistent_keepalive_interval".into(),
                    Value::from(*keepalive_secs),
                );
            }
            if let Some(res) = reserved {
                m.insert("reserved".into(), serde_json::to_value(res).unwrap());
            }
            ("wireguard", false)
        }
        _ => {
            return Err(ExportError::new(
                format!("{prefix}.type"),
                "outbound protocol cannot be exported to Sing-box JSON",
            ))
        }
    };

    let mut out = Map::new();
    out.insert("type".into(), Value::String(kind.into()));
    out.insert("tag".into(), Value::String(node.name.clone()));
    out.insert("server".into(), Value::String(node.server.clone()));
    out.insert("server_port".into(), Value::from(node.port));
    // These protocols have no outbound network option in Sing-box.
    if !node.udp && !matches!(kind, "ssh" | "shadowtls" | "naive") {
        out.insert("network".into(), Value::String("tcp".into()));
    }
    if node.tfo {
        out.insert("tcp_fast_open".into(), Value::Bool(true));
    }
    if node.mptcp {
        out.insert("tcp_multi_path".into(), Value::Bool(true));
    }
    if let Some(dp) = &node.dialer_proxy {
        out.insert("detour".into(), Value::String(dp.clone()));
    }
    if let Some(iface) = &node.interface_name {
        out.insert("bind_interface".into(), Value::String(iface.clone()));
    }
    if let Some(mark) = node.routing_mark {
        out.insert("routing_mark".into(), Value::from(mark));
    }
    out.extend(m);

    let tls_enabled = node.tls.as_ref().is_some_and(|t| t.enabled);
    if mandatory_tls && !tls_enabled {
        return Err(ExportError::new(
            format!("{prefix}.tls"),
            "TLS is required for this protocol",
        ));
    }
    if let Some(tls) = &node.tls {
        if tls.enabled {
            if !tls_allowed {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "protocol does not support TLS in Sing-box JSON",
                ));
            }
            if tls.ech_config.is_some() {
                return Err(ExportError::new(
                    format!("{prefix}.tls.ech"),
                    "ECH config export to Sing-box JSON is not supported yet",
                ));
            }
            let mut tm = Map::new();
            tm.insert("enabled".into(), Value::Bool(true));
            let sni = match &node.settings {
                OutboundSettings::ShadowTls { handshake_sni, .. } => Some(handshake_sni),
                _ => tls.sni.as_ref(),
            };
            if let Some(sni) = sni {
                tm.insert("server_name".into(), Value::String(sni.clone()));
            }
            if tls.skip_cert_verify {
                tm.insert("insecure".into(), Value::Bool(true));
            }
            if !tls.alpn.is_empty() {
                tm.insert("alpn".into(), serde_json::to_value(&tls.alpn).unwrap());
            }
            if let Some(fp) = &tls.utls_fingerprint {
                tm.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
            }
            if let Some(reality) = &tls.reality {
                if reality.spider_x.is_some() {
                    return Err(ExportError::new(
                        format!("{prefix}.tls.reality.spider_x"),
                        "Reality spider_x export to Sing-box JSON is not supported yet",
                    ));
                }
                tm.insert(
                    "reality".into(),
                    json!({
                        "enabled": true,
                        "public_key": reality.public_key,
                        "short_id": reality.short_id,
                    }),
                );
            }
            out.insert("tls".into(), Value::Object(tm));
        }
    }
    Ok(Value::Object(out))
}

fn export_singbox_transport(
    transport: &TransportOpts,
    tls: Option<&TlsOpts>,
    prefix: &str,
) -> Result<Option<Value>, ExportError> {
    match transport {
        TransportOpts::Tcp => Ok(None),
        TransportOpts::Ws {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("ws".into()));
            m.insert("path".into(), Value::String(path.clone()));
            if !headers.is_empty() {
                m.insert("headers".into(), serde_json::to_value(headers).unwrap());
            }
            if *max_early_data != 0 {
                m.insert("max_early_data".into(), Value::from(*max_early_data));
            }
            if let Some(name) = early_data_header_name {
                m.insert("early_data_header_name".into(), Value::String(name.clone()));
            }
            Ok(Some(Value::Object(m)))
        }
        TransportOpts::H2 {
            path,
            hosts,
            method,
            headers,
        } => {
            if !tls.is_some_and(|options| options.enabled) {
                return Err(ExportError::new(
                    format!("{prefix}.tls"),
                    "HTTP/2 transport requires TLS",
                ));
            }
            let mut object = Map::new();
            object.insert("type".into(), json!("http"));
            object.insert("path".into(), json!(path));
            object.insert("host".into(), json!(hosts));
            if let Some(method) = method {
                object.insert("method".into(), json!(method));
            }
            if !headers.is_empty() {
                object.insert("headers".into(), json!(headers));
            }
            Ok(Some(Value::Object(object)))
        }
        TransportOpts::Grpc { service_name } => Ok(Some(json!({
            "type": "grpc",
            "service_name": service_name,
        }))),
        TransportOpts::GrpcPath { path } => {
            let service_name = path
                .strip_prefix('/')
                .and_then(|path| path.strip_suffix("/Tun"))
                .filter(|name| {
                    name.len() <= 255
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b'-' | b'~')
                        })
                })
                .ok_or_else(|| {
                    ExportError::new(
                        format!("{prefix}.transport.service_name"),
                        "Sing-box service names cannot represent this custom gRPC path",
                    )
                })?;
            Ok(Some(
                json!({ "type": "grpc", "service_name": service_name }),
            ))
        }
        TransportOpts::HttpUpgrade {
            path,
            host,
            headers,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("httpupgrade".into()));
            m.insert("path".into(), Value::String(path.clone()));
            if let Some(h) = host {
                m.insert("host".into(), Value::String(h.clone()));
            }
            if !headers.is_empty() {
                m.insert("headers".into(), json!(headers));
            }
            Ok(Some(Value::Object(m)))
        }
        _ => Err(ExportError::new(
            format!("{prefix}.transport"),
            "transport cannot be exported to Sing-box JSON",
        )),
    }
}

fn export_singbox_group(group: &OutboundGroup, index: usize) -> Result<Value, ExportError> {
    match group.kind {
        GroupKind::Select => {
            let mut m = Map::new();
            m.insert("type".into(), Value::String("selector".into()));
            m.insert("tag".into(), Value::String(group.name.clone()));
            m.insert(
                "outbounds".into(),
                serde_json::to_value(&group.proxies).unwrap(),
            );
            if let Some(sel) = &group.selected {
                m.insert("default".into(), Value::String(sel.clone()));
            }
            Ok(Value::Object(m))
        }
        GroupKind::UrlTest | GroupKind::Fallback => {
            let tolerance = if group.kind == GroupKind::Fallback {
                0
            } else {
                group.tolerance_ms
            };
            Ok(json!({
                "type": "urltest",
                "tag": group.name,
                "outbounds": group.proxies,
                "url": group.test_url,
                "interval": format!("{}s", group.interval_secs),
                "tolerance": tolerance,
            }))
        }
        _ => Err(ExportError::new(
            format!("proxy-groups[{index}].type"),
            "group type cannot be exported to Sing-box JSON",
        )),
    }
}

fn export_singbox_rule(rule: &RuleSpec, index: usize) -> Result<Value, ExportError> {
    let mut m = Map::new();
    match rule.rule_type {
        RuleType::Domain => {
            m.insert("domain".into(), json!([rule.payload]));
        }
        RuleType::DomainSuffix => {
            m.insert("domain_suffix".into(), json!([rule.payload]));
        }
        RuleType::DomainKeyword => {
            m.insert("domain_keyword".into(), json!([rule.payload]));
        }
        RuleType::DomainRegex => {
            m.insert("domain_regex".into(), json!([rule.payload]));
        }
        RuleType::IpCidr | RuleType::IpCidr6 => {
            m.insert("ip_cidr".into(), json!([rule.payload]));
        }
        RuleType::DstPort => {
            if let Ok(single) = rule.payload.parse::<u16>() {
                m.insert("port".into(), json!([single]));
            } else {
                m.insert("port_range".into(), json!([rule.payload.replace('-', ":")]));
            }
        }
        RuleType::SrcPort => {
            if let Ok(single) = rule.payload.parse::<u16>() {
                m.insert("source_port".into(), json!([single]));
            } else {
                m.insert(
                    "source_port_range".into(),
                    json!([rule.payload.replace('-', ":")]),
                );
            }
        }
        RuleType::ProcessName => {
            m.insert("process_name".into(), json!([rule.payload]));
        }
        RuleType::ProcessPath => {
            m.insert("process_path".into(), json!([rule.payload]));
        }
        RuleType::Network => {
            m.insert("network".into(), json!([rule.payload]));
        }
        _ => {
            return Err(ExportError::new(
                format!("rules[{index}]"),
                "rule type cannot be exported to Sing-box JSON",
            ))
        }
    }
    if rule.no_resolve {
        m.insert("no_resolve".into(), Value::Bool(true));
    }
    if rule.target == "REJECT-DROP" {
        m.insert("action".into(), json!("reject"));
        m.insert("method".into(), json!("drop"));
    } else {
        m.insert("outbound".into(), Value::String(rule.target.clone()));
    }
    Ok(Value::Object(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{clash::import_clash_yaml, export::export_clash_yaml};

    fn vless_tls_fixture() -> Value {
        json!({
            "type": "vless", "tag": "edge", "server": "192.0.2.1", "server_port": 443,
            "uuid": "de305d54-75b4-431b-adb2-eb6b9e546014", "tls": {"enabled": true}
        })
    }

    #[test]
    fn websocket_early_data_fields_round_trip() {
        let mut node = vless_tls_fixture();
        let expected = json!({
            "type": "ws", "path": "/peer%2Fname?fixture=1", "max_early_data": 512,
            "early_data_header_name": "Sec-WebSocket-Protocol"
        });
        node["transport"] = expected.clone();
        let profile =
            import_singbox_json(&json!({"outbounds": [node.clone()]}).to_string()).unwrap();
        let clash = export_clash_yaml(&profile).unwrap();
        let from_clash = import_clash_yaml(&clash).unwrap();
        let singbox = export_singbox_json(&from_clash).unwrap();
        let exported: Value = serde_json::from_str(&singbox).unwrap();
        let edge = exported["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["tag"] == "edge")
            .unwrap();
        assert_eq!(edge["transport"], expected);

        node["transport"]["path"] = json!("/peer?%65d=512");
        let profile = import_singbox_json(&json!({"outbounds": [node]}).to_string()).unwrap();
        assert!(export_clash_yaml(&profile)
            .unwrap_err()
            .path
            .ends_with(".ws-opts.path"));
        let err = import_clash_yaml(&clash.replace("/peer%2Fname?fixture=1", "/peer?%65d=512"))
            .unwrap_err();
        assert_eq!(err.path, "proxies[0].ws-opts.path");
    }

    #[test]
    fn udp_only_stream_outbounds_are_rejected() {
        for kind in ["vless", "vmess", "trojan", "shadowsocks"] {
            let input = json!({"outbounds": [{
                "type": kind, "tag": "edge", "server": "192.0.2.1", "server_port": 443,
                "network": "udp"
            }]});
            let err = import_singbox_json(&input.to_string()).unwrap_err();
            assert_eq!(err.path, "outbounds[0].network", "{kind}");
        }
    }

    #[test]
    fn singbox_preserves_default_enabled_utls_fingerprint() {
        for (utls, expected) in [
            (json!({"enabled": true}), Some("chrome")),
            (json!({"enabled": true, "fingerprint": ""}), Some("chrome")),
            (
                json!({"enabled": true, "fingerprint": "firefox"}),
                Some("firefox"),
            ),
            (json!({"enabled": false, "fingerprint": "firefox"}), None),
            (json!({"fingerprint": "firefox"}), None),
        ] {
            let mut node = vless_tls_fixture();
            node["tls"]["utls"] = utls;
            let profile = import_singbox_json(&json!({"outbounds": [node]}).to_string()).unwrap();
            let tls = profile.find_node("edge").unwrap().tls.as_ref().unwrap();
            assert_eq!(tls.utls_fingerprint.as_deref(), expected);
            let exported = export_singbox_json(&profile).unwrap();
            assert_eq!(import_singbox_json(&exported).unwrap(), profile);
        }
    }

    #[test]
    fn singbox_httpupgrade_preserves_path_host_and_headers() {
        let json = json!({"outbounds": [{
            "type": "trojan", "tag": "edge", "server": "192.0.2.1", "server_port": 443,
            "password": "fixture", "tls": {"enabled": true, "server_name": "tls.example.org"},
            "transport": {"type": "httpupgrade", "path": "/peer%2Fname?source=ci",
                "host": "tunnel.example.org",
                "headers": {"X-First": "single", "X-Second": ["first", "second"]}}
        }]});
        let profile = import_singbox_json(&json.to_string()).unwrap();
        let node = profile.find_node("edge").unwrap();
        let OutboundSettings::Trojan { transport, .. } = &node.settings else {
            panic!("expected a Trojan outbound");
        };
        let expected_headers = BTreeMap::from([
            ("X-First".into(), vec!["single".into()]),
            ("X-Second".into(), vec!["first".into(), "second".into()]),
        ]);
        assert_eq!(
            transport,
            &TransportOpts::HttpUpgrade {
                path: "/peer%2Fname?source=ci".into(),
                host: Some("tunnel.example.org".into()),
                headers: expected_headers,
            }
        );
        let exported = export_singbox_json(&profile).unwrap();
        assert_eq!(import_singbox_json(&exported).unwrap(), profile);
    }

    fn shadowtls_singbox_outbound() -> Value {
        json!({
            "type": "shadowtls", "tag": "stls-edge", "server": "192.0.2.10", "server_port": 443,
            "version": 3, "password": "stls-fixture-password",
            "tls": {"enabled": true, "server_name": "handshake.example.org", "alpn": ["h2", "http/1.1"]}
        })
    }

    #[test]
    fn shadowtls_singbox_round_trips_tls_and_detours() {
        let mut shadowtls = shadowtls_singbox_outbound();
        shadowtls["detour"] = json!("DIRECT");
        let ss = json!({
            "type": "shadowsocks", "tag": "ss-edge", "server": "192.0.2.10", "server_port": 443,
            "method": "aes-128-gcm", "password": "ss-fixture-password", "network": "tcp", "detour": "stls-edge"
        });
        let profile =
            import_singbox_json(&json!({"outbounds": [ss, shadowtls.clone()]}).to_string())
                .unwrap();
        let node = profile.find_node("stls-edge").unwrap();
        assert_eq!(node.kind(), ProtocolKind::ShadowTls);
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert!(!node.udp);
        assert_eq!(
            node.settings,
            OutboundSettings::ShadowTls {
                version: 3,
                password: "stls-fixture-password".into(),
                handshake_sni: "handshake.example.org".into(),
            }
        );
        let tls = node.tls.as_ref().unwrap();
        assert!(tls.enabled);
        assert!(!tls.skip_cert_verify);
        assert_eq!(tls.sni.as_deref(), Some("handshake.example.org"));
        assert_eq!(tls.alpn, ["h2", "http/1.1"]);
        let encoded = export_singbox_json(&profile).unwrap();
        let doc: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(doc["outbounds"][2]["detour"], "stls-edge");
        assert_eq!(doc["outbounds"][3], shadowtls);
        assert_eq!(import_singbox_json(&encoded).unwrap(), profile);

        let err = export_clash_yaml(&profile).unwrap_err();
        assert_eq!(err.path, "proxies[1].type");
        assert!(!err.to_string().contains("fixture-password"));
    }

    #[test]
    fn shadowtls_singbox_preserves_older_versions_and_defaults_to_the_server_dns_name() {
        let mut outbound = shadowtls_singbox_outbound();
        outbound["server"] = json!("edge.example.org");
        outbound["version"] = json!(2);
        outbound["tls"] = json!({"enabled": true, "alpn": "h2"});
        let profile =
            import_singbox_json(&json!({"outbounds": [outbound.clone()]}).to_string()).unwrap();
        let node = profile.find_node("stls-edge").unwrap();
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert!(
            matches!(&node.settings, OutboundSettings::ShadowTls { version: 2, handshake_sni, .. }
            if handshake_sni == "edge.example.org")
        );
        assert_eq!(node.tls.as_ref().unwrap().alpn, ["h2"]);
        let encoded = export_singbox_json(&profile).unwrap();
        assert_eq!(import_singbox_json(&encoded).unwrap(), profile);

        let fields = outbound.as_object_mut().unwrap();
        fields.remove("version");
        fields.remove("password");
        let profile = import_singbox_json(&json!({"outbounds": [outbound]}).to_string()).unwrap();
        let node = profile.find_node("stls-edge").unwrap();
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert!(
            matches!(&node.settings, OutboundSettings::ShadowTls { version: 1, password, .. }
            if password.is_empty())
        );
        let encoded = export_singbox_json(&profile).unwrap();
        assert_eq!(import_singbox_json(&encoded).unwrap(), profile);
    }

    #[test]
    fn shadowtls_singbox_rejects_unsupported_inputs_with_indexed_redacted_errors() {
        for (tls, path) in [
            (json!(null), "outbounds[0].tls"),
            (json!({}), "outbounds[0].tls"),
            (json!({"enabled": false}), "outbounds[0].tls"),
            (json!({"enabled": true}), "outbounds[0].tls.server_name"),
            (
                json!({"enabled": true, "server_name": "bad name"}),
                "outbounds[0].tls.server_name",
            ),
            (
                json!({"enabled": true, "insecure": true}),
                "outbounds[0].tls.insecure",
            ),
        ] {
            let mut outbound = shadowtls_singbox_outbound();
            outbound["tls"] = tls;
            let err =
                import_singbox_json(&json!({"outbounds": [outbound]}).to_string()).unwrap_err();
            assert_eq!(err.path, path);
            assert!(!err.to_string().contains("stls-fixture-password"));
        }
        for opt in [
            "utls",
            "ech",
            "reality",
            "disable_sni",
            "stls-fixture-password",
        ] {
            let mut outbound = shadowtls_singbox_outbound();
            outbound["tls"][opt] = json!(false);
            let err =
                import_singbox_json(&json!({"outbounds": [outbound]}).to_string()).unwrap_err();
            assert_eq!(err.path, "outbounds[0].tls");
            assert!(!err.to_string().contains("stls-fixture-password"));
        }
        for network in ["udp", "tcp_and_udp", "tcp"] {
            let mut outbound = shadowtls_singbox_outbound();
            outbound["network"] = json!(network);
            let err =
                import_singbox_json(&json!({"outbounds": [outbound]}).to_string()).unwrap_err();
            assert_eq!(err.path, "outbounds[0].network");
        }
        let ss = json!({
            "type": "shadowsocks", "tag": "ss-edge", "server": "192.0.2.10", "server_port": 443,
            "method": "aes-128-gcm", "password": "ss-fixture-password", "plugin": "shadow-tls"
        });
        let err = import_singbox_json(&json!({"outbounds": [ss]}).to_string()).unwrap_err();
        assert_eq!(err.path, "outbounds[0].plugin");
        assert!(!err.to_string().contains("fixture-password"));
    }

    #[test]
    fn shadowtls_singbox_export_rejects_udp_insecure_or_conflicting_tls() {
        let profile =
            import_singbox_json(&json!({"outbounds": [shadowtls_singbox_outbound()]}).to_string())
                .unwrap();
        let mut edited = profile.clone();
        edited.nodes[3].udp = true;
        assert_eq!(edited.nodes[3].engine_tier(), EngineTier::BridgeProvider);
        assert_eq!(
            export_singbox_json(&edited).unwrap_err().path,
            "nodes[3].network"
        );
        edited = profile.clone();
        edited.nodes[3].tls = None;
        assert_eq!(
            export_singbox_json(&edited).unwrap_err().path,
            "nodes[3].tls"
        );
        edited = profile.clone();
        edited.nodes[3].tls.as_mut().unwrap().skip_cert_verify = true;
        assert_eq!(
            export_singbox_json(&edited).unwrap_err().path,
            "nodes[3].tls.insecure"
        );
        edited = profile;
        edited.nodes[3].tls.as_mut().unwrap().sni = Some("conflicting.example.org".into());
        assert_eq!(
            export_singbox_json(&edited).unwrap_err().path,
            "nodes[3].tls.server_name"
        );
    }

    #[test]
    fn naive_rejects_unsupported_import_and_ir_modes() {
        let edge = json!({
            "type": "naive", "tag": "edge", "server": "127.0.0.1", "server_port": 443,
            "username": "user", "password": "password", "tls": {"enabled": true}
        });
        let import = |edge: Value| import_singbox_json(&json!({"outbounds": [edge]}).to_string());
        for (key, value) in [
            ("network", json!("udp")),
            ("quic", json!(true)),
            ("padding", json!(false)),
            ("udp_over_tcp", json!(true)),
            ("extra_headers", json!({"x": "y"})),
            ("tls", json!({"enabled": false})),
            ("tls", json!({"enabled": true, "insecure": true})),
            ("tls", json!({"enabled": true, "alpn": ["h3"]})),
            ("username", json!("user:name")),
        ] {
            let mut bad = edge.clone();
            bad[key] = value;
            assert!(import(bad).is_err(), "accepted {key}");
        }
        let profile = import(edge).unwrap();
        let edge_index = profile.nodes.iter().position(|n| n.name == "edge").unwrap();
        assert_eq!(
            profile.nodes[edge_index].engine_tier(),
            EngineTier::RustNative
        );
        for (udp, quic, padding) in [
            (true, false, true),
            (false, true, true),
            (false, false, false),
        ] {
            let mut edited = profile.clone();
            let node = &mut edited.nodes[edge_index];
            node.udp = udp;
            let OutboundSettings::NaiveProxy {
                quic: q,
                padding: p,
                ..
            } = &mut node.settings
            else {
                unreachable!()
            };
            *q = quic;
            *p = padding;
            assert_ne!(node.engine_tier(), EngineTier::RustNative);
            assert!(export_singbox_json(&edited).is_err());
        }
    }

    const ANYTLS_CLASH: &str = "\
proxies:
  - name: edge
    type: anytls
    server: 192.0.2.1
    port: 443
    password: fixture-password
";

    fn anytls_singbox_outbound() -> Value {
        json!({
            "type": "anytls", "tag": "edge", "server": "192.0.2.1", "server_port": 443,
            "password": "fixture-password", "tls": {"enabled": true}
        })
    }

    #[test]
    fn anytls_round_trips_verified_tls_udp_idle_settings_and_detour() {
        let clash = format!(
            "{ANYTLS_CLASH}    udp: true
    sni: edge.example
    alpn: [h2]
    dialer-proxy: DIRECT
    idle-session-check-interval: 30
    idle-session-timeout: 90
    min-idle-session: 2
"
        );
        let profile = import_clash_yaml(&clash).unwrap();
        let node = profile.find_node("edge").unwrap();
        assert_eq!(node.kind(), ProtocolKind::AnyTls);
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert!(node.udp);
        assert_eq!(node.dialer_proxy.as_deref(), Some("DIRECT"));
        assert_eq!(
            node.tls,
            Some(TlsOpts {
                enabled: true,
                sni: Some("edge.example".into()),
                alpn: vec!["h2".into()],
                ..Default::default()
            })
        );
        assert_eq!(
            node.settings,
            OutboundSettings::AnyTls {
                password: "fixture-password".into(),
                padding_scheme: Vec::new(),
                idle_session_check_interval_secs: Some(30),
                idle_session_timeout_secs: Some(90),
                min_idle_session: Some(2),
            }
        );

        let encoded = export_singbox_json(&profile).unwrap();
        let mut doc: Value = serde_json::from_str(&encoded).unwrap();
        let outbound = &mut doc["outbounds"][2];
        assert_eq!(outbound["type"], "anytls");
        assert_eq!(outbound["detour"], "DIRECT");
        assert!(outbound.get("network").is_none());
        assert_eq!(outbound["idle_session_check_interval"], "30s");
        assert_eq!(outbound["idle_session_timeout"], "90s");
        outbound["idle_session_check_interval"] = json!("30000ms");
        outbound["idle_session_timeout"] = json!("1m30s");

        let converted = import_singbox_json(&doc.to_string()).unwrap();
        assert_eq!(converted.find_node("edge"), Some(node));
        let exported = export_clash_yaml(&converted).unwrap();
        assert_eq!(
            import_clash_yaml(&exported).unwrap().find_node("edge"),
            Some(node)
        );
    }

    #[test]
    fn anytls_defaults_and_legacy_ir_stay_compatible() {
        let clash = import_clash_yaml(ANYTLS_CLASH).unwrap();
        let singbox =
            import_singbox_json(&json!({"outbounds": [anytls_singbox_outbound()]}).to_string())
                .unwrap();
        let node = clash.find_node("edge").unwrap();
        assert!(!node.udp);
        assert!(singbox.find_node("edge").unwrap().udp);
        let legacy = json!({
            "protocol": "any-tls", "password": "fixture-password", "padding_scheme": []
        });
        assert_eq!(
            serde_json::from_value::<OutboundSettings>(legacy.clone()).unwrap(),
            node.settings
        );
        assert_eq!(serde_json::to_value(&node.settings).unwrap(), legacy);
        assert_eq!(
            export_singbox_json(&clash).unwrap_err().path,
            "nodes[3].network"
        );
        let exported = export_clash_yaml(&clash).unwrap();
        assert_eq!(
            import_clash_yaml(&exported).unwrap().find_node("edge"),
            Some(node)
        );
    }

    #[test]
    fn anytls_import_rejects_unrepresentable_options() {
        for (option, path) in [
            ("tls: false", "proxies[0]"),
            ("skip-cert-verify: true", "proxies[0].skip-cert-verify"),
            ("client-fingerprint: chrome", "proxies[0]"),
            ("network: ws", "proxies[0].network"),
            ("padding-scheme: [stop=4]", "proxies[0].padding-scheme"),
            (
                "idle-session-timeout: -1",
                "proxies[0].idle-session-timeout",
            ),
            ("min-idle-session: 256", "proxies[0].min-idle-session"),
        ] {
            let err = import_clash_yaml(&format!("{ANYTLS_CLASH}    {option}\n")).unwrap_err();
            assert_eq!(err.path, path, "{option}");
            assert!(!err.to_string().contains("fixture-password"));
        }
        for (field, value, suffix) in [
            ("password", json!(""), ".password"),
            ("tls", json!({}), ".tls"),
            ("tls", json!({"enabled": false}), ".tls"),
            (
                "tls",
                json!({"enabled": true, "insecure": true}),
                ".tls.insecure",
            ),
            (
                "tls",
                json!({"enabled": true, "utls": {"enabled": true}}),
                ".tls",
            ),
            ("network", json!("tcp"), ".network"),
            ("transport", json!({"type": "ws"}), ""),
            ("padding_scheme", json!(["stop=4"]), ".padding_scheme"),
            (
                "idle_session_timeout",
                json!("1.5s"),
                ".idle_session_timeout",
            ),
            (
                "idle_session_timeout",
                json!("4294967296s"),
                ".idle_session_timeout",
            ),
            ("min_idle_session", json!(256), ".min_idle_session"),
        ] {
            let mut outbound = anytls_singbox_outbound();
            outbound[field] = value;
            let err =
                import_singbox_json(&json!({"outbounds": [outbound]}).to_string()).unwrap_err();
            assert_eq!(err.path, format!("outbounds[0]{suffix}"), "{field}");
            assert!(!err.to_string().contains("fixture-password"));
        }
    }

    #[test]
    fn anytls_export_rejects_missing_tls_insecure_tls_and_custom_padding() {
        let profile = import_clash_yaml(&format!("{ANYTLS_CLASH}    udp: true\n")).unwrap();
        for (clash_field, singbox_field) in [
            ("tls", "tls"),
            ("insecure", "tls"),
            ("padding-scheme", "padding_scheme"),
        ] {
            let mut invalid = profile.clone();
            let node = invalid.nodes.last_mut().unwrap();
            match clash_field {
                "tls" => node.tls = None,
                "insecure" => node.tls.as_mut().unwrap().skip_cert_verify = true,
                _ => {
                    let OutboundSettings::AnyTls { padding_scheme, .. } = &mut node.settings else {
                        unreachable!();
                    };
                    padding_scheme.push("stop=4".into());
                }
            }
            let clash_path = if clash_field == "insecure" {
                "tls"
            } else {
                clash_field
            };
            assert_eq!(
                export_clash_yaml(&invalid).unwrap_err().path,
                format!("proxies[0].{clash_path}")
            );
            assert_eq!(
                export_singbox_json(&invalid).unwrap_err().path,
                format!("nodes[3].{singbox_field}")
            );
        }
    }

    const TUIC_CLASH: &str = "\
proxies:
  - name: edge
    type: tuic
    server: 192.0.2.1
    port: 443
    uuid: 3c299c2a-4d56-4196-a108-d27f43b257ef
    password: fixture-password
";

    fn tuic_singbox_outbound() -> Value {
        json!({
            "type": "tuic", "tag": "edge", "server": "192.0.2.1", "server_port": 443,
            "uuid": "3c299c2a-4d56-4196-a108-d27f43b257ef", "password": "fixture-password",
            "tls": { "enabled": true }
        })
    }

    #[test]
    fn tuic_preserves_defaults_and_explicit_options_across_formats() {
        let mut outbound = tuic_singbox_outbound();
        let default_clash =
            import_clash_yaml(&format!("{TUIC_CLASH}    disable-sni: false\n")).unwrap();
        let default_singbox =
            import_singbox_json(&json!({"outbounds": [&outbound]}).to_string()).unwrap();
        assert_eq!(default_clash.nodes, default_singbox.nodes);
        let node = default_clash.find_node("edge").unwrap();
        assert_eq!(
            node.settings,
            OutboundSettings::Tuic {
                version: 5,
                uuid: Some("3c299c2a-4d56-4196-a108-d27f43b257ef".into()),
                password: Some("fixture-password".into()),
                token: None,
                congestion_control: "cubic".into(),
                udp_relay_mode: "native".into(),
                zero_rtt: false,
            }
        );
        assert!(node.udp);
        assert_eq!(
            node.tls,
            Some(TlsOpts {
                enabled: true,
                ..Default::default()
            })
        );

        outbound["congestion_control"] = json!("new_reno");
        outbound["udp_relay_mode"] = json!("quic");
        outbound["zero_rtt_handshake"] = json!(true);
        outbound["network"] = json!("tcp");
        outbound["tls"] = json!({
            "enabled": true, "server_name": "edge.example", "alpn": ["h3"], "insecure": true
        });
        let original = import_singbox_json(&json!({"outbounds": [&outbound]}).to_string()).unwrap();
        let yaml = export_clash_yaml(&original).unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        let proxy = &doc["proxies"][0];
        assert_eq!(proxy["congestion-controller"].as_str(), Some("new_reno"));
        assert_eq!(proxy["udp-relay-mode"].as_str(), Some("quic"));
        assert_eq!(proxy["reduce-rtt"].as_bool(), Some(true));
        assert_eq!(proxy["udp"].as_bool(), Some(false));
        assert_eq!(proxy["skip-cert-verify"].as_bool(), Some(true));
        assert!(proxy.get("tls").is_none());

        let converted = import_clash_yaml(&yaml).unwrap();
        assert_eq!(converted.nodes, original.nodes);
        let json = export_singbox_json(&converted).unwrap();
        let doc: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(doc["outbounds"][2], outbound);
        assert_eq!(import_singbox_json(&json).unwrap().nodes, original.nodes);
    }

    #[test]
    fn tuic_clash_import_rejects_unrepresentable_options() {
        for (option, path) in [
            ("disable-sni: true", "proxies[0].disable-sni"),
            ("tls: false", "proxies[0]"),
            ("token: legacy", "proxies[0].token"),
            ("version: 4", "proxies[0]"),
            ("heartbeat-interval: 5000", "proxies[0]"),
            ("reduce-rtt: []", "proxies[0].reduce-rtt"),
        ] {
            let err = import_clash_yaml(&format!("{TUIC_CLASH}    {option}\n")).unwrap_err();
            assert_eq!(err.path, path, "{option}");
        }
    }

    #[test]
    fn tuic_singbox_import_rejects_missing_auth_tls_and_unrepresentable_options() {
        let outbound = tuic_singbox_outbound();
        for field in ["uuid", "password", "tls"] {
            let mut candidate = outbound.clone();
            candidate.as_object_mut().unwrap().remove(field);
            let err =
                import_singbox_json(&json!({"outbounds": [candidate]}).to_string()).unwrap_err();
            assert_eq!(err.path, format!("outbounds[0].{field}"));
        }
        for (field, value, path) in [
            ("token", json!("legacy"), "outbounds[0]"),
            ("version", json!(4), "outbounds[0]"),
            ("udp_over_stream", json!(true), "outbounds[0]"),
            ("network", json!("udp"), "outbounds[0].network"),
            ("tls", json!({"enabled": false}), "outbounds[0].tls"),
            ("tls", json!({"disable_sni": true}), "outbounds[0].tls"),
        ] {
            let mut candidate = outbound.clone();
            candidate[field] = value;
            let err =
                import_singbox_json(&json!({"outbounds": [candidate]}).to_string()).unwrap_err();
            assert_eq!(err.path, path, "{field}");
        }
    }

    #[test]
    fn tuic_export_rejects_unsupported_version_auth_and_missing_tls() {
        let original = import_clash_yaml(TUIC_CLASH).unwrap();
        for field in ["version", "uuid", "password", "token", "tls"] {
            let mut profile = original.clone();
            let node = profile.nodes.last_mut().unwrap();
            let OutboundSettings::Tuic {
                version,
                uuid,
                password,
                token,
                ..
            } = &mut node.settings
            else {
                unreachable!();
            };
            match field {
                "version" => *version = 3,
                "uuid" => *uuid = None,
                "password" => *password = Some(" ".into()),
                "token" => *token = Some("legacy".into()),
                "tls" => node.tls = None,
                _ => unreachable!(),
            }
            assert_eq!(
                export_clash_yaml(&profile).unwrap_err().path,
                format!("proxies[0].{field}")
            );
            assert_eq!(
                export_singbox_json(&profile).unwrap_err().path,
                format!("nodes[3].{field}")
            );
        }
    }

    #[test]
    fn tuic_v4_round_trips_clash_token_and_rejects_singbox_export() {
        let yaml = "proxies:\n  - {name: edge, type: tuic, server: 127.0.0.1, port: 443, token: legacy-fixture}\n";
        let profile = import_clash_yaml(yaml).unwrap();
        let node = profile.find_node("edge").unwrap();
        assert!(!node.udp);
        assert_eq!(node.engine_tier(), crate::model::EngineTier::RustNative);
        assert!(matches!(&node.settings,
            OutboundSettings::Tuic { version: 4, token: Some(token), uuid: None, password: None, .. }
                if token == "legacy-fixture"
        ));
        let exported = export_clash_yaml(&profile).unwrap();
        assert_eq!(import_clash_yaml(&exported).unwrap(), profile);
        assert_eq!(
            export_singbox_json(&profile).unwrap_err().path,
            "nodes[3].version"
        );
        for mode in ["native", "quic"] {
            let input = yaml.replace(
                "token: legacy-fixture",
                &format!("token: legacy-fixture, udp: true, udp-relay-mode: {mode}"),
            );
            let profile = import_clash_yaml(&input).unwrap();
            let node = profile.find_node("edge").unwrap();
            assert!(node.udp);
            assert!(matches!(&node.settings,
                OutboundSettings::Tuic { udp_relay_mode, .. } if udp_relay_mode == mode
            ));
            let exported = export_clash_yaml(&profile).unwrap();
            assert_eq!(import_clash_yaml(&exported).unwrap(), profile);
        }
    }

    #[test]
    fn ss2022_multiuser_keys_round_trip_between_singbox_and_clash() {
        for (method, password) in [
            (
                "2022-blake3-aes-128-gcm",
                "AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgICAgICAg==",
            ),
            (
                "2022-blake3-aes-256-gcm",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            ),
        ] {
            let json = json!({"outbounds": [{
                "type": "shadowsocks", "tag": "edge", "server": "127.0.0.1", "server_port": 8388,
                "method": method, "password": password,
            }]});
            let profile = import_singbox_json(&json.to_string()).unwrap();
            let edge = profile.find_node("edge").unwrap();
            assert!(edge.udp);
            assert!(matches!(&edge.settings, OutboundSettings::Shadowsocks {
                cipher, password: keys, plugin: None, ..
            } if cipher == method && keys == password));
            let clash = import_clash_yaml(&export_clash_yaml(&profile).unwrap()).unwrap();
            assert_eq!(clash.find_node("edge"), Some(edge));
            let back = import_singbox_json(&export_singbox_json(&clash).unwrap()).unwrap();
            assert_eq!(back.find_node("edge"), Some(edge));
        }
    }

    #[test]
    fn socks4a_round_trip_keeps_remote_dns_and_tcp_only() {
        let json = r#"{"outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":1080,"version":"4a","username":"alice"}]}"#;
        let profile = import_singbox_json(json).unwrap();
        let first = profile.find_node("edge").unwrap();
        assert_eq!(first.kind(), crate::model::ProtocolKind::Socks4a);
        assert!(!first.udp);
        let clash = export_clash_yaml(&profile).unwrap();
        let from_clash = import_clash_yaml(&clash).unwrap();
        assert_eq!(from_clash.find_node("edge"), Some(first));
        let back = import_singbox_json(&export_singbox_json(&from_clash).unwrap()).unwrap();
        assert_eq!(back.find_node("edge"), Some(first));
    }

    #[test]
    fn ssh_round_trips_auth_and_host_pins_between_clash_and_singbox() {
        let yaml = r#"
proxies:
  - name: key-auth
    type: ssh
    server: 192.0.2.1
    port: 22
    username: alice
    host-key: ['ssh-ed25519 fixture', 'ssh-rsa fixture']
    private-key: |
      -----BEGIN OPENSSH PRIVATE KEY-----
      fixture
      -----END OPENSSH PRIVATE KEY-----
    private-key-passphrase: fixture-passphrase
  - name: password-auth
    type: ssh
    server: 192.0.2.2
    port: 2222
    username: bob
    host-key: ['ssh-ed25519 fixture']
    password: fixture-password
    udp: false
"#;
        let original = import_clash_yaml(yaml).unwrap();
        let key_auth = original.find_node("key-auth").unwrap();
        assert_eq!(key_auth.kind(), ProtocolKind::Ssh);
        assert!(!key_auth.udp);
        assert!(key_auth.tls.is_none());

        let json = export_singbox_json(&original).unwrap();
        assert_eq!(import_singbox_json(&json).unwrap().nodes, original.nodes);
        let mut data: Value = serde_json::from_str(&json).unwrap();
        let key = &mut data["outbounds"][2];
        assert_eq!(key["type"], "ssh");
        assert_eq!(key["user"], "alice");
        assert_eq!(
            key["host_key"],
            json!(["ssh-ed25519 fixture", "ssh-rsa fixture"])
        );
        assert_eq!(key["private_key_passphrase"], "fixture-passphrase");
        assert!(key.get("network").is_none());
        let pem = key["private_key"].as_str().unwrap();
        assert_eq!(
            pem,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        let lines = json!(pem.split('\n').collect::<Vec<_>>());
        key["private_key"] = lines;
        assert_eq!(data["outbounds"][3]["password"], "fixture-password");

        let from_lines = import_singbox_json(&data.to_string()).unwrap();
        assert_eq!(from_lines.nodes, original.nodes);
        let back = import_clash_yaml(&export_clash_yaml(&from_lines).unwrap()).unwrap();
        assert_eq!(back.nodes, original.nodes);
    }

    #[test]
    fn ssh_singbox_import_rejects_udp_and_unsupported_options() {
        let outbound = json!({
            "type": "ssh", "tag": "edge", "server": "192.0.2.1", "server_port": 22,
            "user": "alice", "password": "fixture", "host_key": ["ssh-ed25519 fixture"],
            "network": "tcp",
        });
        let profile = import_singbox_json(&json!({"outbounds": [&outbound]}).to_string()).unwrap();
        assert!(!profile.find_node("edge").unwrap().udp);

        for (field, value, path, reason) in [
            (
                "network",
                json!("udp"),
                "outbounds[0].network",
                "SSH supports only TCP",
            ),
            (
                "network",
                json!("tcp_and_udp"),
                "outbounds[0].network",
                "SSH supports only TCP",
            ),
            (
                "private_key_path",
                json!("/fixture/key"),
                "outbounds[0]",
                "contains unsupported options",
            ),
            (
                "host_key_algorithms",
                json!(["ssh-ed25519"]),
                "outbounds[0]",
                "contains unsupported options",
            ),
            (
                "tls",
                json!({"enabled": true}),
                "outbounds[0]",
                "contains unsupported options",
            ),
            (
                "private_key",
                json!([false]),
                "outbounds[0].private_key",
                "invalid value",
            ),
        ] {
            let mut candidate = outbound.clone();
            candidate[field] = value;
            let err =
                import_singbox_json(&json!({"outbounds": [candidate]}).to_string()).unwrap_err();
            assert_eq!(err.path, path);
            assert_eq!(err.reason, reason);
        }
    }

    #[test]
    fn ssh_export_rejects_udp_and_tls_in_both_formats() {
        let input = r#"{"outbounds":[{
            "type":"ssh", "tag":"edge", "server":"192.0.2.1", "server_port":22,
            "user":"alice", "password":"fixture", "host_key":["ssh-ed25519 fixture"]
        }]}"#;
        let mut profile = import_singbox_json(input).unwrap();
        let edge = profile.nodes.len() - 1;
        profile.nodes[edge].udp = true;
        assert_eq!(
            export_clash_yaml(&profile).unwrap_err().path,
            "proxies[0].udp"
        );
        assert_eq!(
            export_singbox_json(&profile).unwrap_err().path,
            "nodes[3].network"
        );

        profile.nodes[edge].udp = false;
        profile.nodes[edge].tls = Some(TlsOpts::default());
        assert_eq!(
            export_clash_yaml(&profile).unwrap_err().path,
            "proxies[0].tls"
        );
        assert_eq!(
            export_singbox_json(&profile).unwrap_err().path,
            "nodes[3].tls"
        );
    }

    #[test]
    fn hysteria2_preserves_salamander_tls_bandwidth_and_tcp_only_mode() {
        let yaml = r#"
proxies:
  - name: hy
    type: hysteria2
    server: 198.51.100.10
    port: 443
    password: credential
    sni: hy.example
    alpn: [h3]
    obfs: salamander
    obfs-password: obfs-credential
    up: '50 Mbps'
    down: 100
    ports: '20000-20100,443'
    hop-interval: 20
    udp: false
rules:
  - MATCH,hy
"#;
        let profile = import_clash_yaml(yaml).unwrap();
        let first = profile.find_node("hy").unwrap();
        assert!(!first.udp);
        assert!(first.tls.as_ref().unwrap().enabled);
        let json = export_singbox_json(&profile).unwrap();
        let data: Value = serde_json::from_str(&json).unwrap();
        let node = data["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["tag"] == "hy")
            .unwrap();
        assert_eq!(node["server_ports"], json!(["20000:20100", "443"]));
        assert_eq!(node["obfs"]["type"], "salamander");
        let from_json = import_singbox_json(&json).unwrap();
        assert_eq!(from_json.find_node("hy"), Some(first));
        let back = import_clash_yaml(&export_clash_yaml(&from_json).unwrap()).unwrap();
        assert_eq!(back.find_node("hy"), Some(first));

        let invalid = yaml.replace("obfs: salamander", "obfs: unexpected-credential");
        let err = import_clash_yaml(&invalid).unwrap_err().to_string();
        assert!(err.contains("obfs"));
        assert!(!err.contains("credential"));
    }

    #[test]
    fn round_trips_clash_to_singbox_to_clash_preserving_nodes_groups_and_rules() {
        let yaml = "\
mixed-port: 7892
proxies:
  - name: hk-trojan
    type: trojan
    server: 198.51.100.10
    port: 443
    password: secret-password
    sni: hk.example.org
    alpn: [h2, http/1.1]
    network: ws
    ws-opts:
      path: /tunnel
      headers:
        Host: hk.example.org
  - name: sg-ss
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-256-gcm
    password: ss-password
    dialer-proxy: hk-trojan
  - name: vless-reality
    type: vless
    server: 198.51.100.30
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    sni: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: dGVzdC1wdWJsaWMta2V5
      short-id: 01ab
proxy-groups:
  - name: SelectMain
    type: select
    proxies: [hk-trojan, sg-ss, vless-reality, DIRECT]
  - name: AutoBest
    type: url-test
    proxies: [hk-trojan, sg-ss]
    tolerance: 50
rules:
  - DOMAIN,api.example.org,SelectMain
  - DOMAIN-SUFFIX,internal.corp,AutoBest
  - DST-PORT,8000-8010,sg-ss
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,REJECT
  - MATCH,SelectMain
";
        let ir1 = import_clash_yaml(yaml).unwrap();
        let sb_json = export_singbox_json(&ir1).unwrap();
        let ir2 = import_singbox_json(&sb_json).unwrap();
        assert_eq!(ir1.mixed_port, ir2.mixed_port);
        assert_eq!(ir1.nodes, ir2.nodes);
        assert_eq!(ir1.groups, ir2.groups);
        assert_eq!(ir1.rules, ir2.rules);

        let re_yaml = export_clash_yaml(&ir2).unwrap();
        let ir3 = import_clash_yaml(&re_yaml).unwrap();
        assert_eq!(ir2.nodes, ir3.nodes);
        assert_eq!(ir2.groups, ir3.groups);
        assert_eq!(ir2.rules, ir3.rules);
    }

    #[test]
    fn singbox_wireguard_preserves_reserved_and_rejects_awg_options() {
        let wireguard = r#"{
            "outbounds": [{
                "type": "wireguard", "tag": "warp", "server": "192.0.2.1", "server_port": 51820,
                "private_key": "fixture-private-key", "peer_public_key": "fixture-public-key",
                "local_address": ["10.0.0.2/24", "fd00::2/64"], "reserved": [3, 2, 1]
            }]
        }"#;
        let profile = import_singbox_json(wireguard).unwrap();
        let node = profile.find_node("warp").unwrap();
        let OutboundSettings::WireGuard {
            local_ipv4,
            reserved,
            amnezia,
            ..
        } = &node.settings
        else {
            panic!("expected WireGuard settings");
        };
        assert_eq!(local_ipv4, "10.0.0.2");
        assert_eq!(*reserved, Some([3, 2, 1]));
        assert!(amnezia.is_none());
        let exported = export_singbox_json(&profile).unwrap();
        assert_eq!(import_singbox_json(&exported).unwrap().nodes, profile.nodes);

        let awg = wireguard.replace("\"reserved\"", "\"amnezia-wg-option\"");
        assert_eq!(
            import_singbox_json(&awg).unwrap_err().reason,
            "contains unsupported options"
        );
        let bad_cidr = wireguard.replace("10.0.0.2/24", "10.0.0.2/33");
        let err = import_singbox_json(&bad_cidr).unwrap_err();
        assert_eq!(err.path, "outbounds[0].local_address");
        assert!(!err.to_string().contains("10.0.0.2/33"));
    }

    #[test]
    fn converts_surge_to_singbox_and_clash_preserving_semantics() {
        let surge_text = "\
[Proxy]
Web = https, web.example, 443, username=alice, password=secret-token, sni=tls.example, tfo=true
Socks = socks5, 198.51.100.9, 1080, bob, socks-pass, udp-relay=true
[Proxy Group]
Main = select, Auto, DIRECT, REJECT
Auto = url-test, Web, Socks, url=https://probe.example/204, interval=90, tolerance=40
[Rule]
DOMAIN-SUFFIX, example.org, Main
IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve
FINAL, REJECT
";
        let ir_from_surge = crate::surge::import_surge_conf(surge_text).unwrap();
        let sb_json = export_singbox_json(&ir_from_surge).unwrap();
        let ir_from_sb = import_singbox_json(&sb_json).unwrap();
        assert_eq!(ir_from_surge.nodes, ir_from_sb.nodes);
        assert_eq!(ir_from_surge.groups, ir_from_sb.groups);
        assert_eq!(ir_from_surge.rules, ir_from_sb.rules);

        let clash_yaml = export_clash_yaml(&ir_from_sb).unwrap();
        let ir_from_clash = import_clash_yaml(&clash_yaml).unwrap();
        assert_eq!(ir_from_sb.nodes, ir_from_clash.nodes);
        assert_eq!(ir_from_sb.groups, ir_from_clash.groups);
        assert_eq!(ir_from_sb.rules, ir_from_clash.rules);
    }

    #[test]
    fn singbox_import_and_export_reject_invalid_configs_without_leaking_secrets() {
        let cycle = r#"{
            "outbounds": [
                {"type": "selector", "tag": "A", "outbounds": ["B"]},
                {"type": "selector", "tag": "B", "outbounds": ["A"]}
            ]
        }"#;
        assert!(import_singbox_json(cycle)
            .unwrap_err()
            .to_string()
            .contains("cyclic"));

        let duplicate_direct = r#"{
            "outbounds": [
                {"type": "direct", "tag": "DIRECT"},
                {"type": "direct", "tag": "DIRECT"}
            ]
        }"#;
        assert!(import_singbox_json(duplicate_direct)
            .unwrap_err()
            .to_string()
            .contains("duplicate tag"));

        let secret = "super-secret-credential-42";
        let unknown_field = format!(
            r#"{{"outbounds": [{{"type": "socks", "tag": "{secret}", "server": "127.0.0.1", "server_port": 1080, "password": "{secret}", "bogus": "{secret}"}}]}}"#
        );
        let import_err = import_singbox_json(&unknown_field).unwrap_err();
        assert!(import_err.to_string().contains("unsupported options"));
        assert!(!import_err.to_string().contains(secret));

        let mut bad_trojan = IrProfile::default();
        bad_trojan.nodes.push(OutboundNode {
            name: secret.to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            udp: true,
            tfo: false,
            mptcp: false,
            tls: None,
            dialer_proxy: None,
            interface_name: None,
            routing_mark: None,
            settings: OutboundSettings::Trojan {
                password: secret.to_string(),
                transport: TransportOpts::Tcp,
            },
        });
        let exp_sb_err = export_singbox_json(&bad_trojan).unwrap_err();
        assert!(!exp_sb_err.to_string().contains(secret));
        let exp_clash_err = export_clash_yaml(&bad_trojan).unwrap_err();
        assert!(!exp_clash_err.to_string().contains(secret));
    }

    #[test]
    fn imports_singbox_inline_local_remote_rule_sets_and_rejects_srs() {
        let doc = json!({
            "outbounds": [
                {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080}
            ],
            "route": {
                "rule_set": [
                    {
                        "tag": "ads",
                        "type": "inline",
                        "rules": [
                            {
                                "domain": "ad.exact.test",
                                "domain_suffix": [".ads.test", "tracker.test"],
                                "domain_keyword": "telemetry",
                                "domain_regex": "^ad-[0-9]{1,2}\\.test$"
                            },
                            {
                                "ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]
                            }
                        ]
                    },
                    {
                        "tag": "corp",
                        "type": "local",
                        "format": "source",
                        "path": "rules/corp.json"
                    },
                    {
                        "tag": "cn-remote",
                        "type": "remote",
                        "format": "source",
                        "url": "https://example.org/cn.json",
                        "download_detour": "DIRECT",
                        "update_interval": "24h"
                    }
                ],
                "rules": [
                    {"rule_set": "ads", "action": "reject"},
                    {"rule_set": ["corp", "cn-remote"], "outbound": "proxy", "no_resolve": true}
                ],
                "final": "DIRECT"
            }
        });
        let profile = import_singbox_json(&doc.to_string()).unwrap();
        let ads = profile.rule_providers.get("ads").unwrap();
        assert_eq!(ads.behavior, RuleSetBehavior::Classical);
        assert_eq!(
            ads.payload,
            vec![
                "DOMAIN,ad.exact.test",
                "DOMAIN-SUFFIX,ads.test",
                "DOMAIN-SUFFIX,tracker.test",
                "DOMAIN-KEYWORD,telemetry",
                "DOMAIN-REGEX,^ad-[0-9]{1,2}\\.test$",
                "IP-CIDR,192.0.2.0/24",
                "IP-CIDR6,2001:db8::/32",
            ]
        );
        assert_eq!(
            profile.rule_providers.get("corp").unwrap().path.as_deref(),
            Some("rules/corp.json")
        );
        assert_eq!(
            profile
                .rule_providers
                .get("cn-remote")
                .unwrap()
                .url
                .as_deref(),
            Some("https://example.org/cn.json")
        );
        assert_eq!(
            profile
                .rules
                .iter()
                .map(RuleSpec::to_clash_line)
                .collect::<Vec<_>>(),
            vec![
                "RULE-SET,ads,REJECT",
                "RULE-SET,corp,proxy,no-resolve",
                "RULE-SET,cn-remote,proxy,no-resolve",
                "MATCH,DIRECT",
            ]
        );

        for bad_rs in [
            json!({"tag": "b1", "type": "local", "format": "binary", "path": "rules/ads.srs"}),
            json!({"tag": "b2", "type": "local", "path": "rules/ads.srs"}),
            json!({"tag": "b3", "type": "remote", "url": "https://example.org/ads.srs"}),
        ] {
            let bad_doc = json!({"route": {"rule_set": [bad_rs]}});
            let err = import_singbox_json(&bad_doc.to_string()).unwrap_err();
            assert!(err.reason.contains("srs"), "unexpected error: {err}");
        }
    }
}
