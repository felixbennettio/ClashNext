use crate::model::*;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("{path}: {reason}")]
pub struct ImportError {
    pub path: String,
    pub reason: &'static str,
}

type Result<T> = std::result::Result<T, ImportError>;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

struct Fields {
    path: String,
    map: Mapping,
}

impl Fields {
    fn optional<T: DeserializeOwned>(&mut self, key: &str) -> Result<Option<T>> {
        self.map
            .remove(&Value::String(key.into()))
            .map(|v| {
                serde_yaml::from_value(v)
                    .map_err(|_| error(format!("{}.{key}", self.path), "invalid value"))
            })
            .transpose()
    }

    fn required<T: DeserializeOwned>(&mut self, key: &str) -> Result<T> {
        self.optional(key)?
            .ok_or_else(|| error(format!("{}.{key}", self.path), "missing field"))
    }

    fn text(&mut self, key: &str) -> Result<String> {
        let value: String = self.required(key)?;
        if value.trim().is_empty() {
            return Err(error(format!("{}.{key}", self.path), "must not be blank"));
        }
        Ok(value)
    }

    fn finish(&self) -> Result<()> {
        if self.map.is_empty() {
            Ok(())
        } else {
            Err(error(&self.path, "contains unsupported options"))
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Ws {
    path: Option<String>,
    headers: std::collections::BTreeMap<String, String>,
    max_early_data: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Grpc {
    grpc_service_name: String,
}

fn transport(f: &mut Fields) -> Result<TransportOpts> {
    match f.optional::<String>("network")?.as_deref().unwrap_or("tcp") {
        "tcp" => Ok(TransportOpts::Tcp),
        "ws" => {
            let ws: Ws = f.optional("ws-opts")?.unwrap_or_default();
            Ok(TransportOpts::Ws {
                path: ws.path.unwrap_or_else(|| "/".into()),
                headers: ws.headers,
                max_early_data: ws.max_early_data,
            })
        }
        "grpc" => {
            let grpc: Grpc = f.optional("grpc-opts")?.unwrap_or_default();
            Ok(TransportOpts::Grpc {
                service_name: grpc.grpc_service_name,
            })
        }
        _ => Err(error(
            format!("{}.network", f.path),
            "unsupported transport",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Reality {
    public_key: String,
    #[serde(default)]
    short_id: String,
}

fn tls(f: &mut Fields, mandatory: bool) -> Result<Option<TlsOpts>> {
    let enabled = f.optional("tls")?.unwrap_or(mandatory);
    if mandatory && !enabled {
        return Err(error(&f.path, "TLS cannot be disabled for this protocol"));
    }
    if !enabled {
        return Ok(None);
    }
    let servername = f.optional("servername")?;
    let sni = f.optional("sni")?;
    if servername.is_some() && sni.is_some() && servername != sni {
        return Err(error(&f.path, "conflicting TLS server names"));
    }
    let reality = f.optional::<Reality>("reality-opts")?.map(|r| RealityOpts {
        public_key: r.public_key,
        short_id: r.short_id,
        spider_x: None,
    });
    Ok(Some(TlsOpts {
        enabled,
        sni: servername.or(sni),
        alpn: f.optional("alpn")?.unwrap_or_default(),
        skip_cert_verify: f.optional("skip-cert-verify")?.unwrap_or(false),
        utls_fingerprint: f.optional("client-fingerprint")?,
        reality,
        ..Default::default()
    }))
}

fn node(mut f: Fields) -> Result<OutboundNode> {
    let name = f.text("name")?;
    let kind = f.text("type")?;
    let settings = match kind.as_str() {
        "http" => OutboundSettings::Http {
            username: f.optional("username")?,
            password: f.optional("password")?,
        },
        "socks5" | "socks4" => OutboundSettings::Socks {
            version: if kind == "socks5" { 5 } else { 4 },
            username: f.optional("username")?,
            password: f.optional("password")?,
        },
        "ss" => OutboundSettings::Shadowsocks {
            cipher: f.text("cipher")?,
            password: f.text("password")?,
            plugin: f.optional("plugin")?,
            plugin_opts: f.optional("plugin-opts")?.unwrap_or_default(),
        },
        "ssr" => OutboundSettings::ShadowsocksR {
            cipher: f.text("cipher")?,
            password: f.text("password")?,
            protocol: f.text("protocol")?,
            protocol_param: f.optional("protocol-param")?.unwrap_or_default(),
            obfs: f.text("obfs")?,
            obfs_param: f.optional("obfs-param")?.unwrap_or_default(),
        },
        "vmess" => OutboundSettings::Vmess {
            uuid: f.text("uuid")?,
            alter_id: f.optional("alterId")?.unwrap_or(0),
            cipher: f.optional("cipher")?.unwrap_or_else(|| "auto".into()),
            transport: transport(&mut f)?,
        },
        "vless" => OutboundSettings::Vless {
            uuid: f.text("uuid")?,
            flow: f.optional("flow")?,
            transport: transport(&mut f)?,
        },
        "trojan" => OutboundSettings::Trojan {
            password: f.text("password")?,
            transport: transport(&mut f)?,
        },
        _ => {
            return Err(error(
                format!("{}.type", f.path),
                "unsupported proxy protocol",
            ))
        }
    };
    let tls = match kind.as_str() {
        "trojan" | "http" | "socks5" | "vmess" | "vless" => tls(&mut f, kind == "trojan")?,
        _ => None,
    };
    let port = f.required("port")?;
    if port == 0 {
        return Err(error(format!("{}.port", f.path), "port must be nonzero"));
    }
    let node = OutboundNode {
        name,
        settings,
        tls,
        port,
        server: f.text("server")?,
        udp: f.optional("udp")?.unwrap_or(false),
        tfo: f.optional("tfo")?.unwrap_or(false),
        mptcp: f.optional("mptcp")?.unwrap_or(false),
        dialer_proxy: f.optional("dialer-proxy")?,
        interface_name: f.optional("interface-name")?,
        routing_mark: f.optional("routing-mark")?,
    };
    f.finish()?;
    Ok(node)
}

fn group(mut f: Fields) -> Result<OutboundGroup> {
    let name = f.text("name")?;
    let kind = match f.text("type")?.as_str() {
        "select" => GroupKind::Select,
        "url-test" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "smart" | "smart-ewma" => GroupKind::SmartEwma,
        _ => return Err(error(format!("{}.type", f.path), "unsupported group type")),
    };
    let proxies: Vec<String> = f.required("proxies")?;
    if proxies.is_empty() {
        return Err(error(
            format!("{}.proxies", f.path),
            "expected at least one member",
        ));
    }
    let group = OutboundGroup {
        name,
        kind,
        proxies,
        test_url: f
            .optional("url")?
            .unwrap_or_else(super::model::default_probe_url),
        interval_secs: f
            .optional("interval")?
            .unwrap_or_else(super::model::default_probe_interval),
        tolerance_ms: f
            .optional("tolerance")?
            .unwrap_or_else(super::model::default_tolerance),
        selected: None,
    };
    f.finish()?;
    Ok(group)
}

fn rule(line: &str, path: &str) -> Result<RuleSpec> {
    let parts: Vec<_> = line.split(',').map(str::trim).collect();
    if parts.iter().any(|v| v.is_empty()) {
        return Err(error(path, "empty rule field"));
    }
    let rule_type: RuleType = serde_yaml::from_value(Value::String(parts[0].to_ascii_uppercase()))
        .map_err(|_| error(path, "unsupported rule type"))?;
    let (payload, target, no_resolve) = match (rule_type, parts.as_slice()) {
        (RuleType::Match, [_, target]) => ("", *target, false),
        (RuleType::Match, _) => return Err(error(path, "expected MATCH,target")),
        (_, [_, payload, target]) => (*payload, *target, false),
        (_, [_, payload, target, "no-resolve"]) => (*payload, *target, true),
        _ => return Err(error(path, "expected type,payload,target[,no-resolve]")),
    };
    Ok(RuleSpec {
        rule_type,
        payload: payload.into(),
        target: target.into(),
        no_resolve,
    })
}

/// Imports static Clash/Mihomo profiles; unsupported settings fail rather than changing routing silently.
pub fn import_clash_yaml(input: &str) -> Result<IrProfile> {
    let map = serde_yaml::from_str::<Mapping>(input).map_err(|e| {
        let path = e
            .location()
            .map(|l| format!("YAML {}:{}", l.line(), l.column()))
            .unwrap_or_else(|| "YAML".into());
        error(path, "invalid YAML profile")
    })?;
    let mut root = Fields {
        path: "profile".into(),
        map,
    };
    let mut p = IrProfile::default();
    macro_rules! copy_option {
        ($key:literal, $field:ident) => {
            if let Some(value) = root.optional($key)? {
                p.$field = value;
            }
        };
    }
    copy_option!("mixed-port", mixed_port);
    copy_option!("allow-lan", allow_lan);
    copy_option!("mode", mode);
    copy_option!("log-level", log_level);
    copy_option!("ipv6", ipv6);
    copy_option!("external-controller", external_controller);
    p.controller_secret = root.optional("secret")?;
    let mut names = HashSet::from([String::from("DIRECT"), String::from("REJECT")]);
    for key in ["proxies", "proxy-groups"] {
        for (i, map) in root
            .optional::<Vec<Mapping>>(key)?
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            let path = format!("{key}[{i}]");
            let f = Fields {
                path: path.clone(),
                map,
            };
            let name = if key == "proxies" {
                let n = node(f)?;
                let name = n.name.clone();
                p.nodes.push(n);
                name
            } else {
                let g = group(f)?;
                let name = g.name.clone();
                p.groups.push(g);
                name
            };
            if !names.insert(name) {
                return Err(error(format!("{path}.name"), "duplicate or reserved name"));
            }
        }
    }
    if let Some(lines) = root.optional::<Vec<String>>("rules")? {
        p.rules = lines
            .iter()
            .enumerate()
            .map(|(i, line)| rule(line, &format!("rules[{i}]")))
            .collect::<Result<_>>()?;
    }
    root.finish()?;
    for (i, g) in p.groups.iter().enumerate() {
        for (j, name) in g.proxies.iter().enumerate() {
            if !names.contains(name) {
                return Err(error(
                    format!("proxy-groups[{i}].proxies[{j}]"),
                    "unknown member",
                ));
            }
        }
    }
    for (i, n) in p.nodes.iter().skip(2).enumerate() {
        if n.dialer_proxy
            .as_ref()
            .is_some_and(|name| !names.contains(name))
        {
            return Err(error(
                format!("proxies[{i}].dialer-proxy"),
                "unknown dialer proxy",
            ));
        }
    }
    for (i, r) in p.rules.iter().enumerate() {
        if !names.contains(&r.target) {
            return Err(error(format!("rules[{i}]"), "unknown route target"));
        }
    }
    Ok(p)
}

#[cfg(test)]
#[path = "clash_tests.rs"]
mod tests;
