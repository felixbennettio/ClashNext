//! Strict, offline import of a deliberately small static Surge configuration subset.
//!
//! Only `[Proxy]`, `[Proxy Group]`, and `[Rule]` are accepted (once each).
//! Comments occupy whole lines (`#`, `;`, or `//`). Quoting, escaping, inline
//! comments, managed-profile directives, includes, scripts, providers, and
//! unrecognized options fail closed.
//! HTTP, HTTPS, and SOCKS5 support positional or named credentials. HTTPS always
//! enables TLS; plain HTTP requires `tls=true` for TLS options. UDP relay is
//! SOCKS5-only. Probe groups require explicit URL, interval, and (for url-test)
//! tolerance, avoiding a guess at Surge's probe defaults. Rules must be present;
//! a FINAL/MATCH, when supplied, must be last. No catch-all is synthesized.

use crate::clash::{import_mapping, ImportError};
use crate::model::IrProfile;
use serde_yaml::{Mapping, Value};

type Result<T> = std::result::Result<T, ImportError>;

fn error(path: impl Into<String>, reason: &'static str) -> ImportError {
    ImportError {
        path: path.into(),
        reason,
    }
}

fn put(map: &mut Mapping, key: &str, value: impl Into<Value>) {
    map.insert(Value::String(key.into()), value.into());
}

// All diagnostics use structural paths and fixed reasons, never source tokens.
fn text<'a>(value: &'a str, path: &str) -> Result<&'a str> {
    let value = value.trim();
    if value.is_empty() {
        return Err(error(path, "empty field"));
    }
    let option_value = value.split_once('=').map_or(value, |(_, v)| v.trim());
    if value.chars().any(|c| {
        c.is_control() || matches!(c, '\'' | '"' | '\\' | '#' | ';' | '[' | ']' | '{' | '}')
    }) || value.split_whitespace().any(|s| s.starts_with("//"))
        || value.contains("//")
            && !value.starts_with("http://")
            && !value.starts_with("https://")
            && !option_value.starts_with("http://")
            && !option_value.starts_with("https://")
    {
        return Err(error(path, "unsupported or ambiguous text"));
    }
    Ok(value)
}

fn fields<'a>(line: &'a str, path: &str) -> Result<Vec<&'a str>> {
    line.split(',').map(|s| text(s, path)).collect()
}

fn assignment<'a>(line: &'a str, path: &str) -> Result<(&'a str, &'a str)> {
    let (name, body) = line
        .split_once('=')
        .ok_or_else(|| error(path, "expected name = definition"))?;
    let name = text(name, &format!("{path}.name"))?;
    if name.contains(',') {
        return Err(error(format!("{path}.name"), "invalid name"));
    }
    Ok((name, body))
}

fn boolean(value: &str, path: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(error(path, "expected true or false")),
    }
}

fn number(value: &str, path: &str) -> Result<u32> {
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(error(path, "expected unsigned decimal integer"));
    }
    value
        .parse()
        .map_err(|_| error(path, "integer out of range"))
}

fn insert_option(map: &mut Mapping, key: &str, value: Value, path: &str) -> Result<()> {
    if map.insert(Value::String(key.into()), value).is_some() {
        return Err(error(path, "duplicate or conflicting option"));
    }
    Ok(())
}

fn proxy(line: &str, path: &str) -> Result<Mapping> {
    let (name, body) = assignment(line, path)?;
    let parts = fields(body, path)?;
    let (kind, implicit_tls) = match parts[0] {
        "http" => ("http", false),
        "https" => ("http", true),
        "socks5" => ("socks5", false),
        _ => return Err(error(format!("{path}.type"), "unsupported proxy protocol")),
    };
    if parts.len() < 3 {
        return Err(error(path, "expected protocol,server,port"));
    }
    let server_path = format!("{path}.server");
    let server = parts[1];
    if server.chars().any(char::is_whitespace) || server.contains(['=', '/', '@']) {
        return Err(error(server_path, "expected bare server address"));
    }
    let mut map = Mapping::new();
    put(&mut map, "name", name);
    put(&mut map, "type", kind);
    put(&mut map, "server", server);
    put(&mut map, "port", number(parts[2], &format!("{path}.port"))?);
    let mut options = &parts[3..];
    if options.first().is_some_and(|s| !s.contains('=')) {
        if options.len() < 2 || options[1].contains('=') {
            return Err(error(path, "expected username,password pair"));
        }
        put(&mut map, "username", options[0]);
        put(&mut map, "password", options[1]);
        options = &options[2..];
    }
    for option in options {
        let (key, value) = option
            .split_once('=')
            .ok_or_else(|| error(path, "expected key=value option"))?;
        let key = key.trim();
        let value = text(value, path)?;
        let (normalized, value) = match key {
            "username" | "password" => (key, Value::String(value.into())),
            "tfo" => (key, Value::Bool(boolean(value, &format!("{path}.tfo"))?)),
            "udp-relay" if kind == "socks5" => {
                ("udp", Value::Bool(boolean(value, &format!("{path}.udp"))?))
            }
            "tls" | "skip-cert-verify" if kind == "http" => {
                (key, Value::Bool(boolean(value, &format!("{path}.{key}"))?))
            }
            "sni" if kind == "http" => (key, Value::String(value.into())),
            _ => return Err(error(path, "unsupported proxy option")),
        };
        insert_option(&mut map, normalized, value, path)?;
    }
    if implicit_tls {
        if map.get(&Value::String("tls".into())) == Some(&Value::Bool(false)) {
            return Err(error(format!("{path}.tls"), "HTTPS cannot disable TLS"));
        }
        put(&mut map, "tls", true);
    }
    if map.contains_key(&Value::String("username".into()))
        != map.contains_key(&Value::String("password".into()))
    {
        return Err(error(path, "expected username,password pair"));
    }
    if ["sni", "skip-cert-verify"]
        .iter()
        .any(|key| map.contains_key(&Value::String((*key).into())))
        && map.get(&Value::String("tls".into())) != Some(&Value::Bool(true))
    {
        return Err(error(format!("{path}.tls"), "TLS options require tls=true"));
    }
    Ok(map)
}

fn group(line: &str, path: &str) -> Result<Mapping> {
    let (name, body) = assignment(line, path)?;
    let parts = fields(body, path)?;
    let kind = parts[0];
    if !matches!(kind, "select" | "url-test" | "fallback") {
        return Err(error(format!("{path}.type"), "unsupported group type"));
    }
    let mut map = Mapping::new();
    put(&mut map, "name", name);
    put(&mut map, "type", kind);
    let mut members = Vec::new();
    let mut started_options = false;
    for part in &parts[1..] {
        if let Some((key, value)) = part.split_once('=') {
            started_options = true;
            let key = key.trim();
            let value = text(value, path)?;
            let field_path = format!(
                "{path}.{}",
                match key {
                    "url" => "url",
                    "interval" => "interval",
                    "tolerance" => "tolerance",
                    _ => return Err(error(path, "unsupported group option")),
                }
            );
            let value = match key {
                "url" if kind != "select" => {
                    let url = url::Url::parse(value)
                        .map_err(|_| error(&field_path, "expected HTTP probe URL"))?;
                    if !matches!(url.scheme(), "http" | "https")
                        || url.host_str().is_none()
                        || value.chars().any(char::is_whitespace)
                    {
                        return Err(error(field_path, "expected HTTP probe URL"));
                    }
                    Value::String(value.into())
                }
                "interval" if kind != "select" => {
                    let n = number(value, &field_path)?;
                    if n == 0 {
                        return Err(error(field_path, "interval must be nonzero"));
                    }
                    Value::from(n)
                }
                "tolerance" if kind == "url-test" => Value::from(number(value, &field_path)?),
                _ => return Err(error(path, "unsupported option for group type")),
            };
            insert_option(&mut map, key, value, path)?;
        } else {
            if started_options {
                return Err(error(path, "members must precede options"));
            }
            members.push(Value::String((*part).into()));
        }
    }
    if kind != "select" {
        for key in ["url", "interval"]
            .into_iter()
            .chain((kind == "url-test").then_some("tolerance"))
        {
            if !map.contains_key(&Value::String(key.into())) {
                return Err(error(
                    format!("{path}.{key}"),
                    "explicit probe option required",
                ));
            }
        }
    }
    put(&mut map, "proxies", Value::Sequence(members));
    Ok(map)
}

fn rule(line: &str, path: &str) -> Result<(String, bool)> {
    let mut parts = fields(line, path)?;
    // Deliberately exclude provider-backed RULE-SET and rules whose Surge
    // semantics have no exact static equivalent in the normalized importer.
    let ip = matches!(parts[0], "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN");
    let terminal = matches!(parts[0], "FINAL" | "MATCH");
    if terminal {
        parts[0] = "MATCH";
    } else if !ip
        && !matches!(
            parts[0],
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "PROCESS-NAME"
        )
    {
        return Err(error(path, "unsupported rule type"));
    }
    if parts.iter().any(|s| s.contains('=')) {
        return Err(error(path, "unsupported rule expression"));
    }
    if parts.len() == 4 && (!ip || parts[3] != "no-resolve") {
        return Err(error(path, "unsupported rule option"));
    }
    // Arity, normalized rule parsing and target validation belong to clash.rs.
    Ok((parts.join(","), terminal))
}

/// Imports the static Surge subset documented by this module.
pub fn import_surge_conf(input: &str) -> Result<IrProfile> {
    let mut section = None;
    let mut seen = [false; 3];
    let mut proxies = Vec::new();
    let mut groups = Vec::new();
    let mut rules = Vec::new();
    let mut terminal = false;
    for (index, raw) in input.lines().enumerate() {
        let line = raw.trim();
        let path = format!("Surge line {}", index + 1);
        // Surge uses comment-shaped directives for managed configurations and
        // modules. Ignoring these as ordinary comments would lose semantics.
        if line.starts_with("#!") {
            return Err(error(path, "unsupported Surge directive"));
        }
        if line.is_empty() || ["#", ";", "//"].iter().any(|p| line.starts_with(p)) {
            continue;
        }
        if line.starts_with('[') {
            let id = match line {
                "[Proxy]" => 0,
                "[Proxy Group]" => 1,
                "[Rule]" => 2,
                _ => return Err(error(path, "unsupported or malformed section")),
            };
            if seen[id] {
                return Err(error(path, "duplicate section"));
            }
            seen[id] = true;
            section = Some(id);
            continue;
        }
        match section {
            Some(0) => proxies.push(Value::Mapping(proxy(
                line,
                &format!("proxies[{}]", proxies.len()),
            )?)),
            Some(1) => groups.push(Value::Mapping(group(
                line,
                &format!("proxy-groups[{}]", groups.len()),
            )?)),
            Some(2) => {
                let path = format!("rules[{}]", rules.len());
                if terminal {
                    return Err(error(path, "rule follows FINAL/MATCH"));
                }
                let (line, is_terminal) = rule(line, &path)?;
                terminal = is_terminal;
                rules.push(Value::String(line));
            }
            _ => return Err(error(path, "entry outside a supported section")),
        }
    }
    if rules.is_empty() {
        return Err(error("rules", "expected explicit nonempty Rule section"));
    }
    let mut map = Mapping::new();
    put(&mut map, "proxies", Value::Sequence(proxies));
    put(&mut map, "proxy-groups", Value::Sequence(groups));
    put(&mut map, "rules", Value::Sequence(rules));
    import_mapping(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupKind, OutboundSettings, RuleSpec, RuleType};

    #[test]
    fn imports_static_nodes_forward_groups_and_ordered_rules() {
        let p = import_surge_conf("\
# fixture\n\
[Proxy Group]\n\
Main = select, Auto, Backup, DIRECT, REJECT\n\
Auto = url-test, Web, Socks, url=https://probe.example/check, interval=60, tolerance=25\n\
Backup = fallback, Socks, Web, url=http://probe.example/, interval=120\n\
[Proxy]\n\
Web = http, web.example, 443, username=user, password=fixture=secret, tls=true, sni=tls.example, skip-cert-verify=true, tfo=true\n\
Socks = socks5, 2001:db8::1, 1080, user, fixture-secret, udp-relay=true\n\
[Rule]\n\
DOMAIN-SUFFIX, example.org, Main\n\
IP-CIDR, 192.0.2.0/24, DIRECT, no-resolve\n\
FINAL, REJECT\n").unwrap();
        assert_eq!(p.nodes.len(), 4);
        assert_eq!(p.groups[0].proxies, ["Auto", "Backup", "DIRECT", "REJECT"]);
        assert_eq!(p.groups[1].kind, GroupKind::UrlTest);
        assert_eq!(p.groups[1].interval_secs, 60);
        assert_eq!(p.groups[1].tolerance_ms, 25);
        assert_eq!(p.groups[2].kind, GroupKind::Fallback);
        assert_eq!(p.groups[2].test_url, "http://probe.example/");
        let web = p.find_node("Web").unwrap();
        assert!(web.tfo);
        let tls = web.tls.as_ref().unwrap();
        assert!(tls.enabled && tls.skip_cert_verify);
        assert_eq!(tls.sni.as_deref(), Some("tls.example"));
        assert!(
            matches!(&web.settings, OutboundSettings::Http { username: Some(u), password: Some(p) }
            if u == "user" && p == "fixture=secret")
        );
        let socks = p.find_node("Socks").unwrap();
        assert!(socks.udp);
        assert_eq!(socks.server, "2001:db8::1");
        assert!(matches!(
            &socks.settings,
            OutboundSettings::Socks {
                version: 5,
                username: Some(_),
                password: Some(_)
            }
        ));
        assert_eq!(
            p.rules
                .iter()
                .map(RuleSpec::to_clash_line)
                .collect::<Vec<_>>(),
            [
                "DOMAIN-SUFFIX,example.org,Main",
                "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
                "MATCH,REJECT",
            ]
        );
    }

    #[test]
    fn https_enables_tls_and_rejects_downgrades() {
        let profile =
            import_surge_conf("[Proxy]\na=https,host.example,443,sni=tls.example\n[Rule]\nFINAL,a")
                .unwrap();
        let tls = profile.find_node("a").unwrap().tls.as_ref().unwrap();
        assert!(tls.enabled && !tls.skip_cert_verify);
        assert_eq!(tls.sni.as_deref(), Some("tls.example"));
        let err = import_surge_conf("[Proxy]\na=https,host.example,443,tls=false\n[Rule]\nFINAL,a")
            .unwrap_err();
        assert_eq!(err.path, "proxies[0].tls");
    }

    #[test]
    fn accepts_crlf_comments_and_explicit_match_without_inventing_rules() {
        let p = import_surge_conf("; comment\r\n// comment\r\n[Rule]\r\nMATCH,DIRECT\r\n").unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].rule_type, RuleType::Match);
        let p = import_surge_conf("[Rule]\nDOMAIN,example.org,DIRECT").unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].rule_type, RuleType::Domain);
    }

    #[test]
    fn matches_the_normalized_mapping_import() {
        let surge = import_surge_conf(
            "[Proxy]\nweb=http,host.example,8080,tls=false,tfo=false\n\
             socks=socks5,host.example,1080,username=user,password=fixture,udp-relay=false\n\
             [Proxy Group]\nMain=select,web,socks,DIRECT\n\
             [Rule]\nDOMAIN,example.org,Main\nFINAL,REJECT",
        )
        .unwrap();
        let clash = crate::clash::import_clash_yaml(
            "proxies:\n\
             - {name: web, type: http, server: host.example, port: 8080, tls: false, tfo: false}\n\
             - {name: socks, type: socks5, server: host.example, port: 1080, username: user, password: fixture, udp: false}\n\
             proxy-groups: [{name: Main, type: select, proxies: [web, socks, DIRECT]}]\n\
             rules: ['DOMAIN,example.org,Main', 'MATCH,REJECT']",
        )
        .unwrap();
        assert_eq!(surge, clash);
    }

    #[test]
    fn rejects_malformed_ambiguous_and_unsupported_input() {
        for input in [
            "",
            "[Rule]",
            "[General]\nloglevel=notify",
            "FINAL,DIRECT",
            "[Rule] # comment\nFINAL,DIRECT",
            "[Rule]\n[Rule]\nFINAL,DIRECT",
            "[Rule]\nFINAL,DIRECT\nDOMAIN,example.org,DIRECT",
            "[Rule]\nMATCH,DIRECT\nFINAL,REJECT",
            "[Rule]\nFINAL,DIRECT,no-resolve",
            "[Rule]\nDOMAIN,,DIRECT",
            "[Rule]\nDOMAIN,example.org,DIRECT,extra",
            "[Rule]\nDOMAIN,example.org,DIRECT,no-resolve",
            "[Rule]\nRULE-SET,https://example.org/rules,DIRECT",
            "[Rule]\nFINAL,\"DIRECT\"",
            "[Rule]\nFINAL,DIRECT # inline",
            "[Rule]\nFINAL,DIRECT // inline",
            "[Rule]\nFINAL,DIRECT; inline",
            "[Rule]\nFINAL,DI\\RECT",
            "[Rule]\nAND,((DOMAIN,a)),DIRECT",
            "#!MANAGED-CONFIG https://example.org/profile\n[Rule]\nFINAL,DIRECT",
            "#!include=external.conf\n[Rule]\nFINAL,DIRECT",
        ] {
            assert!(
                import_surge_conf(input).is_err(),
                "accepted malformed fixture"
            );
        }
        for body in [
            "a http,host,80",
            "a = http,host",
            "a = http,,80",
            "a = http,host,0",
            "a = http,host,65536",
            "a = http,host,4294967296",
            "a = http,host,+80",
            "a = http,host,80,",
            "a = ss,host,80,password=fixture",
            "a = socks5-tls,host,443",
            "a = http,https://host,80",
            "a = http,host,80,user",
            "a = http,host,80,username=user",
            "a = http,host,80,user,pass,password=other",
            "a = http,host,80,tls=TRUE",
            "a = http,host,80,tls=true,tls=false",
            "a = http,host,80,tls=false,sni=host",
            "a = http,host,80,skip-cert-verify=false",
            "a = http,host,80,udp-relay=true",
            "a = socks5,host,80,tls=true",
            "a = http,host,80,unknown=fixture",
            "a = http,host,80,password=\"fixture\"",
            "a = direct",
            "a = http,host,80,username=${USER},password=fixture",
        ] {
            assert!(
                import_surge_conf(&format!("[Proxy]\n{body}\n[Rule]\nFINAL,DIRECT")).is_err(),
                "accepted malformed proxy fixture"
            );
        }
        for body in [
            "A = select",
            "A = select,DIRECT,",
            "A = select,DIRECT,policy-path=https://example.org",
            "A = select,DIRECT,url=https://example.org",
            "A = smart,DIRECT",
            "A = url-test,DIRECT",
            "A = url-test,DIRECT,url=https://example.org,interval=60",
            "A = fallback,DIRECT,url=https://example.org,interval=0",
            "A = url-test,DIRECT,url=https://example.org,interval=60,tolerance=65536",
            "A = fallback,DIRECT,url=https://example.org,interval=60,DIRECT",
            "A = fallback,DIRECT,url=https://example.org,interval=60,interval=60",
            "A = fallback,DIRECT,url=https://,interval=60",
            "A = fallback,DIRECT,url=file:///external,interval=60",
        ] {
            assert!(
                import_surge_conf(&format!("[Proxy Group]\n{body}\n[Rule]\nFINAL,DIRECT")).is_err(),
                "accepted malformed group fixture"
            );
        }
    }

    #[test]
    fn delegates_duplicate_reference_and_cycle_validation_with_field_paths() {
        for (input, path) in [
            (
                "[Proxy]\nDIRECT=http,host,80\n[Rule]\nFINAL,DIRECT",
                "proxies[0].name",
            ),
            (
                "[Proxy]\na=http,host,80\na=socks5,host,1080\n[Rule]\nFINAL,DIRECT",
                "proxies[1].name",
            ),
            (
                "[Proxy]\na=http,host,80\n[Proxy Group]\na=select,DIRECT\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].name",
            ),
            (
                "[Proxy Group]\nA=select,Missing\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].proxies[0]",
            ),
            (
                "[Proxy Group]\nA=select,A\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[0].proxies[0]",
            ),
            (
                "[Proxy Group]\nA=select,B\nB=select,A\n[Rule]\nFINAL,DIRECT",
                "proxy-groups[1].proxies[0]",
            ),
            ("[Rule]\nFINAL,Missing", "rules[0]"),
            ("[Rule]\nDOMAIN,example.org", "rules[0]"),
        ] {
            assert_eq!(import_surge_conf(input).unwrap_err().path, path);
        }
    }

    #[test]
    fn errors_never_echo_credentials_names_or_source_lines() {
        let secret = "private-fixture-secret";
        for input in [
            format!("[{secret}]"),
            format!("[Proxy]\n{secret}=http,host,80,username={secret},password={secret},unknown={secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy]\n{secret}=http,host,{secret},username={secret},password={secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy]\n{secret}=http,host,80,username={secret},password=\"{secret}\"\n[Rule]\nFINAL,DIRECT"),
            format!("[Proxy Group]\n{secret}=select,{secret}\n[Rule]\nFINAL,DIRECT"),
            format!("[Rule]\nFINAL,{secret}"),
        ] {
            let err = import_surge_conf(&input).unwrap_err();
            assert!(!err.to_string().contains(secret));
            assert!(!format!("{err:?}").contains(secret));
            assert!(!err.path.contains(secret));
            assert!(!err.reason.contains(secret));
        }
    }
}
