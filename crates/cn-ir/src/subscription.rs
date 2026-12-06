//! Offline, atomic node-list import. No URL is fetched and no routing policy is synthesized.
use crate::clash::{import_mapping, ImportError};
use crate::model::OutboundNode;
use base64::{engine::general_purpose as b64, Engine};
use percent_encoding::percent_decode_str;
use serde_yaml::{Mapping, Value};
use url::{Host, Url};

const LIMIT: usize = 4 * 1024 * 1024;

fn decode64(s: &str) -> Option<String> {
    [
        &b64::STANDARD,
        &b64::URL_SAFE,
        &b64::STANDARD_NO_PAD,
        &b64::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(s).ok())
    .and_then(|bytes| String::from_utf8(bytes).ok())
}

fn decoded(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && !bytes
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    let text = percent_decode_str(s).decode_utf8().ok()?;
    (!text.chars().any(char::is_control)).then(|| text.into_owned())
}

fn link(line: &str, index: usize) -> Option<Mapping> {
    if line.len() > 16384
        || line
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let url = Url::parse(line).ok()?;
    if !matches!(url.path(), "" | "/") || (url.scheme() != "juicity" && url.query().is_some()) {
        return None;
    }
    let kind = match url.scheme() {
        "ss" | "trojan" | "socks5" | "juicity" => url.scheme(),
        "http" | "https" => "http",
        _ => return None,
    };
    let host = match url.host()? {
        Host::Domain(d) => d.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let port = url.port_or_known_default()?;
    let name = match url.fragment() {
        Some(raw) => decoded(raw)?,
        None => format!("node-{}", index + 1),
    };
    let mut m = Mapping::new();
    let mut put = |k: &str, v: Value| {
        m.insert(Value::from(k), v);
    };
    put("name", name.into());
    put("type", kind.into());
    put("server", host.into());
    put("port", port.into());
    let user = decoded(url.username())?;
    let pass = url.password().map(decoded);
    match kind {
        "ss" => {
            let (cipher, password) = match pass {
                Some(password) => (user, password?),
                None => {
                    let data = decode64(&user)?;
                    let (c, p) = data.split_once(':')?;
                    (c.to_owned(), p.to_owned())
                }
            };
            if cipher.is_empty() || password.is_empty() {
                return None;
            }
            put("cipher", cipher.into());
            put("password", password.into());
        }
        "trojan" => {
            if pass.is_some() || user.is_empty() {
                return None;
            }
            put("password", user.into());
        }
        "juicity" => {
            let password = pass??;
            if password.is_empty() {
                return None;
            }
            put("uuid", user.into());
            put("password", password.into());
            let mut seen = std::collections::HashSet::new();
            if let Some(query) = url.query() {
                for pair in query.split('&') {
                    let (key, value) = pair.split_once('=')?;
                    let key = decoded(key)?;
                    let value = decoded(value)?;
                    if value.is_empty() || !seen.insert(key.clone()) {
                        return None;
                    }
                    match key.as_str() {
                        "congestion_control" => put("congestion-controller", value.into()),
                        "sni" => put("sni", value.into()),
                        "pinned_certchain_sha256" => put("pinned-certchain-sha256", value.into()),
                        "allow_insecure" if matches!(value.as_str(), "0" | "false") => (),
                        _ => return None,
                    }
                }
            }
        }
        _ => {
            if !user.is_empty() {
                put("username", user.into());
            }
            if let Some(p) = pass {
                put("password", p?.into());
            }
            if url.scheme() == "https" {
                put("tls", true.into());
            }
        }
    }
    Some(m)
}

/// Imports literal share links or a Base64-wrapped newline-delimited UTF-8 list.
pub fn import_subscription(input: &str) -> Result<Vec<OutboundNode>, ImportError> {
    let invalid = |reason| ImportError {
        path: "subscription".into(),
        reason,
    };
    if input.len() > LIMIT {
        return Err(invalid("subscription too large"));
    }
    let input = input.trim();
    let decoded_list;
    let list = if input.contains("://") {
        input
    } else {
        let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        decoded_list = decode64(&compact).ok_or_else(|| invalid("invalid Base64 or UTF-8"))?;
        &decoded_list
    };
    let mut nodes = Vec::new();
    for (i, raw) in list.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        nodes.push(Value::Mapping(link(line, i).ok_or_else(|| {
            ImportError {
                path: format!("subscription line {}", i + 1),
                reason: "invalid or unsupported share link",
            }
        })?));
    }
    if nodes.is_empty() {
        return Err(invalid("empty node list"));
    }
    let mut m = Mapping::new();
    m.insert("proxies".into(), Value::Sequence(nodes));
    let profile = import_mapping(m)?;
    Ok(profile
        .nodes
        .into_iter()
        .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OutboundSettings;

    #[test]
    fn raw_and_wrapped_lists_are_equivalent() {
        let credentials = b64::URL_SAFE_NO_PAD.encode("aes-128-gcm:test:fixture");
        let list = format!("ss://{credentials}@[2001:db8::1]:443#East%20One\r\nhttps://u:p%40ss@host.example#Secure\r\n");
        let nodes = import_subscription(&list).unwrap();
        assert_eq!(
            nodes,
            import_subscription(&b64::STANDARD.encode(&list)).unwrap()
        );
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "East One");
        assert_eq!(nodes[0].server, "2001:db8::1");
        assert!(
            matches!(&nodes[0].settings, OutboundSettings::Shadowsocks {password, ..} if password == "test:fixture")
        );
        assert!(nodes[1].tls.as_ref().unwrap().enabled);
        assert_eq!(nodes[1].port, 443);
    }

    #[test]
    fn invalid_link_fails_the_whole_list_without_echoing_credentials() {
        for line in [
            "trojan://fixture-secret@host:443?unrecognized=1",
            "http://fixture-secret@host/path",
            "socks5://host:1080#%ZZ",
            "ss://fixture-secret@host:443",
        ] {
            let err = import_subscription(&format!("socks5://host:1080\n{line}")).unwrap_err();
            assert_eq!(err.path, "subscription line 2");
            assert!(!err.to_string().contains("fixture-secret"));
        }
        assert!(import_subscription("trojan://p@host:443#DIRECT").is_err());
        assert!(import_subscription("http://a#dup\nhttp://b#dup").is_err());
    }
}
