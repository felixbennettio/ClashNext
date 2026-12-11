//! Shared offline profile and managed configuration contracts for client adapters.
pub mod managed_config;
pub mod v2;
pub use v2::*;

use cn_ir::{
    clash::import_clash_yaml, model::RoutingMode, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::path::Path;
pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;

fn envelope() -> Value {
    json!({"schema_version":1,"origin":"offline_profile","status":"ok","profile_id":null,"counts":null,"decision":null,"error":null})
}

fn failed(mut result: Value, category: &str) -> Value {
    result["status"] = json!("error");
    result["error"] = json!({"category":category});
    result
}

pub fn inspect(format: &str, bytes: &[u8], query: Option<&Query<'_>>) -> Value {
    inspect_with_assets(format, bytes, query, None, None, None)
}

pub fn inspect_with_assets(
    format: &str,
    bytes: &[u8],
    query: Option<&Query<'_>>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Value {
    let mut result = envelope();
    if bytes.is_empty() {
        return failed(result, "empty_profile");
    }
    if bytes.len() > MAX_PROFILE_BYTES {
        return failed(result, "input_too_large");
    }
    result["profile_id"] = json!(hex::encode(digest(&SHA256, bytes).as_ref()));
    let Ok(input) = std::str::from_utf8(bytes) else {
        return failed(result, "invalid_encoding");
    };
    let profile = match format {
        "clash" => import_clash_yaml(input).ok(),
        "singbox" => import_singbox_json(input).ok(),
        "surge" => import_surge_conf(input).ok(),
        _ => return failed(result, "unsupported_format"),
    };
    let Some(profile) = profile else {
        return failed(result, "invalid_profile");
    };
    let nodes = profile
        .nodes
        .iter()
        .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
        .count();
    result["counts"] =
        json!({"nodes":nodes,"groups":profile.groups.len(),"rules":profile.rules.len()});
    let Some(query) = query else {
        return result;
    };
    if profile.mode != RoutingMode::Rule {
        return failed(result, "unsupported_mode");
    }
    if query.domain.is_none() && query.destination.is_none()
        || query.domain.is_some_and(|name| {
            name.is_empty()
                || name.len() > 255
                || name.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        || query.network.is_some_and(|n| !matches!(n, "tcp" | "udp"))
    {
        return failed(result, "invalid_query");
    }
    let Ok(catalog) = RuleCatalog::from_profile(&profile, rule_set_dir, geoip_path, geosite_path)
    else {
        return failed(result, "invalid_profile");
    };
    let Ok(table) = RuleTable::compile_profile(&profile, &catalog) else {
        return failed(result, "invalid_profile");
    };
    result["decision"] = match table.evaluate(query) {
        Decision::Matched {
            index,
            kind,
            target,
        } => json!({"status":"matched","rule_index":index,"kind":kind,"target":target}),
        Decision::NeedsAddress { index } => json!({"status":"needs_address","rule_index":index}),
        Decision::NoMatch => json!({"status":"no_match"}),
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replays_shared_offline_decisions() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../fixtures/client-contract/cases.json"))
                .unwrap();
        let profile = fixture["profile_utf8"].as_str().unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let host = case["destination"].as_str().unwrap();
            let ip = host.parse().ok();
            let query = Query {
                domain: ip.is_none().then_some(host),
                destination: ip,
                ..Query::default()
            };
            let report = inspect("clash", profile.as_bytes(), Some(&query));
            assert_eq!(
                report["profile_id"],
                "85c9f01188f2e92ef20e072fda95360f16f18512c762816d5624b27617fce489"
            );
            assert_eq!(report["decision"], case["expected"]);
            assert_eq!(report["status"], "ok");
        }
    }
    #[test]
    fn import_boundaries_are_redacted() {
        for (bytes, category) in [
            (&[][..], "empty_profile"),
            (&[0xff][..], "invalid_encoding"),
            (b"[private: token".as_slice(), "invalid_profile"),
        ] {
            let report = inspect("clash", bytes, None);
            assert_eq!(report["error"]["category"], category);
            assert!(!report.to_string().contains("private"));
        }
        let mut bytes = b"rules: ['MATCH,DIRECT']\n#".to_vec();
        bytes.resize(MAX_PROFILE_BYTES, b'x');
        assert_eq!(inspect("clash", &bytes, None)["status"], "ok");
        bytes.push(b'x');
        assert_eq!(
            inspect("clash", &bytes, None)["error"]["category"],
            "input_too_large"
        );
    }
    #[test]
    fn inline_rule_providers_and_builtin_geoip_lan_explain_offline() {
        let yaml = b"\
rule-providers:
  ads:
    type: inline
    behavior: domain
    payload:
      - '+.ad.test'
rules:
  - RULE-SET,ads,REJECT
  - GEOIP,LAN,DIRECT,no-resolve
  - MATCH,DIRECT
";
        let ad_q = Query {
            domain: Some("track.ad.test"),
            ..Query::default()
        };
        let ad_res = inspect("clash", yaml, Some(&ad_q));
        assert_eq!(ad_res["status"], "ok");
        assert_eq!(
            ad_res["decision"],
            json!({"status":"matched","rule_index":0,"kind":"RULE-SET","target":"REJECT"})
        );

        let lan_q = Query {
            destination: Some("192.168.10.20".parse().unwrap()),
            ..Query::default()
        };
        let lan_res = inspect("clash", yaml, Some(&lan_q));
        assert_eq!(
            lan_res["decision"],
            json!({"status":"matched","rule_index":1,"kind":"GEOIP","target":"DIRECT"})
        );
    }
}
