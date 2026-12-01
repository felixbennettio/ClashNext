use serde_json::{json, Value};
use std::process::{Command, Output};

fn why(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["why", "--profile", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/why.yaml")])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn explains_routes_at_the_cli_boundary() {
    for (args, expected) in [
        (vec!["api.example.org"], json!({"status":"matched","rule_index":0,"kind":"DOMAIN-SUFFIX","target":"REJECT"})),
        (vec!["other.example"], json!({"status":"needs_address","rule_index":1})),
        (vec!["other.example", "--ip", "192.0.2.3"], json!({"status":"matched","rule_index":1,"kind":"IP-CIDR","target":"DIRECT"})),
    ] {
        let out = why(&args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(), expected);
    }
    let conflict = why(&["192.0.2.2", "--ip", "192.0.2.3"]);
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("conflicting destination addresses"));
}
