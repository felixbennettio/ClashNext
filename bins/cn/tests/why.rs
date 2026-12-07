use serde_json::{json, Value};
use std::process::{Command, Output};

fn why(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "rules",
            "explain",
            "--profile",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/why.yaml"),
        ])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn explains_routes_at_the_cli_boundary() {
    for (args, expected) in [
        (
            vec!["api.example.org"],
            json!({"status":"matched","rule_index":0,"kind":"DOMAIN-SUFFIX","target":"REJECT"}),
        ),
        (
            vec!["other.example"],
            json!({"status":"needs_address","rule_index":1}),
        ),
        (
            vec!["other.example", "--ip", "192.0.2.3"],
            json!({"status":"matched","rule_index":1,"kind":"IP-CIDR","target":"DIRECT"}),
        ),
    ] {
        let out = why(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
            expected
        );
    }
    let conflict = why(&["192.0.2.2", "--ip", "192.0.2.3"]);
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("conflicting destination addresses"));
}

#[test]
fn compiles_cnrb_and_evaluates_via_mmap_matching_profile_why() {
    let cnrb_path = std::env::temp_dir().join(format!("clashnext-why-{}.cnrb", std::process::id()));
    let compile_out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "rules",
            "compile",
            "--profile",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/why.yaml"),
        ])
        .arg("--output")
        .arg(&cnrb_path)
        .output()
        .unwrap();
    assert!(
        compile_out.status.success(),
        "{}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let meta: Value = serde_json::from_slice(&compile_out.stdout).unwrap();
    assert_eq!(meta["rule_count"], 3);
    assert_eq!(
        meta["total_bytes"].as_u64().unwrap(),
        48 + meta["payload_bytes"].as_u64().unwrap()
    );
    assert_eq!(meta["sha256"].as_str().unwrap().len(), 64);

    for (args, expected) in [
        (
            vec!["api.example.org"],
            json!({"status":"matched","rule_index":0,"kind":"DOMAIN-SUFFIX","target":"REJECT"}),
        ),
        (
            vec!["other.example"],
            json!({"status":"needs_address","rule_index":1}),
        ),
        (
            vec!["other.example", "--ip", "192.0.2.3"],
            json!({"status":"matched","rule_index":1,"kind":"IP-CIDR","target":"DIRECT"}),
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["rules", "explain"])
            .arg("--cnrb")
            .arg(&cnrb_path)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            expected
        );
    }

    // Tamper with payload byte -> must fail SHA-256 verification before evaluating.
    let mut raw = std::fs::read(&cnrb_path).unwrap();
    let end = raw.len() - 1;
    raw[end] ^= 0xff;
    std::fs::write(&cnrb_path, &raw).unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["rules", "explain", "api.example.org", "--cnrb"])
        .arg(&cnrb_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&cnrb_path);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("SHA-256"));
}
