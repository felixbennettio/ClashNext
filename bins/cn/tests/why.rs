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

#[test]
fn compiles_subscription_ruleset_and_geo_into_standalone_cnrb() {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir(&rules_dir).unwrap();
    std::fs::write(
        rules_dir.join("ads.yaml"),
        "payload:\n  - '+.ad.test'\n  - 'pixel.tracker.test'\n",
    )
    .unwrap();
    let geoip_path = dir.path().join("geoip.json");
    std::fs::write(&geoip_path, r#"{"cn": ["1.0.1.0/24", "2400:3200::/32"]}"#).unwrap();
    let geosite_path = dir.path().join("geosite.json");
    std::fs::write(
        &geosite_path,
        r#"{"ai": ["openai.test", "full:claude.ai.test", "keyword:copilot"]}"#,
    )
    .unwrap();

    let profile_path = dir.path().join("subscription.yaml");
    std::fs::write(
        &profile_path,
        r#"
proxies:
  - { name: Proxy, type: socks5, server: 127.0.0.1, port: 1080 }
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml
    path: ./ads.yaml
    url: https://example.invalid/ads.yaml
    interval: 86400
rules:
  - RULE-SET,ads,REJECT
  - GEOSITE,ai,Proxy
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
"#,
    )
    .unwrap();

    // Compiling without `--rule-set-dir` reports the exact missing rule-set name and index.
    let cnrb_path = dir.path().join("subscription.cnrb");
    let missing_out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["rules", "compile", "--profile"])
        .arg(&profile_path)
        .arg("--output")
        .arg(&cnrb_path)
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("rules[0]: missing rule-set 'ads'"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&missing_out.stderr)
    );

    // Offline `cn rules explain --profile` with asset flags returns the Client Contract v1 envelope.
    let profile_explain = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["rules", "explain", "banner.ad.test", "--profile"])
        .arg(&profile_path)
        .arg("--rule-set-dir")
        .arg(&rules_dir)
        .arg("--geoip")
        .arg(&geoip_path)
        .arg("--geosite")
        .arg(&geosite_path)
        .output()
        .unwrap();
    assert!(
        profile_explain.status.success(),
        "{}",
        String::from_utf8_lossy(&profile_explain.stderr)
    );
    let env_json: Value = serde_json::from_slice(&profile_explain.stdout).unwrap();
    assert_eq!(env_json["schema_version"], 1);
    assert_eq!(env_json["status"], "ok");
    assert_eq!(
        env_json["counts"],
        json!({"nodes": 1, "groups": 0, "rules": 5})
    );
    assert_eq!(
        env_json["decision"],
        json!({"status": "matched", "rule_index": 0, "kind": "RULE-SET", "target": "REJECT"})
    );

    // Compile into a standalone `.cnrb` file.
    let compile_out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["rules", "compile", "--profile"])
        .arg(&profile_path)
        .arg("--rule-set-dir")
        .arg(&rules_dir)
        .arg("--geoip")
        .arg(&geoip_path)
        .arg("--geosite")
        .arg(&geosite_path)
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
    assert_eq!(meta["rule_count"], 5);

    // Delete the profile and all external asset files so runtime evaluation relies purely on `.cnrb`.
    std::fs::remove_file(&profile_path).unwrap();
    std::fs::remove_dir_all(&rules_dir).unwrap();
    std::fs::remove_file(&geoip_path).unwrap();
    std::fs::remove_file(&geosite_path).unwrap();

    for (args, expected) in [
        (
            vec!["banner.ad.test"],
            json!({"status": "matched", "rule_index": 0, "kind": "RULE-SET", "target": "REJECT"}),
        ),
        (
            vec!["api.openai.test"],
            json!({"status": "matched", "rule_index": 1, "kind": "GEOSITE", "target": "Proxy"}),
        ),
        (
            vec!["192.168.1.50"],
            json!({"status": "matched", "rule_index": 2, "kind": "GEOIP", "target": "DIRECT"}),
        ),
        (
            vec!["portal.cn.test"],
            json!({"status": "needs_address", "rule_index": 3}),
        ),
        (
            vec!["portal.cn.test", "--ip", "1.0.1.8"],
            json!({"status": "matched", "rule_index": 3, "kind": "GEOIP", "target": "DIRECT"}),
        ),
        (
            vec!["unmatched.global.test", "--ip", "8.8.8.8"],
            json!({"status": "matched", "rule_index": 4, "kind": "MATCH", "target": "Proxy"}),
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
            expected,
            "failed for query args {args:?}"
        );
    }
}
