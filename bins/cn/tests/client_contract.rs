use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn report(profile: &Path, args: &[&str], success: bool) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(args)
        .arg("--profile")
        .arg(profile)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), success, "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn inspect_and_explain_replay_the_same_profile() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../fixtures/client-contract/cases.json")).unwrap();
    let bytes = fixture["profile_utf8"].as_str().unwrap().as_bytes();
    let format = fixture["profile_format"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("fixture.yaml");
    fs::write(&profile, bytes).unwrap();
    let inspected = report(&profile, &["profile", "inspect", "--format", format], true);
    assert_eq!(inspected["profile_id"], hex::encode(Sha256::digest(bytes)));
    assert_eq!(inspected["schema_version"], 1);
    assert_eq!(inspected["status"], "ok");
    assert_eq!(inspected["origin"], "offline_profile");
    assert!(inspected["error"].is_null());
    assert_eq!(inspected["counts"], json!({"nodes":0,"groups":1,"rules":2}));
    assert!(inspected["decision"].is_null());
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["destination"].as_str().unwrap();
        let explained = report(
            &profile,
            &["rules", "explain", name, "--format", format],
            true,
        );
        let mut expected = inspected.clone();
        expected["decision"] = case["expected"].clone();
        assert_eq!(explained, expected);
    }
}

#[test]
fn contract_errors_are_returned_as_json_and_fail_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("input.yaml");
    for (bytes, category) in [
        (Vec::new(), "empty_profile"),
        (vec![0xff], "invalid_encoding"),
        (b"[private: token".to_vec(), "invalid_profile"),
        (
            vec![b'x'; cn_client::MAX_PROFILE_BYTES + 1],
            "input_too_large",
        ),
    ] {
        fs::write(&profile, bytes).unwrap();
        for args in [
            &["profile", "inspect"][..],
            &["rules", "explain", "test.example"][..],
        ] {
            let failed = report(&profile, args, false);
            assert_eq!(failed["error"]["category"], category);
            assert_eq!(failed["status"], "error");
            assert!(!failed.to_string().contains("private"));
        }
    }
    fs::write(&profile, b"rules: ['MATCH,DIRECT']\n").unwrap();
    let failed = report(&profile, &["rules", "explain", "bad name"], false);
    assert_eq!(failed["error"]["category"], "invalid_query");
    fs::write(&profile, b"mode: global\nrules: ['MATCH,DIRECT']\n").unwrap();
    let inspected = report(&profile, &["profile", "inspect"], true);
    let failed = report(&profile, &["rules", "explain", "example.test"], false);
    assert_eq!(failed["error"]["category"], "unsupported_mode");
    assert_eq!(failed["profile_id"], inspected["profile_id"]);
}

#[test]
fn retired_top_level_commands_have_no_aliases() {
    for old in ["why", "update-rules", "compile-rules", "convert", "delay"] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args([old, "--help"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{old}");
    }
    for group in ["dns", "proxy", "rules", "profile"] {
        let output = Command::new(env!("CARGO_BIN_EXE_cn"))
            .arg(group)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{group}");
    }
}
