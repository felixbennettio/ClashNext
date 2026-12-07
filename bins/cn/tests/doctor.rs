use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn reports_six_dimensions_and_redacts_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(
        &profile,
        "secret: private-control-token\nrules: ['MATCH,DIRECT']\n",
    )
    .unwrap();
    let rules = dir.path().join("broken.cnrb");
    fs::write(&rules, b"corrupt").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["doctor", "--profile"])
        .arg(profile)
        .arg("--cnrb")
        .arg(rules)
        .args(["--control", "192.0.2.1:9"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("private-control-token"));
    assert!(!text.contains("192.0.2.1"));
    let report: Value = serde_json::from_str(&text).unwrap();
    let checks = &report["checks"];
    assert_eq!(checks.as_object().unwrap().len(), 6);
    assert_eq!(checks["integrity"]["cnrb"]["status"], "failed");
    assert_eq!(
        checks["integrity"]["profile_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(checks["controller"]["reason"], "requires_loopback");
    assert_eq!(checks["fake_ip"]["status"], "unobserved");
    assert_eq!(checks["outbounds"]["status"], "not_requested");
    assert!(checks["tls_clock"]["trusted_roots"].as_u64().unwrap() > 0);
    assert!(checks["dns"].is_object());
}

#[test]
fn reports_observed_pool_and_probe_refusal() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "rules: ['MATCH,REJECT']\n").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let op: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(op["op"], "diagnostics");
        writeln!(
            stream,
            "{{\"schema\":1,\"ok\":true,\"engine\":\"rust-native\",\"fake_pool\":[2,8,1,4],\"active_connections\":3}}"
        )
        .unwrap();
    });
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["doctor", "--profile"])
        .arg(profile)
        .args([
            "--control",
            &addr,
            "--node",
            "REJECT",
            "--probe-url",
            "http://127.0.0.1:9/",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
    peer.join().unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks = &report["checks"];
    assert_eq!(checks["controller"]["active_connections"], 3);
    assert_eq!(checks["controller"]["engine"], "rust-native");
    assert_eq!(checks["fake_ip"]["status"], "observed");
    assert_eq!(checks["fake_ip"]["ipv4_used"], 2);
    assert_eq!(checks["fake_ip"]["ipv6_capacity"], 4);
    assert_eq!(
        checks["outbounds"]["results"][0]["reason"],
        "policy_rejected"
    );
}

#[test]
fn validates_engine_flags_across_edition_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.yaml");
    fs::write(&profile, "rules: ['MATCH,DIRECT']\n").unwrap();

    let ok = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["doctor", "--profile"])
        .arg(&profile)
        .args(["--engine", "rust-native"])
        .output()
        .unwrap();
    assert!(ok.status.success(), "{:?}", ok.stderr);

    let retired = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["doctor", "--profile"])
        .arg(&profile)
        .args(["--bridge-mihomo", "/bin/false"])
        .output()
        .unwrap();
    assert!(!retired.status.success());

    #[cfg(not(feature = "direct_edition"))]
    for extra in [
        &["--engine", "mihomo"][..],
        &["--engine", "sing-box"][..],
        &["--engine", "xray"][..],
        &["--engine-bin", "/bin/false"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["doctor", "--profile"])
            .arg(&profile)
            .args(extra)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{extra:?}");
    }

    #[cfg(feature = "direct_edition")]
    for extra in [
        &["--engine", "sing-box"][..],
        &["--engine", "rust-native", "--engine-bin", "/bin/false"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["doctor", "--profile"])
            .arg(&profile)
            .args(extra)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{extra:?}");
    }
}
