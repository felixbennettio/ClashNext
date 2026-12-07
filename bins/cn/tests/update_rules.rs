use cn_ir::model::{RuleSpec, RuleType};
use cn_rules::{cnrb::compile_cnrb_bytes, Decision, Query, RuleTable};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn bundle(target: &str) -> Vec<u8> {
    compile_cnrb_bytes(&[RuleSpec {
        rule_type: RuleType::Match,
        target: target.into(),
        payload: String::new(),
        no_resolve: false,
    }])
    .unwrap()
}

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn fields(bytes: &[u8]) -> Value {
    json!({"version": 1, "asset": "rules.cnrb", "length": bytes.len(), "sha256": hex::encode(Sha256::digest(bytes))})
}

fn envelope(fields: &Value, signer: &Ed25519KeyPair) -> String {
    let signed = serde_json::to_string_pretty(fields).unwrap();
    let signature = hex::encode(signer.sign(signed.as_bytes()).as_ref());
    format!(r#"{{"signed":{signed},"signature":"{signature}"}}"#)
}

struct Fixture {
    root: TempDir,
    state: PathBuf,
    manifest: PathBuf,
    bytes: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let manifest = root.path().join("manifest.json");
        let bytes = bundle("NEW");
        fs::write(&manifest, envelope(&fields(&bytes), &key(1))).unwrap();
        fs::write(root.path().join("rules.cnrb"), &bytes).unwrap();
        Self {
            root,
            state,
            manifest,
            bytes,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
        cmd.args(["rules", "update"])
            .arg("--state-dir")
            .arg(&self.state)
            .arg("--public-key")
            .arg(hex::encode(key(1).public_key().as_ref()));
        cmd
    }

    fn offline(&self) -> Command {
        let mut cmd = self.command();
        cmd.arg("--manifest").arg(&self.manifest);
        cmd
    }

    fn seed_active(&self) {
        fs::create_dir_all(&self.state).unwrap();
        fs::write(self.state.join("slot-a.cnrb"), bundle("OLD")).unwrap();
        fs::write(self.state.join("active-slot"), b"A").unwrap();
    }

    fn assert_old(&self) {
        assert_eq!(fs::read(self.state.join("active-slot")).unwrap(), b"A");
        assert_route(&self.state.join("slot-a.cnrb"), "OLD");
    }
}

fn assert_route(path: &Path, expected: &str) {
    let table = RuleTable::mmap_cnrb(path, true).unwrap();
    assert!(
        matches!(table.evaluate(&Query::default()), Decision::Matched { target, .. } if target == expected)
    );
}

fn failed(out: Output, message: &str) {
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(message),
        "expected {message:?}, got {stderr:?}"
    );
}

#[test]
fn offline_install_switches_slot_after_full_observation() {
    let f = Fixture::new();
    f.seed_active();
    let start = Instant::now();
    let out = f.offline().output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(start.elapsed() >= Duration::from_secs(10));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["previous_slot"], "A");
    assert_eq!(report["active_slot"], "B");
    assert_eq!(report["rule_count"], 1);
    assert_eq!(report["sha256"], fields(&f.bytes)["sha256"]);
    assert_eq!(fs::read(f.state.join("active-slot")).unwrap(), b"B");
    assert_route(Path::new(report["active_path"].as_str().unwrap()), "NEW");
    assert_route(&f.state.join("slot-a.cnrb"), "OLD");
    assert!(!f.state.join("pending-previous-slot").exists());
}

#[test]
fn rejects_tamper_wrong_signer_invalid_source_length_and_cnrb() {
    let f = Fixture::new();
    f.seed_active();
    let signed = fields(&f.bytes);
    let trusted = key(1);
    for (body, error) in [
        (envelope(&signed, &key(2)), "signature verification failed"),
        (
            envelope(&signed, &trusted).replace("rules.cnrb", "other.cnrb"),
            "signature verification failed",
        ),
    ] {
        fs::write(&f.manifest, body).unwrap();
        failed(f.offline().output().unwrap(), error);
    }
    for (field, value, message) in [
        ("asset", json!("../rules.cnrb"), "filename"),
        ("length", json!(17 * 1024 * 1024), "bounds"),
        ("length", json!(f.bytes.len() + 1), "length mismatch"),
        (
            "public_key",
            json!(hex::encode(key(2).public_key().as_ref())),
            "unknown field",
        ),
    ] {
        let mut metadata = signed.clone();
        metadata[field] = value;
        fs::write(&f.manifest, envelope(&metadata, &trusted)).unwrap();
        failed(f.offline().output().unwrap(), message);
    }
    let mut damaged = f.bytes.clone();
    damaged[0] ^= 1;
    fs::write(f.root.path().join("rules.cnrb"), &damaged).unwrap();
    fs::write(&f.manifest, envelope(&signed, &trusted)).unwrap();
    failed(f.offline().output().unwrap(), "SHA-256 mismatch");
    fs::write(&f.manifest, envelope(&fields(&damaged), &trusted)).unwrap();
    failed(f.offline().output().unwrap(), "invalid CNRB");
    f.assert_old();
    assert!(!f.state.join("slot-b.cnrb").exists());
}

#[test]
fn post_load_corruption_rolls_back_and_concurrent_updater_is_excluded() {
    let f = Fixture::new();
    f.seed_active();
    let mut child = f.offline().stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while fs::read(f.state.join("active-slot")).unwrap() != b"B" {
        assert!(child.try_wait().unwrap().is_none() && Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    failed(f.offline().output().unwrap(), "exclusive updater lock");
    fs::write(f.state.join("slot-b.cnrb"), b"truncated").unwrap();
    failed(child.wait_with_output().unwrap(), "rolled back");
    f.assert_old();
    assert!(!f.state.join("pending-previous-slot").exists());
}

#[test]
fn recovers_uncommitted_switch_even_when_new_fetch_fails() {
    let f = Fixture::new();
    f.seed_active();
    fs::write(f.state.join("pending-previous-slot"), b"A").unwrap();
    fs::write(f.state.join("active-slot"), b"B").unwrap();
    fs::write(f.state.join("update.lock"), b"").unwrap();
    fs::write(f.state.join("slot-b.cnrb"), bundle("NEW")).unwrap();
    let committed = cn_updater::read_committed_rules(&f.state).unwrap();
    assert!(matches!(
        committed.evaluate(&Query::default()),
        Decision::Matched { target: "OLD", .. }
    ));
    assert!(!cn_updater::committed_rules_changed(&f.state, &committed).unwrap());
    fs::write(f.state.join("pending-previous-slot"), b"-").unwrap();
    assert!(cn_updater::read_committed_rules(&f.state).is_err());
    fs::write(f.state.join("pending-previous-slot"), b"A").unwrap();
    fs::remove_file(&f.manifest).unwrap();
    failed(f.offline().output().unwrap(), "read");
    f.assert_old();
    assert!(!f.state.join("pending-previous-slot").exists());
}

#[test]
fn refuses_insecure_transport() {
    let f = Fixture::new();
    for url in ["http://localhost/manifest", "http://192.0.2.1/manifest"] {
        failed(
            f.command()
                .args(["--manifest-url", url, "--allow-loopback-http"])
                .output()
                .unwrap(),
            "HTTPS required",
        );
    }
    failed(
        f.command()
            .args(["--manifest-url", "http://127.0.0.1/manifest"])
            .output()
            .unwrap(),
        "HTTPS required",
    );
    assert!(!f.state.join("active-slot").exists());
}

#[test]
fn retrieves_manifest_and_asset_from_controlled_loopback() {
    let f = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/release/manifest.json",
        listener.local_addr().unwrap()
    );
    let files = [
        ("manifest.json", fs::read(&f.manifest).unwrap()),
        ("rules.cnrb", f.bytes.clone()),
    ];
    let server = thread::spawn(move || {
        for (name, bytes) in files {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = BufReader::new(&stream);
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), format!("GET /release/{name} HTTP/1.1"));
            loop {
                line.clear();
                assert!(request.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )
            .unwrap();
            stream.write_all(&bytes).unwrap();
        }
    });
    let out = f
        .command()
        .args(["--manifest-url", &url, "--allow-loopback-http"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    server.join().unwrap();
    assert_eq!(fs::read(f.state.join("active-slot")).unwrap(), b"A");
    assert_route(&f.state.join("slot-a.cnrb"), "NEW");
}
