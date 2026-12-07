use super::*;
use cn_ir::model::{RuleSpec, RuleType};
use cn_rules::cnrb::compile_cnrb_bytes;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::path::Path;

fn update(root: &Path, targets: &[&str]) -> Command {
    let rules: Vec<_> = targets
        .iter()
        .map(|target| RuleSpec {
            rule_type: RuleType::Match,
            payload: String::new(),
            target: target.to_string(),
            no_resolve: false,
        })
        .collect();
    let asset = compile_cnrb_bytes(&rules).unwrap();
    let signed = json!({"version":1,"asset":"rules.cnrb","length":asset.len(),"sha256":hex::encode(Sha256::digest(&asset))}).to_string();
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let signature = hex::encode(key.sign(signed.as_bytes()).as_ref());
    fs::write(root.join("rules.cnrb"), asset).unwrap();
    let manifest = root.join("manifest.json");
    fs::write(
        &manifest,
        format!(r#"{{"signed":{signed},"signature":"{signature}"}}"#),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["rules", "update", "--manifest"])
        .arg(manifest)
        .arg("--public-key")
        .arg(hex::encode(key.public_key().as_ref()))
        .arg("--state-dir")
        .arg(root.join("state"));
    cmd
}

fn exchange(client: &mut TcpStream, peer: &mut TcpStream, value: u8) {
    let mut byte = [0];
    client.write_all(&[value]).unwrap();
    peer.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [value]);
    peer.write_all(&[!value]).unwrap();
    client.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [!value]);
}

#[test]
fn signed_updates_change_new_sessions_and_preserve_existing_stream() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    assert!(update(root.path(), &["DIRECT"]).status().unwrap().success());
    let cfg = profile(
        "signed-live",
        "proxy-groups: [{name: blocked, type: select, proxies: [REJECT]}]\nrules: ['MATCH,DIRECT']",
    );
    let (mut proxy, ready) = spawn_proxy_with_status(
        &cfg,
        &[
            "--listen",
            "127.0.0.1:0",
            "--control",
            "127.0.0.1:0",
            "--http-controller",
            "127.0.0.1:0",
            "--rule-state-dir",
            state.to_str().unwrap(),
        ],
    );
    let addr = ready["listening"].as_str().unwrap().parse().unwrap();
    let control = ready["control"].as_str().unwrap().parse().unwrap();
    assert!(ready["http_controller"].is_string());
    assert_eq!(
        control_call(control, json!({"op":"diagnostics"}))["ok"],
        true
    );
    let reload = control_call(control, json!({"op":"reload"}));
    assert_eq!(reload["ok"], false);
    assert!(reload["error"]
        .as_str()
        .unwrap()
        .contains("replace signed rules"));
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = target.local_addr().unwrap().port();
    let connect = || socks5_connect(addr, &[1, 127, 0, 0, 1], port);
    let (mut established, reply) = connect();
    assert_eq!(reply, 0);
    let (mut peer, _) = accept_until(&target).unwrap();
    exchange(&mut established, &mut peer, 1);

    let mut installing = Server(update(root.path(), &["blocked"]).spawn().unwrap());
    let deadline = Instant::now() + WAIT;
    while fs::read(state.join("active-slot")).unwrap() != b"B" {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    // Let at least one poll observe the tentative selector during the health window.
    thread::sleep(Duration::from_secs(2));
    assert_eq!(connect().1, 0);
    assert_eq!(fs::read(state.join("pending-previous-slot")).unwrap(), b"A");
    assert!(installing.0.wait().unwrap().success());
    let deadline = Instant::now() + WAIT;
    while connect().1 != 2 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(100));
    }
    exchange(&mut established, &mut peer, 2);

    // A failed health check rolls the selector back to B. The tentative DIRECT
    // slot must never allow a new connection during that transaction.
    let mut rolling_back = Server(update(root.path(), &["DIRECT"]).spawn().unwrap());
    let deadline = Instant::now() + WAIT;
    while fs::read(state.join("active-slot")).unwrap() != b"A" {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_secs(2));
    assert_eq!(connect().1, 2);
    fs::write(state.join("slot-a.cnrb"), b"truncated").unwrap();
    assert!(!rolling_back.0.wait().unwrap().success());
    assert_eq!(fs::read(state.join("active-slot")).unwrap(), b"B");
    assert_eq!(connect().1, 2);

    // Both rules are signed. Even an unreachable unknown target invalidates the
    // entire candidate for this profile. Wait for the actual rejection diagnostic.
    let stderr = proxy.0.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.contains("unknown rule target") {
                let _ = tx.send(());
                break;
            }
        }
    });
    assert!(update(root.path(), &["DIRECT", "missing"])
        .status()
        .unwrap()
        .success());
    rx.recv_timeout(WAIT)
        .expect("proxy must reject the signed candidate");
    assert_eq!(connect().1, 2);
    exchange(&mut established, &mut peer, 3);
}
