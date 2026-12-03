use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(10);

struct TempPath(PathBuf);
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp(name: &str) -> TempPath {
    TempPath(std::env::temp_dir().join(format!("clashnext-r33-{}-{name}", std::process::id())))
}

struct Daemon(Child);
impl Daemon {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let payload = body.map(Value::to_string).unwrap_or_default();
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let frame = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(frame.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val = if resp_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(resp_body).unwrap()
    };
    (code, json_val)
}

#[test]
fn http_controller_and_cnrb_mmap_work_end_to_end_on_cn_proxy() {
    let rules_src = temp("rules-src.yaml");
    let cnrb_file = temp("compiled.cnrb");
    let profile_file = temp("proxy-profile.yaml");

    fs::write(
        &rules_src.0,
        "proxy-groups:\n  - {name: Main, type: select, proxies: [DIRECT]}\nrules:\n  - DOMAIN,app.corp.test,Main\n  - MATCH,REJECT\n",
    )
    .unwrap();
    let comp = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["compile-rules", "--profile"])
        .arg(&rules_src.0)
        .arg("--output")
        .arg(&cnrb_file.0)
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );

    fs::write(
        &profile_file.0,
        "\
mixed-port: 0
secret: cli-controller-secret
proxies:
  - {name: s1, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: s2, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: Main, type: select, proxies: [s1, s2, DIRECT]}
rules: []
",
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["proxy", "--http-controller", "127.0.0.1:0", "--profile"])
        .arg(&profile_file.0)
        .arg("--cnrb")
        .arg(&cnrb_file.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut daemon = Daemon(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let ctrl_addr: SocketAddr = ready["http_controller"].as_str().unwrap().parse().unwrap();

    // Unauthenticated request rejected with 401
    assert_eq!(http_req(ctrl_addr, "GET", "/proxies", None, None).0, 401);

    // Authenticated `/rules` reflects the memory-mapped CNRB rule count (2 rules, even though profile.rules is empty!)
    let (code, rules_info) = http_req(
        ctrl_addr,
        "GET",
        "/rules",
        Some("cli-controller-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(rules_info["rule_count"], 2);

    // Switch `Main` group to `s2` via REST PUT `/proxies/Main`
    let (code, _) = http_req(
        ctrl_addr,
        "PUT",
        "/proxies/Main",
        Some("cli-controller-secret"),
        Some(&json!({"name": "s2"})),
    );
    assert_eq!(code, 204);

    let (code, proxies_doc) = http_req(
        ctrl_addr,
        "GET",
        "/proxies",
        Some("cli-controller-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(proxies_doc["proxies"]["Main"]["now"], "s2");

    // Stop child before TempPath Drop removes `cnrb_file` (Windows mmap lock hygiene!)
    daemon.stop();
}

#[test]
fn cn_sync_cli_pushes_and_pulls_zero_knowledge_vault_with_cas_and_auth() {
    let vault_store = temp("server-vault.cns");
    let pass_file = temp("pass.txt");
    let wrong_pass_file = temp("wrong-pass.txt");
    let src_profile = temp("plain-in.yaml");
    let pulled_profile = temp("plain-out.yaml");

    fs::write(&pass_file.0, "correct-horse-battery-staple\n").unwrap();
    fs::write(&wrong_pass_file.0, "incorrect-password\n").unwrap();
    let original_bytes = b"proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - MATCH,edge\n";
    fs::write(&src_profile.0, original_bytes).unwrap();

    let mut srv_child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--bearer-token",
            "vault-sync-token",
            "--store",
        ])
        .arg(&vault_store.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = srv_child.stdout.take().unwrap();
    let mut srv = Daemon(srv_child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let srv_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let url = format!("http://{srv_addr}/vault");

    // 1. Unauthenticated push fails closed
    let unauth = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["sync", "push", "--target", &url, "--input"])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(!unauth.status.success());

    // 2. Authenticated initial push succeeds and stores only `CNS1\x01` ciphertext on server disk
    let push1 = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "push",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--if-match",
            "",
            "--input",
        ])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(
        push1.status.success(),
        "{}",
        String::from_utf8_lossy(&push1.stderr)
    );
    let push1_meta: Value = serde_json::from_slice(&push1.stdout).unwrap();
    let rev1 = push1_meta["sha256"].as_str().unwrap().to_owned();
    assert_eq!(rev1.len(), 64);

    let stored_raw = fs::read(&vault_store.0).unwrap();
    assert!(stored_raw.starts_with(b"CNS1\x01"));
    assert!(!String::from_utf8_lossy(&stored_raw).contains("MATCH,edge"));

    // 3. Stale `--if-match` push fails with conflict
    let conflict = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "push",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--if-match",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "--input",
        ])
        .arg(&src_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    // 4. Pull with wrong password fails closed without writing output
    let bad_pull = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "pull",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--output",
        ])
        .arg(&pulled_profile.0)
        .arg("--password-file")
        .arg(&wrong_pass_file.0)
        .output()
        .unwrap();
    assert!(!bad_pull.status.success());
    assert!(!pulled_profile.0.exists());

    // 5. Pull with right password decrypts and authenticates exact plaintext
    let ok_pull = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "sync",
            "pull",
            "--target",
            &url,
            "--bearer-token",
            "vault-sync-token",
            "--output",
        ])
        .arg(&pulled_profile.0)
        .arg("--password-file")
        .arg(&pass_file.0)
        .output()
        .unwrap();
    assert!(
        ok_pull.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_pull.stderr)
    );
    assert_eq!(fs::read(&pulled_profile.0).unwrap(), original_bytes);

    srv.stop();
}
