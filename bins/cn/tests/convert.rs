use serde_json::{json, Value};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(5);

struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp_path(name: &str) -> TempFile {
    TempFile(std::env::temp_dir().join(format!("clashnext-convert-{}-{name}", std::process::id())))
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn accept_until(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                return Ok((stream, peer));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err),
        }
    }
}

#[test]
fn converts_between_clash_surge_and_singbox_with_identical_routing() {
    let clash_src = temp_path("source.yaml");
    let sb_out = temp_path("converted.json");
    let clash_roundtrip = temp_path("roundtrip.yaml");
    let surge_src = temp_path("source.conf");

    fs::write(
        &clash_src.0,
        "\
mixed-port: 7895
proxies:
  - name: edge-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Main
    type: select
    proxies: [edge-socks, DIRECT, REJECT]
rules:
  - DOMAIN-SUFFIX,blocked.example,REJECT
  - DST-PORT,8443,Main
  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve
  - MATCH,Main
",
    )
    .unwrap();

    let conv1 = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "profile",
            "convert",
            "--from",
            "clash",
            "--to",
            "singbox",
            "--profile",
        ])
        .arg(&clash_src.0)
        .arg("--output")
        .arg(&sb_out.0)
        .output()
        .unwrap();
    assert!(
        conv1.status.success(),
        "{}",
        String::from_utf8_lossy(&conv1.stderr)
    );
    let summary: Value = serde_json::from_slice(&conv1.stdout).unwrap();
    assert_eq!(summary["nodes"], 4);
    assert_eq!(summary["groups"], 1);
    assert_eq!(summary["rules"], 4);

    let conv2 = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "profile",
            "convert",
            "--from",
            "singbox",
            "--to",
            "clash",
            "--profile",
        ])
        .arg(&sb_out.0)
        .output()
        .unwrap();
    assert!(
        conv2.status.success(),
        "{}",
        String::from_utf8_lossy(&conv2.stderr)
    );
    fs::write(&clash_roundtrip.0, &conv2.stdout).unwrap();

    for (extra, expected) in [
        (
            vec!["api.blocked.example"],
            json!({"status":"matched","rule_index":0,"kind":"DOMAIN-SUFFIX","target":"REJECT"}),
        ),
        (
            vec!["service.example", "--port", "8443"],
            json!({"status":"matched","rule_index":1,"kind":"DST-PORT","target":"Main"}),
        ),
        (
            vec!["other.example", "--ip", "198.51.100.42"],
            json!({"status":"matched","rule_index":2,"kind":"IP-CIDR","target":"DIRECT"}),
        ),
        (
            vec!["unmatched.example", "--ip", "203.0.113.9"],
            json!({"status":"matched","rule_index":3,"kind":"MATCH","target":"Main"}),
        ),
    ] {
        for (fmt, path) in [
            ("clash", &clash_src.0),
            ("singbox", &sb_out.0),
            ("clash", &clash_roundtrip.0),
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_cn"))
                .args(["rules", "explain", "--format", fmt, "--profile"])
                .arg(path)
                .args(&extra)
                .output()
                .unwrap();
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
    }

    fs::write(
        &surge_src.0,
        "\
[Proxy]
Socks = socks5, 127.0.0.1, 1080
[Proxy Group]
Main = select, Socks, DIRECT
[Rule]
DOMAIN, only.example, Main
FINAL, DIRECT
",
    )
    .unwrap();
    let surge_conv = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "profile",
            "convert",
            "--from",
            "surge",
            "--to",
            "singbox",
            "--profile",
        ])
        .arg(&surge_src.0)
        .output()
        .unwrap();
    assert!(
        surge_conv.status.success(),
        "{}",
        String::from_utf8_lossy(&surge_conv.stderr)
    );
    let sb_doc: Value = serde_json::from_slice(&surge_conv.stdout).unwrap();
    assert_eq!(sb_doc["route"]["final"], "DIRECT");
}

#[test]
fn proxy_serves_singbox_json_profile_over_loopback() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_handle = thread::spawn(move || {
        let (mut stream, _) = accept_until(&echo).unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").unwrap();
    });

    let sb_cfg = temp_path("proxy-singbox.json");
    fs::write(
        &sb_cfg.0,
        r#"{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    { "type": "block", "tag": "REJECT" }
  ],
  "route": {
    "rules": [
      { "ip_cidr": ["127.0.0.0/8"], "outbound": "DIRECT" }
    ],
    "final": "REJECT"
  }
}"#,
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "proxy",
            "serve",
            "--format",
            "singbox",
            "--listen",
            "127.0.0.1:0",
            "--profile",
        ])
        .arg(&sb_cfg.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let server = Server(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();

    let mut client = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.set_write_timeout(Some(WAIT)).unwrap();
    client.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);

    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"ping").unwrap();
    let mut pong = [0u8; 4];
    client.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"pong");

    drop(client);
    echo_handle.join().unwrap();
    drop(server);
}

#[test]
fn convert_fails_closed_without_echoing_credentials() {
    let bad = temp_path("bad-singbox.json");
    let secret = "top-secret-token-99";
    fs::write(
        &bad.0,
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"{secret}","server":"127.0.0.1","server_port":1080,"password":"{secret}","unknown_opt":"{secret}"}}]}}"#
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args([
            "profile",
            "convert",
            "--from",
            "singbox",
            "--to",
            "clash",
            "--profile",
        ])
        .arg(&bad.0)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unsupported options"), "{stderr}");
    assert!(!stderr.contains(secret), "{stderr}");
}
