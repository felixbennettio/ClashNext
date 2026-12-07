use serde_json::{json, Value};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[path = "proxy/live_rules.rs"]
mod live_rules;

const WAIT: Duration = Duration::from_secs(5);

struct Server(Child);
impl Server {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Profile(PathBuf);
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn profile(name: &str, text: &str) -> Profile {
    let path = std::env::temp_dir().join(format!(
        "clashnext-proxy-{}-{name}.yaml",
        std::process::id()
    ));
    fs::write(&path, text).unwrap();
    Profile(path)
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

fn spawn_proxy(cfg: &Profile, extra_args: &[&str]) -> (Server, SocketAddr) {
    let (server, ready) = spawn_proxy_with_status(cfg, extra_args);
    let addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    (server, addr)
}

fn spawn_proxy_with_status(cfg: &Profile, extra_args: &[&str]) -> (Server, Value) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "serve", "--sandbox-loopback", "--profile"])
        .arg(&cfg.0)
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut server = Server(cmd.spawn().unwrap());
    let stdout = server.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let line = rx
        .recv_timeout(WAIT)
        .expect("timed out waiting for cn proxy serve readiness")
        .expect("cn proxy serve exited before binding")
        .unwrap();
    (server, serde_json::from_str(&line).unwrap())
}

fn socks5_connect(proxy: SocketAddr, atyp_and_addr: &[u8], port: u16) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect_timeout(&proxy, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);

    let mut req = vec![5, 1, 0];
    req.extend_from_slice(atyp_and_addr);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], 5);
    assert_eq!(hdr[2], 0);
    let tail = match hdr[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).unwrap();
            usize::from(len[0]) + 2
        }
        other => panic!("unexpected ATYP {other}"),
    };
    let mut discard = vec![0u8; tail];
    stream.read_exact(&mut discard).unwrap();
    (stream, hdr[1])
}

fn domain_wire(host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + host.len());
    out.push(3);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out
}

#[test]
fn routes_match_why_and_forward_through_configured_socks5_upstream() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let cfg = profile(
        "forward",
        &format!(
            "mixed-port: 0\nproxies:\n  - name: corp-socks\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n    username: alice\n    password: s3cr3t\nrules:\n  - DOMAIN-SUFFIX,service.test,corp-socks\n  - DOMAIN,blocked.test,REJECT\n  - IP-CIDR,127.0.0.1/32,DIRECT\n  - MATCH,REJECT\n",
            upstream_addr.port()
        ),
    );

    // 1. Verify `cn rules explain` route explanations match the exact targets exercised below.
    for (dest, expected) in [
        (
            "api.service.test",
            json!({"status":"matched","rule_index":0,"kind":"DOMAIN-SUFFIX","target":"corp-socks"}),
        ),
        (
            "blocked.test",
            json!({"status":"matched","rule_index":1,"kind":"DOMAIN","target":"REJECT"}),
        ),
        (
            "127.0.0.1",
            json!({"status":"matched","rule_index":2,"kind":"IP-CIDR","target":"DIRECT"}),
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args([
                "rules",
                "explain",
                dest,
                "--profile",
                cfg.0.to_str().unwrap(),
                "--port",
                &target_addr.port().to_string(),
                "--network",
                "tcp",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cn rules explain failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
            expected
        );
    }

    let (mut proxy_proc, proxy_addr) = spawn_proxy(&cfg, &[]);

    // 2. Client -> cn proxy serve -> authenticated SOCKS5 upstream -> controlled target server.
    thread::scope(|scope| {
        let upstream_handle = scope.spawn(|| {
            let (mut inbound, _) = accept_until(&upstream_listener).unwrap();
            let mut greet = [0u8; 4];
            inbound.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 2, 0, 2]);
            inbound.write_all(&[5, 2]).unwrap();

            let mut ver_ulen = [0u8; 2];
            inbound.read_exact(&mut ver_ulen).unwrap();
            assert_eq!(ver_ulen[0], 1);
            let mut uname = vec![0u8; usize::from(ver_ulen[1])];
            inbound.read_exact(&mut uname).unwrap();
            let mut plen = [0u8; 1];
            inbound.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            inbound.read_exact(&mut pass).unwrap();
            assert_eq!(uname, b"alice");
            assert_eq!(pass, b"s3cr3t");
            inbound.write_all(&[1, 0]).unwrap();

            let mut req_hdr = [0u8; 5];
            inbound.read_exact(&mut req_hdr).unwrap();
            assert_eq!(&req_hdr[..4], &[5, 1, 0, 3]);
            let mut host = vec![0u8; usize::from(req_hdr[4])];
            inbound.read_exact(&mut host).unwrap();
            assert_eq!(host, b"api.service.test");
            let mut port_buf = [0u8; 2];
            inbound.read_exact(&mut port_buf).unwrap();
            assert_eq!(u16::from_be_bytes(port_buf), target_addr.port());

            let mut outbound = TcpStream::connect_timeout(&target_addr, WAIT).unwrap();
            outbound.set_read_timeout(Some(WAIT)).unwrap();
            outbound.set_write_timeout(Some(WAIT)).unwrap();
            let upstream_egress_addr = outbound.local_addr().unwrap();

            let mut reply = vec![5, 0, 0, 1];
            reply.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            reply.extend_from_slice(&upstream_egress_addr.port().to_be_bytes());
            inbound.write_all(&reply).unwrap();

            let mut inbound_reader = inbound.try_clone().unwrap();
            let mut outbound_writer = outbound.try_clone().unwrap();
            let c2s = thread::spawn(move || {
                io::copy(&mut inbound_reader, &mut outbound_writer).unwrap();
                let _ = outbound_writer.shutdown(Shutdown::Write);
            });
            io::copy(&mut outbound, &mut inbound).unwrap();
            let _ = inbound.shutdown(Shutdown::Write);
            c2s.join().unwrap();
            upstream_egress_addr
        });

        let target_handle = scope.spawn(|| {
            let (mut conn, peer) = accept_until(&target_listener).unwrap();
            let mut req = Vec::new();
            conn.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"probe-through-upstream");
            let fresh_payload = format!("peer={peer};nonce=9d41c2;len={}", req.len());
            conn.write_all(fresh_payload.as_bytes()).unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
            (peer, fresh_payload)
        });

        let (mut client, rep) = socks5_connect(
            proxy_addr,
            &domain_wire("api.service.test"),
            target_addr.port(),
        );
        assert_eq!(rep, 0);
        client.write_all(b"probe-through-upstream").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut received = String::new();
        client.read_to_string(&mut received).unwrap();

        let upstream_egress_addr = upstream_handle.join().unwrap();
        let (target_seen_peer, expected_payload) = target_handle.join().unwrap();
        assert_eq!(target_seen_peer, upstream_egress_addr);
        assert_eq!(received, expected_payload);
    });

    // 3. Verify loopback `DIRECT` control route also matches `cn rules explain` on the same daemon.
    thread::scope(|scope| {
        let target_handle = scope.spawn(|| {
            let (mut conn, peer) = accept_until(&target_listener).unwrap();
            let mut req = Vec::new();
            conn.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"direct-control");
            conn.write_all(b"direct-ack").unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
            peer
        });

        let (mut client, rep) = socks5_connect(proxy_addr, &[1, 127, 0, 0, 1], target_addr.port());
        assert_eq!(rep, 0);
        client.write_all(b"direct-control").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"direct-ack");
        let peer = target_handle.join().unwrap();
        assert!(peer.ip().is_loopback());
    });

    {
        let (mut denied_client, rep) =
            socks5_connect(proxy_addr, &domain_wire("blocked.test"), target_addr.port());
        assert_eq!(rep, 2);
        assert_eq!(denied_client.read(&mut [0u8; 1]).unwrap(), 0);
    }

    // 4. Stop the process and verify the bound loopback port is released.
    proxy_proc.stop();
    let deadline = Instant::now() + WAIT;
    loop {
        match TcpListener::bind(proxy_addr) {
            Ok(rebound) => {
                drop(rebound);
                break;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("proxy listener port {proxy_addr} was not released: {err}"),
        }
    }
}

#[test]
fn auth_failure_rule_rejection_and_upstream_drop_never_steal_direct_path() {
    let direct_trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    direct_trap.set_nonblocking(true).unwrap();
    let trap_port = direct_trap.local_addr().unwrap().port();

    let auth_fail_up = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let auth_fail_port = auth_fail_up.local_addr().unwrap().port();

    let drop_up = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let drop_port = drop_up.local_addr().unwrap().port();

    // Keep the port reserved so a concurrent listener cannot claim it.
    let closed_up = tokio::net::TcpSocket::new_v4().unwrap();
    closed_up
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let closed_port = closed_up.local_addr().unwrap().port();

    let cfg = profile(
        "no-leak",
        &format!(
            "mixed-port: 0\nproxies:\n  - name: bad-auth\n    type: socks5\n    server: 127.0.0.1\n    port: {auth_fail_port}\n    username: user\n    password: wrong\n  - name: mid-drop\n    type: socks5\n    server: 127.0.0.1\n    port: {drop_port}\n  - name: offline\n    type: socks5\n    server: 127.0.0.1\n    port: {closed_port}\nrules:\n  - DOMAIN,auth.service.test,bad-auth\n  - DOMAIN,drop.service.test,mid-drop\n  - DOMAIN,denied.service.test,REJECT\n  - IP-CIDR,198.51.100.0/24,DIRECT\n  - IP-CIDR,127.0.0.1/32,offline\n  - MATCH,REJECT\n"
        ),
    );

    let (_proxy_proc, proxy_addr) = spawn_proxy(&cfg, &[]);

    thread::scope(|scope| {
        let auth_thread = scope.spawn(|| {
            let (mut conn, _) = accept_until(&auth_fail_up).unwrap();
            let mut greet = [0u8; 4];
            conn.read_exact(&mut greet).unwrap();
            conn.write_all(&[5, 2]).unwrap();
            let mut hdr = [0u8; 2];
            conn.read_exact(&mut hdr).unwrap();
            let mut uname = vec![0u8; usize::from(hdr[1])];
            conn.read_exact(&mut uname).unwrap();
            let mut plen = [0u8; 1];
            conn.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            conn.read_exact(&mut pass).unwrap();
            conn.write_all(&[1, 1]).unwrap();
        });

        let drop_thread = scope.spawn(|| {
            let (mut conn, _) = accept_until(&drop_up).unwrap();
            let mut greet = [0u8; 3];
            conn.read_exact(&mut greet).unwrap();
            // Abruptly disconnect mid-negotiation.
            drop(conn);
        });

        // Auth failure -> NotAllowed (2)
        let (mut c_auth, rep_auth) =
            socks5_connect(proxy_addr, &domain_wire("auth.service.test"), trap_port);
        assert_eq!(rep_auth, 2);
        assert_eq!(c_auth.read(&mut [0u8; 1]).unwrap(), 0);

        // Upstream disconnect mid-handshake -> GeneralFailure (1)
        let (mut c_drop, rep_drop) =
            socks5_connect(proxy_addr, &domain_wire("drop.service.test"), trap_port);
        assert_eq!(rep_drop, 1);
        assert_eq!(c_drop.read(&mut [0u8; 1]).unwrap(), 0);

        // Rule REJECT -> NotAllowed (2)
        let (mut c_rej, rep_rej) =
            socks5_connect(proxy_addr, &domain_wire("denied.service.test"), trap_port);
        assert_eq!(rep_rej, 2);
        assert_eq!(c_rej.read(&mut [0u8; 1]).unwrap(), 0);

        // Non-loopback DIRECT remains forbidden -> NotAllowed (2)
        let (mut c_ext, rep_ext) = socks5_connect(proxy_addr, &[1, 198, 51, 100, 7], trap_port);
        assert_eq!(rep_ext, 2);
        assert_eq!(c_ext.read(&mut [0u8; 1]).unwrap(), 0);

        // Offline upstream targeting reachable 127.0.0.1:trap_port -> ConnectionRefused (5), never direct!
        let (mut c_off, rep_off) = socks5_connect(proxy_addr, &[1, 127, 0, 0, 1], trap_port);
        assert_eq!(rep_off, 5);
        assert_eq!(c_off.read(&mut [0u8; 1]).unwrap(), 0);

        auth_thread.join().unwrap();
        drop_thread.join().unwrap();
    });

    thread::sleep(Duration::from_millis(40));
    assert_eq!(
        direct_trap.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "direct trap unexpectedly accepted a leaked connection"
    );
}

#[test]
fn invalid_listeners_and_unsupported_outbounds_fail_before_readiness() {
    let self_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let self_port = self_probe.local_addr().unwrap().port();
    drop(self_probe);
    let self_listen = format!("127.0.0.1:{self_port}");
    let self_yaml = format!(
        "proxies:\n  - {{name: loop, type: socks5, server: 127.0.0.1, port: {self_port}}}\nrules:\n  - MATCH,loop\n"
    );

    let cases: Vec<(&str, &str, Vec<&str>, &str)> = vec![
        (
            "nonloopback-arg",
            "rules: ['MATCH,DIRECT']\n",
            vec!["--listen", "0.0.0.0:1080"],
            "loopback",
        ),
        (
            "allow-lan",
            "allow-lan: true\nrules: ['MATCH,DIRECT']\n",
            vec![],
            "allow-lan",
        ),
        (
            "self-upstream",
            &self_yaml,
            vec!["--listen", &self_listen],
            "points to listener",
        ),
        (
            "invalid-host-upstream",
            "proxies:\n  - {name: edge, type: socks5, server: 'bad host:1080', port: 1080}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "invalid outbound server host",
        ),
        (
            "unsupported-proto",
            "proxies:\n  - {name: edge, type: ssr, server: 127.0.0.1, port: 8388, cipher: aes-256-cfb, password: sec, protocol: origin, obfs: plain}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "not supported",
        ),
        (
            "vmess-legacy-auth",
            "proxies:\n  - {name: edge, type: vmess, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, alterId: 1}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "requires alterId 0",
        ),
        (
            "hysteria2-insecure-tls",
            "proxies:\n  - {name: edge, type: hysteria2, server: 127.0.0.1, port: 443, password: test-secret, skip-cert-verify: true}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "skip-cert-verify is forbidden",
        ),
        (
            "unsupported-group",
            "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Chain, type: relay, proxies: [edge]}\nrules:\n  - MATCH,Chain\n",
            vec!["--listen", "127.0.0.1:0"],
            "unsupported group type",
        ),
    ];

    for (name, yaml, extra, expected_reason) in cases {
        let cfg = profile(name, yaml);
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["proxy", "serve", "--profile"])
            .arg(&cfg.0)
            .args(&extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + WAIT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("cn proxy serve did not reject invalid case `{name}` before timeout");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            !out.status.success(),
            "case `{name}` unexpectedly succeeded"
        );
        assert!(
            out.stdout.is_empty(),
            "case `{name}` wrote readiness output"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_reason),
            "case `{name}` stderr `{stderr}` missing `{expected_reason}`"
        );
    }
}

fn control_call(control: SocketAddr, payload: Value) -> Value {
    let mut stream = TcpStream::connect_timeout(&control, WAIT).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let mut req = payload.to_string();
    req.push('\n');
    stream.write_all(req.as_bytes()).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).unwrap();
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn live_group_selection_failover_stats_and_hot_reload_work_end_to_end() {
    let up_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port_a = up_a.local_addr().unwrap().port();
    let up_b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port_b = up_b.local_addr().unwrap().port();

    let dead_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dead_port = dead_probe.local_addr().unwrap().port();
    drop(dead_probe);

    let serve_tag = |listener: TcpListener, prefix: &'static [u8], expected_conns: usize| {
        thread::spawn(move || {
            for _ in 0..expected_conns {
                let (mut conn, _) = accept_until(&listener).unwrap();
                let mut greet = [0u8; 3];
                conn.read_exact(&mut greet).unwrap();
                conn.write_all(&[5, 0]).unwrap();
                let mut hdr = [0u8; 4];
                conn.read_exact(&mut hdr).unwrap();
                let tail = match hdr[3] {
                    1 => 6,
                    4 => 18,
                    3 => {
                        let mut l = [0u8; 1];
                        conn.read_exact(&mut l).unwrap();
                        usize::from(l[0]) + 2
                    }
                    other => panic!("unexpected ATYP {other}"),
                };
                let mut rest = vec![0u8; tail];
                conn.read_exact(&mut rest).unwrap();
                conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();

                let mut buf = [0u8; 32];
                loop {
                    let n = conn.read(&mut buf).unwrap();
                    if n == 0 {
                        let _ = conn.shutdown(Shutdown::Write);
                        break;
                    }
                    conn.write_all(prefix).unwrap();
                    conn.write_all(&buf[..n]).unwrap();
                }
            }
        })
    };

    let handle_a = serve_tag(up_a, b"A:", 1);
    let handle_b = serve_tag(up_b, b"B:", 3);

    let cfg = profile(
        "hot-reload",
        &format!(
            "mixed-port: 0\nproxies:\n  - {{name: primary-a, type: socks5, server: 127.0.0.1, port: {port_a}}}\n  - {{name: backup-b, type: socks5, server: 127.0.0.1, port: {port_b}}}\n  - {{name: dead-node, type: socks5, server: 127.0.0.1, port: {dead_port}}}\nproxy-groups:\n  - {{name: SelectGroup, type: select, proxies: [primary-a, backup-b]}}\n  - {{name: AutoFallback, type: fallback, proxies: [dead-node, backup-b]}}\nrules:\n  - DOMAIN,select.test,SelectGroup\n  - DOMAIN,fallback.test,AutoFallback\n  - MATCH,REJECT\n"
        ),
    );

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "serve", "--profile"])
        .arg(&cfg.0)
        .args(["--control", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut daemon = Server(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let control_addr: SocketAddr = ready["control"].as_str().unwrap().parse().unwrap();

    // 1. Open and hold an active connection on `SelectGroup` -> `primary-a`.
    let (mut held, rep) = socks5_connect(proxy_addr, &domain_wire("select.test"), 443);
    assert_eq!(rep, 0);
    held.write_all(b"keep").unwrap();
    let mut out = [0u8; 6];
    held.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"A:keep");

    // 2. Switch `SelectGroup` to `backup-b` and verify `Fallback` records `connection_refused` on `dead-node`.
    assert_eq!(
        control_call(
            control_addr,
            json!({"op": "select", "group": "SelectGroup", "member": "backup-b"})
        )["ok"],
        true
    );
    let (mut c_sel, rep) = socks5_connect(proxy_addr, &domain_wire("select.test"), 443);
    assert_eq!(rep, 0);
    c_sel.write_all(b"sw").unwrap();
    c_sel.shutdown(Shutdown::Write).unwrap();
    let mut buf = Vec::new();
    c_sel.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"B:sw");

    let (mut c_fb, rep) = socks5_connect(proxy_addr, &domain_wire("fallback.test"), 443);
    assert_eq!(rep, 0);
    c_fb.write_all(b"fb").unwrap();
    c_fb.shutdown(Shutdown::Write).unwrap();
    buf.clear();
    c_fb.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"B:fb");

    let stats_resp = control_call(control_addr, json!({"op": "stats"}));
    assert_eq!(stats_resp["ok"], true);
    assert_eq!(
        stats_resp["stats"]["nodes"]["dead-node"]["last_error"],
        "connection_refused"
    );
    assert!(stats_resp["stats"]["bytes_uploaded"].as_u64().unwrap() >= 8);
    assert!(stats_resp["stats"]["bytes_downloaded"].as_u64().unwrap() >= 14);

    // 3. Write an invalid profile and trigger reload -> fails closed while preserving active rules and `held`.
    fs::write(&cfg.0, "allow-lan: true\nrules: ['MATCH,DIRECT']\n").unwrap();
    let bad_reload = control_call(control_addr, json!({"op": "reload"}));
    assert_eq!(bad_reload["ok"], false);

    // 4. Write a valid updated profile and trigger atomic reload -> applies to new traffic without interrupting `held`.
    fs::write(
        &cfg.0,
        format!(
            "mixed-port: 0\nproxies:\n  - {{name: backup-b, type: socks5, server: 127.0.0.1, port: {port_b}}}\nrules:\n  - DOMAIN,select.test,REJECT\n  - DOMAIN,reloaded.test,backup-b\n  - MATCH,REJECT\n"
        ),
    )
    .unwrap();
    let ok_reload = control_call(control_addr, json!({"op": "reload"}));
    assert_eq!(ok_reload["ok"], true, "{ok_reload}");

    let (_, denied_rep) = socks5_connect(proxy_addr, &domain_wire("select.test"), 443);
    assert_eq!(denied_rep, 2);

    let (mut c_new, rep) = socks5_connect(proxy_addr, &domain_wire("reloaded.test"), 443);
    assert_eq!(rep, 0);
    c_new.write_all(b"ok").unwrap();
    c_new.shutdown(Shutdown::Write).unwrap();
    buf.clear();
    c_new.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"B:ok");

    // Pre-existing `held` connection is still alive!
    held.write_all(b"done").unwrap();
    held.shutdown(Shutdown::Write).unwrap();
    buf.clear();
    held.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"A:done");

    handle_a.join().unwrap();
    handle_b.join().unwrap();
    daemon.stop();
}

#[test]
fn fake_ip_domain_recovery_and_needs_address_dot_resolution_work_without_domestic_leak() {
    use cn_dns::test_pki::issue_localhost_chain;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record},
        serialize::binary::{BinDecodable, BinDecoder},
    };
    use std::net::UdpSocket;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("dot.proxy.test", [51u8; 32], [61u8; 32]);
    let ca_file =
        std::env::temp_dir().join(format!("clashnext-proxy-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    struct CaGuard(PathBuf);
    impl Drop for CaGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _ca_guard = CaGuard(ca_file.clone());

    let domestic_trap = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    domestic_trap.set_nonblocking(true).unwrap();
    let domestic_addr = domestic_trap.local_addr().unwrap();

    let dot_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    dot_std.set_nonblocking(true).unwrap();
    let dot_addr = dot_std.local_addr().unwrap();
    let server_cfg = chain.server_config();

    let dot_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(dot_std).unwrap();
            let acceptor = TlsAcceptor::from(server_cfg);
            let (tcp, _) = tokio::time::timeout(WAIT, listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let qlen = usize::from(tls.read_u16().await.unwrap());
            let mut qbuf = vec![0u8; qlen];
            tls.read_exact(&mut qbuf).await.unwrap();
            let mut dec = BinDecoder::new(&qbuf);
            let req = Message::read(&mut dec).unwrap();
            let queried_name = req.queries()[0].name().to_ascii();
            assert_eq!(
                queried_name.trim_end_matches('.'),
                "cidr-routed.remote.test"
            );
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
                ));
            let bytes = resp.to_vec().unwrap();
            tls.write_u16(bytes.len() as u16).await.unwrap();
            tls.write_all(&bytes).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        });
    });

    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_thread = thread::spawn(move || {
        let mut seen_domains = Vec::new();
        for _ in 0..2 {
            let (mut conn, _) = accept_until(&upstream).unwrap();
            let mut greet = [0u8; 3];
            conn.read_exact(&mut greet).unwrap();
            conn.write_all(&[5, 0]).unwrap();
            let mut hdr = [0u8; 5];
            conn.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr[..4], &[5, 1, 0, 3], "expected DOMAIN ATYP on upstream");
            let mut host = vec![0u8; usize::from(hdr[4])];
            conn.read_exact(&mut host).unwrap();
            let mut port_buf = [0u8; 2];
            conn.read_exact(&mut port_buf).unwrap();
            let host_str = String::from_utf8(host).unwrap();
            conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
            conn.write_all(host_str.as_bytes()).unwrap();
            let _ = conn.shutdown(Shutdown::Write);
            seen_domains.push(host_str);
        }
        seen_domains
    });

    let cfg = profile(
        "dns-link",
        &format!(
            "mixed-port: 0\ndns:\n  enable: true\n  listen: 127.0.0.1:0\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.9.0/24\n  nameserver: ['tls://{dot_addr}#dot.proxy.test']\n  direct-nameserver: ['{domestic_addr}']\n  x-clashnext-domestic-suffixes: [cn]\nproxies:\n  - {{name: secure-socks, type: socks5, server: 127.0.0.1, port: {upstream_port}}}\nrules:\n  - DOMAIN,fakeip.remote.test,secure-socks\n  - IP-CIDR,203.0.113.0/24,secure-socks\n  - MATCH,REJECT\n"
        ),
    );

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "serve", "--profile"])
        .arg(&cfg.0)
        .arg("--enable-dns")
        .arg("--tls-ca-cert")
        .arg(&ca_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut daemon = Server(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx
        .recv_timeout(WAIT)
        .unwrap()
        .transpose()
        .unwrap()
        .unwrap_or_else(|| {
            daemon.stop();
            let mut error = String::new();
            let mut stderr = daemon.0.stderr.take().unwrap();
            stderr.read_to_string(&mut error).unwrap();
            panic!("DNS proxy exited before reporting readiness: {error}");
        });
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let dns_addr: SocketAddr = ready["dns_listening"].as_str().unwrap().parse().unwrap();

    // Part A: Query `fakeip.remote.test` over UDP DNS -> get synthetic 198.18.9.x -> connect to proxy by IP -> upstream receives recovered domain!
    let dns_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    dns_client.set_read_timeout(Some(WAIT)).unwrap();
    dns_client.connect(dns_addr).unwrap();
    let mut dns_q = vec![0x91, 0x02, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in "fakeip.remote.test".split('.') {
        dns_q.push(label.len() as u8);
        dns_q.extend_from_slice(label.as_bytes());
    }
    dns_q.extend_from_slice(&[0, 0, 1, 0, 1]);
    dns_client.send(&dns_q).unwrap();
    let mut dns_ans = [0u8; 512];
    let n = dns_client.recv(&mut dns_ans).unwrap();
    let fake_v4: [u8; 4] = dns_ans[n - 4..n].try_into().unwrap();
    assert_eq!(&fake_v4[..3], &[198, 18, 9]);

    let mut atyp_ipv4 = vec![1u8];
    atyp_ipv4.extend_from_slice(&fake_v4);
    let (mut c1, rep1) = socks5_connect(proxy_addr, &atyp_ipv4, 443);
    assert_eq!(rep1, 0);
    let mut echoed1 = String::new();
    c1.read_to_string(&mut echoed1).unwrap();
    assert_eq!(echoed1, "fakeip.remote.test");

    // Part B: Connect to `cidr-routed.remote.test` -> hits `IP-CIDR,203.0.113.0/24,secure-socks` (`NeedsAddress`) -> resolves via DoT without touching domestic resolver!
    let (mut c2, rep2) = socks5_connect(proxy_addr, &domain_wire("cidr-routed.remote.test"), 443);
    assert_eq!(rep2, 0);
    let mut echoed2 = String::new();
    c2.read_to_string(&mut echoed2).unwrap();
    assert_eq!(echoed2, "cidr-routed.remote.test");

    assert_eq!(
        domestic_trap.recv(&mut [0u8; 16]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        upstream_thread.join().unwrap(),
        vec![
            "fakeip.remote.test".to_string(),
            "cidr-routed.remote.test".to_string()
        ]
    );
    dot_thread.join().unwrap();
    daemon.stop();
}

#[test]
fn cli_process_forwards_http_connect_trojan_and_shadowsocks_aead_without_direct_leak() {
    use cn_dataplane::protocols::{accept_shadowsocks_echo_once, ShadowsocksCipher};
    use cn_dns::test_pki::issue_localhost_chain;
    use sha2::{Digest as _, Sha224};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("proxy.tls.test", [71u8; 32], [81u8; 32]);
    let ca_file =
        std::env::temp_dir().join(format!("clashnext-proto-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    struct CaGuard(PathBuf);
    impl Drop for CaGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _ca_guard = CaGuard(ca_file.clone());

    let direct_trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    direct_trap.set_nonblocking(true).unwrap();
    let trap_port = direct_trap.local_addr().unwrap().port();

    let http_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    http_std.set_nonblocking(true).unwrap();
    let http_port = http_std.local_addr().unwrap().port();

    let trojan_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    trojan_std.set_nonblocking(true).unwrap();
    let trojan_port = trojan_std.local_addr().unwrap().port();

    let ss_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    ss_std.set_nonblocking(true).unwrap();
    let ss_port = ss_std.local_addr().unwrap().port();

    let server_cfg = chain.server_config();
    let upstreams_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let http_listener = tokio::net::TcpListener::from_std(http_std).unwrap();
            let trojan_listener = tokio::net::TcpListener::from_std(trojan_std).unwrap();
            let ss_listener = tokio::net::TcpListener::from_std(ss_std).unwrap();
            let acceptor = TlsAcceptor::from(server_cfg);

            let http_job = tokio::spawn(async move {
                let (mut conn, _) = tokio::time::timeout(WAIT, http_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut head = Vec::new();
                let mut tmp = [0u8; 256];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut tmp).await.unwrap();
                    head.extend_from_slice(&tmp[..n]);
                }
                let req_str = String::from_utf8(head).unwrap();
                assert!(
                    req_str.starts_with(&format!("CONNECT http.cli.test:{trap_port} HTTP/1.1\r\n"))
                );
                assert!(req_str.contains("Proxy-Authorization: Basic b3A6cHc=\r\n"));
                conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let mut body = Vec::new();
                conn.read_to_end(&mut body).await.unwrap();
                conn.write_all(b"HTTP:").await.unwrap();
                conn.write_all(&body).await.unwrap();
                let _ = conn.shutdown().await;
            });

            let trojan_job = tokio::spawn(async move {
                // First connection: valid SNI & password
                let (tcp1, _) = tokio::time::timeout(WAIT, trojan_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut tls1 = acceptor.accept(tcp1).await.unwrap();
                let mut cred = [0u8; 58];
                tls1.read_exact(&mut cred).await.unwrap();
                assert_eq!(
                    &cred[..56],
                    hex::encode(Sha224::digest(b"cli-trojan-key")).as_bytes()
                );
                let mut cmd_atyp_len = [0u8; 3];
                tls1.read_exact(&mut cmd_atyp_len).await.unwrap();
                assert_eq!(&cmd_atyp_len[..2], &[1, 3]);
                let mut host = vec![0u8; usize::from(cmd_atyp_len[2])];
                tls1.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"trojan.cli.test");
                let _ = tls1.read_u16().await.unwrap();
                let mut crlf = [0u8; 2];
                tls1.read_exact(&mut crlf).await.unwrap();
                let mut body = Vec::new();
                tls1.read_to_end(&mut body).await.unwrap();
                tls1.write_all(b"TRJ:").await.unwrap();
                tls1.write_all(&body).await.unwrap();
                let _ = tls1.shutdown().await;

                // Second connection: wrong SNI fails TLS handshake on client side
                let (tcp2, _) = tokio::time::timeout(WAIT, trojan_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let _ = acceptor.accept(tcp2).await;
            });

            let ss_job = tokio::spawn(async move {
                let (tcp, _) = tokio::time::timeout(WAIT, ss_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let (host, port) = accept_shadowsocks_echo_once(
                    tcp,
                    ShadowsocksCipher::Aes256Gcm,
                    "cli-ss-secret",
                    b"SS256:",
                )
                .await
                .unwrap();
                assert_eq!(host, "ss.cli.test");
                assert_eq!(port, trap_port);
            });

            http_job.await.unwrap();
            trojan_job.await.unwrap();
            ss_job.await.unwrap();
        });
    });

    let cfg = profile(
        "multi-proto",
        &format!(
            "mixed-port: 0\nproxies:\n  - {{name: http-up, type: http, server: 127.0.0.1, port: {http_port}, username: op, password: pw}}\n  - {{name: trojan-up, type: trojan, server: 127.0.0.1, port: {trojan_port}, password: cli-trojan-key, sni: proxy.tls.test}}\n  - {{name: trojan-badsni, type: trojan, server: 127.0.0.1, port: {trojan_port}, password: cli-trojan-key, sni: wrong.tls.test}}\n  - {{name: ss-up, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: aes-256-gcm, password: cli-ss-secret}}\nrules:\n  - DOMAIN,http.cli.test,http-up\n  - DOMAIN,trojan.cli.test,trojan-up\n  - DOMAIN,badsni.cli.test,trojan-badsni\n  - DOMAIN,ss.cli.test,ss-up\n  - MATCH,REJECT\n"
        ),
    );

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "serve", "--profile"])
        .arg(&cfg.0)
        .arg("--tls-ca-cert")
        .arg(&ca_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut daemon = Server(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();

    for (domain, msg, expected) in [
        (
            "http.cli.test",
            b"alpha".as_slice(),
            b"HTTP:alpha".as_slice(),
        ),
        (
            "trojan.cli.test",
            b"beta".as_slice(),
            b"TRJ:beta".as_slice(),
        ),
        (
            "ss.cli.test",
            b"gamma".as_slice(),
            b"SS256:gamma".as_slice(),
        ),
    ] {
        let (mut c, rep) = socks5_connect(proxy_addr, &domain_wire(domain), trap_port);
        assert_eq!(rep, 0, "unexpected reply for {domain}");
        c.write_all(msg).unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, expected);
    }

    // Mismatched SNI on Trojan must fail TLS handshake and never touch `direct_trap`.
    let (_, bad_rep) = socks5_connect(proxy_addr, &domain_wire("badsni.cli.test"), trap_port);
    assert_ne!(bad_rep, 0);

    assert_eq!(
        direct_trap.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    upstreams_thread.join().unwrap();
    daemon.stop();
}

#[test]
fn mixed_inbound_and_chained_vless_tls_outbound_forward_end_to_end() {
    use cn_dataplane::protocols::accept_vless_echo_once;
    use cn_dns::test_pki::issue_localhost_chain;
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("vless.cli.test", [31u8; 32], [32u8; 32]);
    let ca_file =
        std::env::temp_dir().join(format!("clashnext-vless-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    let _ca_guard = Profile(ca_file.clone());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (relay_listener, vless_listener, origin_listener) = rt.block_on(async {
        let r = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let v = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let o = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        (r, v, o)
    });
    let relay_port = relay_listener.local_addr().unwrap().port();
    let vless_addr = vless_listener.local_addr().unwrap();
    let vless_port = vless_addr.port();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(chain.server_config());

    let upstreams_thread = thread::spawn(move || {
        rt.block_on(async move {
            let relay_job = tokio::spawn(async move {
                let (mut inbound, _) = tokio::time::timeout(WAIT, relay_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut greet = [0u8; 2];
                tokio::io::AsyncReadExt::read_exact(&mut inbound, &mut greet)
                    .await
                    .unwrap();
                let mut methods = vec![0u8; usize::from(greet[1])];
                tokio::io::AsyncReadExt::read_exact(&mut inbound, &mut methods)
                    .await
                    .unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut inbound, &[5, 0])
                    .await
                    .unwrap();

                let mut hdr = [0u8; 5];
                tokio::io::AsyncReadExt::read_exact(&mut inbound, &mut hdr)
                    .await
                    .unwrap();
                assert_eq!(&hdr[..4], &[5, 1, 0, 3]);
                let mut host = vec![0u8; usize::from(hdr[4])];
                tokio::io::AsyncReadExt::read_exact(&mut inbound, &mut host)
                    .await
                    .unwrap();
                assert_eq!(host, b"vless.cli.test");
                let port = tokio::io::AsyncReadExt::read_u16(&mut inbound)
                    .await
                    .unwrap();
                assert_eq!(port, vless_port);

                let mut next = tokio::net::TcpStream::connect(vless_addr).await.unwrap();
                tokio::io::AsyncWriteExt::write_all(
                    &mut inbound,
                    &[5, 0, 0, 1, 127, 0, 0, 1, 0, 1],
                )
                .await
                .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut next).await;
            });

            let vless_job = tokio::spawn(async move {
                let (tcp, _) = tokio::time::timeout(WAIT, vless_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                let (host, port) =
                    accept_vless_echo_once(tls, [0x11u8; 16], &[0xaa], b"VLESS+CHAIN:")
                        .await
                        .unwrap();
                assert_eq!(host, "chained.cli.test");
                assert_eq!(port, 8443);
            });

            let origin_job = tokio::spawn(async move {
                let (mut conn, _) = tokio::time::timeout(WAIT, origin_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 256];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tokio::io::AsyncReadExt::read(&mut conn, &mut tmp)
                        .await
                        .unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8(buf).unwrap();
                assert!(
                    head.starts_with("GET /health?via=mixed HTTP/1.1\r\n"),
                    "{head}"
                );
                assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
                tokio::io::AsyncWriteExt::write_all(
                    &mut conn,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nALIVE",
                )
                .await
                .unwrap();
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut conn).await;
            });

            relay_job.await.unwrap();
            vless_job.await.unwrap();
            origin_job.await.unwrap();
        });
    });

    let sb_path =
        std::env::temp_dir().join(format!("clashnext-vless-chain-{}.json", std::process::id()));
    fs::write(
        &sb_path,
        format!(
            r#"{{
  "inbounds": [
    {{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0 }}
  ],
  "outbounds": [
    {{ "type": "direct", "tag": "DIRECT" }},
    {{ "type": "block", "tag": "REJECT" }},
    {{ "type": "socks", "tag": "hop1-socks", "server": "127.0.0.1", "server_port": {relay_port} }},
    {{
      "type": "vless",
      "tag": "hop2-vless",
      "server": "vless.cli.test",
      "server_port": {vless_port},
      "uuid": "11111111-1111-1111-1111-111111111111",
      "detour": "hop1-socks",
      "tls": {{ "enabled": true, "server_name": "vless.cli.test" }}
    }}
  ],
  "route": {{
    "rules": [
      {{ "domain": ["chained.cli.test"], "outbound": "hop2-vless" }},
      {{ "ip_cidr": ["127.0.0.1/32"], "outbound": "DIRECT" }}
    ],
    "final": "REJECT"
  }}
}}"#
        ),
    )
    .unwrap();
    let cfg = Profile(sb_path);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args([
        "proxy",
        "serve",
        "--format",
        "singbox",
        "--control",
        "127.0.0.1:0",
        "--profile",
    ])
    .arg(&cfg.0)
    .arg("--tls-ca-cert")
    .arg(&ca_file)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut daemon = Server(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    let ctrl_addr: SocketAddr = ready["control"].as_str().unwrap().parse().unwrap();

    // 1. HTTP CONNECT inbound -> 2-hop SOCKS5 + VLESS+TLS chain
    let mut hc = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    hc.set_read_timeout(Some(WAIT)).unwrap();
    hc.set_write_timeout(Some(WAIT)).unwrap();
    hc.write_all(b"CONNECT chained.cli.test:8443 HTTP/1.1\r\nHost: chained.cli.test:8443\r\n\r\n")
        .unwrap();
    let mut established = [0u8; 39];
    hc.read_exact(&mut established).unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    hc.write_all(b"mesh-hop").unwrap();
    hc.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    hc.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"VLESS+CHAIN:mesh-hop");
    drop(hc);

    // 2. Plain HTTP forward proxy on the same mixed port
    let mut hp = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    hp.set_read_timeout(Some(WAIT)).unwrap();
    hp.set_write_timeout(Some(WAIT)).unwrap();
    hp.write_all(
        format!(
            "GET http://127.0.0.1:{origin_port}/health?via=mixed HTTP/1.1\r\nProxy-Authorization: Basic dGVzdA==\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    out.clear();
    hp.read_to_end(&mut out).unwrap();
    let resp_text = String::from_utf8(out).unwrap();
    assert!(resp_text.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_text}");
    assert!(resp_text.ends_with("\r\n\r\nALIVE"), "{resp_text}");
    drop(hp);

    // 3. Verify telemetry recorded both hops in the chain
    let mut ctrl = TcpStream::connect_timeout(&ctrl_addr, WAIT).unwrap();
    ctrl.set_read_timeout(Some(WAIT)).unwrap();
    ctrl.set_write_timeout(Some(WAIT)).unwrap();
    ctrl.write_all(b"{\"op\":\"stats\"}\n").unwrap();
    let mut stats_line = String::new();
    BufReader::new(ctrl).read_line(&mut stats_line).unwrap();
    let stats: Value = serde_json::from_str(&stats_line).unwrap();
    assert_eq!(stats["ok"], true);
    assert_eq!(stats["stats"]["nodes"]["hop1-socks"]["success_count"], 1);
    assert_eq!(stats["stats"]["nodes"]["hop2-vless"]["success_count"], 1);

    upstreams_thread.join().unwrap();
    daemon.stop();
}

#[test]
fn wss_vless_and_socks5_udp_associate_forward_across_cli_boundary() {
    use cn_dataplane::{
        protocols::{accept_shadowsocks_udp_echo_once, accept_vless_echo_once, ShadowsocksCipher},
        ws::accept_ws_server_once,
    };
    use cn_dns::test_pki::issue_localhost_chain;
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("wss.cli.test", [61u8; 32], [62u8; 32]);
    let ca_file = std::env::temp_dir().join(format!("clashnext-wss-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    let _ca_guard = Profile(ca_file.clone());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (wss_listener, ss_udp_sock) = rt.block_on(async {
        let w = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let u = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        (w, u)
    });
    let wss_port = wss_listener.local_addr().unwrap().port();
    let ss_udp_port = ss_udp_sock.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(chain.server_config());

    let upstreams_thread = thread::spawn(move || {
        rt.block_on(async move {
            let wss_job = tokio::spawn(async move {
                let (tcp, _) = tokio::time::timeout(WAIT, wss_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                let (path, host, ws_stream) = accept_ws_server_once(tls).await.unwrap();
                assert_eq!(path, "/cli-ws");
                assert_eq!(host, "wss.cli.test");
                let (dst_host, dst_port) =
                    accept_vless_echo_once(ws_stream, [0x22u8; 16], &[], b"WSS:")
                        .await
                        .unwrap();
                assert_eq!(dst_host, "wss-target.cli.test");
                assert_eq!(dst_port, 443);
            });

            let udp_job = tokio::spawn(async move {
                let (dst_host, dst_port) = tokio::time::timeout(
                    WAIT,
                    accept_shadowsocks_udp_echo_once(
                        &ss_udp_sock,
                        ShadowsocksCipher::ChaCha20IetfPoly1305,
                        "cli-udp-pass",
                        b"UDP:",
                    ),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(dst_host, "udp-target.cli.test");
                assert_eq!(dst_port, 5353);
            });

            wss_job.await.unwrap();
            udp_job.await.unwrap();
        });
    });

    let cfg = profile(
        "wss-and-udp",
        &format!(
            "\
mixed-port: 0
proxies:
  - name: vless-wss
    type: vless
    server: 127.0.0.1
    port: {wss_port}
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    sni: wss.cli.test
    network: ws
    ws-opts:
      path: /cli-ws
  - name: ss-udp
    type: ss
    server: 127.0.0.1
    port: {ss_udp_port}
    cipher: chacha20-ietf-poly1305
    password: cli-udp-pass
    udp: true
rules:
  - DOMAIN,wss-target.cli.test,vless-wss
  - DOMAIN,udp-target.cli.test,ss-udp
  - MATCH,REJECT
"
        ),
    );

    let (mut daemon, proxy_addr) = spawn_proxy(&cfg, &["--tls-ca-cert", ca_file.to_str().unwrap()]);

    // 1. Exercise VLESS over WSS via HTTP CONNECT
    let mut hc = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    hc.set_read_timeout(Some(WAIT)).unwrap();
    hc.set_write_timeout(Some(WAIT)).unwrap();
    hc.write_all(
        b"CONNECT wss-target.cli.test:443 HTTP/1.1\r\nHost: wss-target.cli.test:443\r\n\r\n",
    )
    .unwrap();
    let mut established = [0u8; 39];
    hc.read_exact(&mut established).unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    hc.write_all(b"ws-hello").unwrap();
    hc.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    hc.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"WSS:ws-hello");
    drop(hc);

    // 2. Exercise SOCKS5 UDP ASSOCIATE -> Shadowsocks AEAD UDP
    let mut s5_ctrl = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    s5_ctrl.set_read_timeout(Some(WAIT)).unwrap();
    s5_ctrl.set_write_timeout(Some(WAIT)).unwrap();
    s5_ctrl.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    s5_ctrl.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);
    s5_ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut assoc = [0u8; 10];
    s5_ctrl.read_exact(&mut assoc).unwrap();
    assert_eq!(&assoc[..4], &[5, 0, 0, 1]);
    let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);
    let relay_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

    let udp_cli = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_cli.set_read_timeout(Some(WAIT)).unwrap();
    udp_cli.set_write_timeout(Some(WAIT)).unwrap();
    let dom = b"udp-target.cli.test";
    let mut dgram = vec![0, 0, 0, 3, dom.len() as u8];
    dgram.extend_from_slice(dom);
    dgram.extend_from_slice(&5353u16.to_be_bytes());
    let hdr_len = dgram.len();
    dgram.extend_from_slice(b"datagram-payload");
    udp_cli.send_to(&dgram, relay_addr).unwrap();

    let mut rbuf = [0u8; 256];
    let (rn, _) = udp_cli.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[hdr_len..rn], b"UDP:datagram-payload");
    drop(s5_ctrl);

    upstreams_thread.join().unwrap();
    daemon.stop();
}

#[test]
fn socks4_and_socks4a_relay_tcp_and_propagate_rejection() {
    let cases: [(&str, &[u8], &[u8]); 2] = [
        (
            "socks4",
            b"\x01\xcb\x00\x71\x14",
            b"\x04\x01\x01\xbb\xcb\x00\x71\x14alice\0",
        ),
        (
            "socks4a",
            b"\x03\x09echo.test",
            b"\x04\x01\x01\xbb\x00\x00\x00\x01alice\0echo.test\0",
        ),
    ];
    for (kind, target, request) in cases {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = peer.local_addr().unwrap().port();
        let upstream = thread::spawn(move || {
            for status in [90, 91] {
                let (mut stream, _) = accept_until(&peer).unwrap();
                let mut bytes = vec![0; request.len()];
                stream.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, request);
                stream.write_all(&[0, status, 0, 0, 0, 0, 0, 0]).unwrap();
                if status == 90 {
                    let mut data = [0; 4];
                    stream.read_exact(&mut data).unwrap();
                    assert_eq!(&data, b"ping");
                    stream.write_all(b"pong").unwrap();
                }
            }
        });
        let yaml = format!("proxies:\n  - {{name: edge, type: {kind}, server: 127.0.0.1, port: {port}, username: alice}}\nrules: ['MATCH,edge']\n");
        let cfg = profile(kind, &yaml);
        let (_proxy, address) = spawn_proxy(&cfg, &["--listen", "127.0.0.1:0"]);
        let (mut stream, code) = socks5_connect(address, target, 443);
        assert_eq!(code, 0);
        stream.write_all(b"ping").unwrap();
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"pong");
        let (_, code) = socks5_connect(address, target, 443);
        assert_eq!(code, 4);
        upstream.join().unwrap();
    }
}

#[test]
fn reject_drop_is_silent_on_mixed_listener_and_never_falls_back() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = target.local_addr().unwrap();
    let dns = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ns = dns.local_addr().unwrap();
    let cfg = profile("reject-drop", &format!("mixed-port: 0\ndns: {{enable: true, listen: '127.0.0.1:0', nameserver: ['{ns}'], direct-nameserver: ['{ns}']}}\nproxy-groups: [{{name: Policy, type: fallback, proxies: [REJECT-DROP, DIRECT]}}]\nrules: ['DOMAIN,reject.localhost,REJECT','MATCH,Policy']"));
    let (_server, proxy) = spawn_proxy(&cfg, &["--enable-dns", "--sniff"]);
    let open = || {
        let stream = TcpStream::connect_timeout(&proxy, WAIT).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(350)))
            .unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        stream
    };
    let silent = |mut stream: TcpStream| {
        let error = stream
            .read(&mut [0; 1])
            .expect_err("drop sent data or closed early");
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
    };
    let mut socks = open();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socks.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&addr.port().to_be_bytes());
    socks.write_all(&request).unwrap();
    silent(socks);
    for request in [
        format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        format!(
            "GET http://drop.localhost:{}/ HTTP/1.1\r\nHost: drop.localhost\r\n\r\n",
            addr.port()
        ),
    ] {
        let mut http = open();
        http.write_all(request.as_bytes()).unwrap();
        silent(http);
    }
    assert_eq!(
        socks5_connect(proxy, &domain_wire("reject.localhost"), addr.port()).1,
        2
    );
    let mut http = open();
    http.write_all(b"CONNECT reject.localhost:80 HTTP/1.1\r\n\r\n")
        .unwrap();
    let mut status = String::new();
    BufReader::new(http).read_line(&mut status).unwrap();
    assert_eq!(status, "HTTP/1.1 403 Forbidden\r\n");
    let udp_target = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let udp_client = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_client
        .set_read_timeout(Some(Duration::from_millis(350)))
        .unwrap();
    let mut association = open();
    association.write_all(&[5, 1, 0]).unwrap();
    association.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    association
        .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 0])
        .unwrap();
    let mut reply = [0; 10];
    association.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
    let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1];
    datagram.extend_from_slice(&udp_target.local_addr().unwrap().port().to_be_bytes());
    datagram.push(42);
    udp_client
        .send_to(&datagram, (Ipv4Addr::LOCALHOST, relay_port))
        .unwrap();
    assert!(matches!(
        udp_client.recv(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ));
    udp_target.set_nonblocking(true).unwrap();
    assert_eq!(
        udp_target.recv(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    target.set_nonblocking(true).unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    dns.set_nonblocking(true).unwrap();
    assert_eq!(
        dns.recv(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn standard_mode_bootstrap_dns_resolves_trojan_domain_relays_tcp_udp_and_blocks_self_loop() {
    use cn_dns::test_pki::issue_localhost_chain;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record, RecordType},
        serialize::binary::{BinDecodable, BinDecoder},
    };
    use sha2::{Digest as _, Sha224};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("edge.bootstrap.test", [71u8; 32], [72u8; 32]);
    let temp_dir = tempfile::tempdir().unwrap();
    let ca_file = temp_dir.path().join("bootstrap-ca.der");
    fs::write(&ca_file, &chain.ca_der).unwrap();

    let dns_std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    dns_std.set_nonblocking(true).unwrap();
    let dns_port = dns_std.local_addr().unwrap().port();

    let trojan_std = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    trojan_std.set_nonblocking(true).unwrap();
    let trojan_port = trojan_std.local_addr().unwrap().port();

    let dns_queries = Arc::new(AtomicUsize::new(0));
    let dns_queries_bg = Arc::clone(&dns_queries);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_cfg = chain.server_config();

    let bg_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let dns_sock = tokio::net::UdpSocket::from_std(dns_std).unwrap();
            let trojan_listener = tokio::net::TcpListener::from_std(trojan_std).unwrap();
            let acceptor = TlsAcceptor::from(server_cfg);

            let dns_job = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        recv = dns_sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = recv else { break };
                            let mut dec = BinDecoder::new(&buf[..n]);
                            let req = Message::read(&mut dec).unwrap();
                            let q = req.queries()[0].clone();
                            let mut resp = Message::new();
                            resp.set_id(req.id())
                                .set_message_type(MessageType::Response)
                                .set_recursion_desired(true)
                                .set_recursion_available(true)
                                .add_query(q.clone());
                            if q.name().to_ascii().eq_ignore_ascii_case("edge.bootstrap.test.")
                                && q.query_type() == RecordType::A
                            {
                                dns_queries_bg.fetch_add(1, Ordering::Relaxed);
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    120,
                                    RData::A(A(Ipv4Addr::LOCALHOST)),
                                ));
                            }
                            let wire = resp.to_vec().unwrap();
                            dns_sock.send_to(&wire, peer).await.unwrap();
                        }
                    }
                }
            });

            let trojan_job = tokio::spawn(async move {
                let expected_cred = hex::encode(Sha224::digest(b"bootstrap-trojan-secret"));
                for _ in 0..2 {
                    let (tcp, _) = tokio::time::timeout(WAIT, trojan_listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                    let mut tls = acceptor.accept(tcp).await.unwrap();
                    assert_eq!(tls.get_ref().1.server_name(), Some("edge.bootstrap.test"));

                    let mut cred = [0u8; 58];
                    tls.read_exact(&mut cred).await.unwrap();
                    assert_eq!(&cred[..56], expected_cred.as_bytes());
                    assert_eq!(&cred[56..], b"\r\n");

                    let mut cmd_atyp_len = [0u8; 3];
                    tls.read_exact(&mut cmd_atyp_len).await.unwrap();
                    let cmd = cmd_atyp_len[0];
                    assert_eq!(cmd_atyp_len[1], 3);
                    let mut host = vec![0u8; usize::from(cmd_atyp_len[2])];
                    tls.read_exact(&mut host).await.unwrap();
                    let _dst_port = tls.read_u16().await.unwrap();
                    let mut crlf = [0u8; 2];
                    tls.read_exact(&mut crlf).await.unwrap();
                    assert_eq!(&crlf, b"\r\n");

                    match cmd {
                        1 => {
                            assert_eq!(host, b"tcp.remote.test");
                            let mut body = Vec::new();
                            tls.read_to_end(&mut body).await.unwrap();
                            tls.write_all(b"TRJ-TCP:").await.unwrap();
                            tls.write_all(&body).await.unwrap();
                            let _ = tls.shutdown().await;
                        }
                        3 => {
                            assert_eq!(host, b"udp.remote.test");
                            let atyp = tls.read_u8().await.unwrap();
                            assert_eq!(atyp, 3);
                            let dlen = tls.read_u8().await.unwrap();
                            let mut dhost = vec![0u8; usize::from(dlen)];
                            tls.read_exact(&mut dhost).await.unwrap();
                            assert_eq!(dhost, b"udp.remote.test");
                            let dport = tls.read_u16().await.unwrap();
                            let plen = usize::from(tls.read_u16().await.unwrap());
                            tls.read_exact(&mut crlf).await.unwrap();
                            assert_eq!(&crlf, b"\r\n");
                            let mut payload = vec![0u8; plen];
                            tls.read_exact(&mut payload).await.unwrap();

                            let mut reply_payload = b"TRJ-UDP:".to_vec();
                            reply_payload.extend_from_slice(&payload);
                            let mut frame = Vec::new();
                            frame.push(3);
                            frame.push(dlen);
                            frame.extend_from_slice(&dhost);
                            frame.extend_from_slice(&dport.to_be_bytes());
                            frame.extend_from_slice(&(reply_payload.len() as u16).to_be_bytes());
                            frame.extend_from_slice(b"\r\n");
                            frame.extend_from_slice(&reply_payload);
                            tls.write_all(&frame).await.unwrap();
                            tls.flush().await.unwrap();
                        }
                        other => panic!("unexpected Trojan command {other}"),
                    }
                }
            });

            trojan_job.await.unwrap();
            dns_job.await.unwrap();
        });
    });

    let cfg = profile(
        "bootstrap-standard",
        &format!(
            "\
mixed-port: 0
dns:
  enable: false
  direct-nameserver: ['127.0.0.1:{dns_port}']
proxies:
  - name: edge-trojan
    type: trojan
    server: edge.bootstrap.test
    port: {trojan_port}
    password: bootstrap-trojan-secret
    udp: true
rules:
  - DOMAIN,tcp.remote.test,edge-trojan
  - DOMAIN,udp.remote.test,edge-trojan
  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve
  - MATCH,REJECT
"
        ),
    );

    // Spawn WITHOUT `--sandbox-loopback` so `NetworkScope::Standard` is active.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "serve", "--profile"])
        .arg(&cfg.0)
        .arg("--tls-ca-cert")
        .arg(&ca_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut daemon = Server(cmd.spawn().unwrap());
    let stdout = daemon.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready_line = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    let proxy_addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();

    // 1. TCP over Trojan resolved via Bootstrap DNS with automatic SAN/SNI `edge.bootstrap.test`.
    let (mut tcp_cli, rep_tcp) = socks5_connect(proxy_addr, &domain_wire("tcp.remote.test"), 8443);
    assert_eq!(rep_tcp, 0);
    tcp_cli.write_all(b"hello-bootstrap").unwrap();
    tcp_cli.shutdown(Shutdown::Write).unwrap();
    let mut tcp_out = Vec::new();
    tcp_cli.read_to_end(&mut tcp_out).unwrap();
    assert_eq!(tcp_out, b"TRJ-TCP:hello-bootstrap");
    assert!(dns_queries.load(Ordering::Relaxed) >= 1);

    // 2. UDP over Trojan via SOCKS5 UDP ASSOCIATE.
    let mut s5_ctrl = TcpStream::connect_timeout(&proxy_addr, WAIT).unwrap();
    s5_ctrl.set_read_timeout(Some(WAIT)).unwrap();
    s5_ctrl.set_write_timeout(Some(WAIT)).unwrap();
    s5_ctrl.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    s5_ctrl.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);
    s5_ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut assoc = [0u8; 10];
    s5_ctrl.read_exact(&mut assoc).unwrap();
    assert_eq!(&assoc[..4], &[5, 0, 0, 1]);
    let relay_port = u16::from_be_bytes([assoc[8], assoc[9]]);
    let relay_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

    let udp_cli = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_cli.set_read_timeout(Some(WAIT)).unwrap();
    udp_cli.set_write_timeout(Some(WAIT)).unwrap();
    let dom = b"udp.remote.test";
    let mut dgram = vec![0, 0, 0, 3, dom.len() as u8];
    dgram.extend_from_slice(dom);
    dgram.extend_from_slice(&5353u16.to_be_bytes());
    let hdr_len = dgram.len();
    dgram.extend_from_slice(b"dgram-bootstrap");
    udp_cli.send_to(&dgram, relay_addr).unwrap();
    let mut rbuf = [0u8; 256];
    let (rn, _) = udp_cli.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[hdr_len..rn], b"TRJ-UDP:dgram-bootstrap");
    drop(s5_ctrl);

    // 3. `DIRECT` self-listener loop to `proxy_addr` is rejected with `Reply::NotAllowed` (2).
    let (mut loop_cli, rep_loop) =
        socks5_connect(proxy_addr, &[1, 127, 0, 0, 1], proxy_addr.port());
    assert_eq!(rep_loop, 2);
    assert_eq!(loop_cli.read(&mut [0u8; 1]).unwrap(), 0);

    let _ = stop_tx.send(());
    bg_thread.join().unwrap();
    daemon.stop();
}

#[test]
fn proxy_serve_routes_subscription_ruleset_geosite_and_geoip_end_to_end() {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record, RecordType},
        serialize::binary::{BinDecodable, BinDecoder},
    };

    let temp_dir = tempfile::tempdir().unwrap();
    let rules_dir = temp_dir.path().join("rules");
    fs::create_dir(&rules_dir).unwrap();
    fs::write(rules_dir.join("ads.yaml"), "payload:\n  - '+.ad.test'\n").unwrap();
    let geoip_path = temp_dir.path().join("geoip.json");
    // Map `lan` to RFC1918 and `cn` to 127.0.0.1/32 so both `GEOIP,LAN` and `GEOIP,CN`
    // can be exercised deterministically inside `--sandbox-loopback` without public I/O.
    fs::write(
        &geoip_path,
        r#"{"lan": ["10.0.0.0/8", "192.168.0.0/16"], "cn": ["127.0.0.1/32"]}"#,
    )
    .unwrap();
    let geosite_path = temp_dir.path().join("geosite.json");
    fs::write(&geosite_path, r#"{"ai": ["openai.test"]}"#).unwrap();

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let dns_std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    dns_std.set_nonblocking(true).unwrap();
    let dns_port = dns_std.local_addr().unwrap().port();

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let dns_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let dns_sock = tokio::net::UdpSocket::from_std(dns_std).unwrap();
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    recv = dns_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = recv else { break };
                        let mut dec = BinDecoder::new(&buf[..n]);
                        let req = Message::read(&mut dec).unwrap();
                        let q = req.queries()[0].clone();
                        let mut resp = Message::new();
                        resp.set_id(req.id())
                            .set_message_type(MessageType::Response)
                            .set_recursion_desired(true)
                            .set_recursion_available(true)
                            .add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            let name = q.name().to_ascii();
                            let answer_ip = if name.eq_ignore_ascii_case("portal.cn.test.") {
                                Some(Ipv4Addr::LOCALHOST)
                            } else if name.eq_ignore_ascii_case("global.example.test.") {
                                Some(Ipv4Addr::new(198, 51, 100, 42))
                            } else {
                                None
                            };
                            if let Some(ip) = answer_ip {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    120,
                                    RData::A(A(ip)),
                                ));
                            }
                        }
                        let wire = resp.to_vec().unwrap();
                        dns_sock.send_to(&wire, peer).await.unwrap();
                    }
                }
            }
        });
    });

    let cfg = profile(
        "s23-subscription",
        &format!(
            "\
mixed-port: 0
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:{dns_port}']
  direct-nameserver: ['127.0.0.1:{dns_port}']
proxies:
  - name: Proxy
    type: socks5
    server: 127.0.0.1
    port: {}
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml
    path: ./ads.yaml
    url: https://example.invalid/ads.yaml
rules:
  - RULE-SET,ads,REJECT
  - GEOSITE,ai,Proxy
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
",
            upstream_addr.port()
        ),
    );

    let (mut daemon, proxy_addr) = spawn_proxy(
        &cfg,
        &[
            "--enable-dns",
            "--rule-set-dir",
            rules_dir.to_str().unwrap(),
            "--geoip",
            geoip_path.to_str().unwrap(),
            "--geosite",
            geosite_path.to_str().unwrap(),
        ],
    );

    // 1. `RULE-SET,ads,REJECT` blocks `banner.ad.test` immediately.
    {
        let (mut cli, rep) = socks5_connect(
            proxy_addr,
            &domain_wire("banner.ad.test"),
            target_addr.port(),
        );
        assert_eq!(rep, 2);
        assert_eq!(cli.read(&mut [0u8; 1]).unwrap(), 0);
    }

    let forward_socks5_once = |expected_host: &[u8]| {
        let (mut inbound, _) = accept_until(&upstream_listener).unwrap();
        let mut greet = [0u8; 3];
        inbound.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [5, 1, 0]);
        inbound.write_all(&[5, 0]).unwrap();

        let mut req_hdr = [0u8; 5];
        inbound.read_exact(&mut req_hdr).unwrap();
        assert_eq!(&req_hdr[..4], &[5, 1, 0, 3]);
        let mut host = vec![0u8; usize::from(req_hdr[4])];
        inbound.read_exact(&mut host).unwrap();
        assert_eq!(host, expected_host);
        let mut port_buf = [0u8; 2];
        inbound.read_exact(&mut port_buf).unwrap();
        assert_eq!(u16::from_be_bytes(port_buf), target_addr.port());

        let mut outbound = TcpStream::connect_timeout(&target_addr, WAIT).unwrap();
        outbound.set_read_timeout(Some(WAIT)).unwrap();
        outbound.set_write_timeout(Some(WAIT)).unwrap();
        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        let bound_port = outbound.local_addr().unwrap().port().to_be_bytes();
        reply[8..10].copy_from_slice(&bound_port);
        inbound.write_all(&reply).unwrap();

        let mut in_r = inbound.try_clone().unwrap();
        let mut out_w = outbound.try_clone().unwrap();
        let c2s = thread::spawn(move || {
            io::copy(&mut in_r, &mut out_w).unwrap();
            let _ = out_w.shutdown(Shutdown::Write);
        });
        io::copy(&mut outbound, &mut inbound).unwrap();
        let _ = inbound.shutdown(Shutdown::Write);
        c2s.join().unwrap();
    };

    // 2. `GEOSITE,ai,Proxy` forwards `api.openai.test` via `Proxy` upstream without DNS lookup.
    thread::scope(|scope| {
        let up = scope.spawn(|| forward_socks5_once(b"api.openai.test"));
        let tgt = scope.spawn(|| {
            let (mut conn, _) = accept_until(&target_listener).unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"geosite-ai");
            conn.write_all(b"ai-ok").unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
        });
        let (mut cli, rep) = socks5_connect(
            proxy_addr,
            &domain_wire("api.openai.test"),
            target_addr.port(),
        );
        assert_eq!(rep, 0);
        cli.write_all(b"geosite-ai").unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut out = Vec::new();
        cli.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ai-ok");
        up.join().unwrap();
        tgt.join().unwrap();
    });

    // 3. `GEOIP,LAN,DIRECT,no-resolve` intercepts `192.168.1.9` as `DIRECT` (sandbox-denied, never sent to `Proxy`).
    {
        let (_, rep) = socks5_connect(proxy_addr, &[1, 192, 168, 1, 9], target_addr.port());
        assert_eq!(rep, 2);
    }

    // 4. `GEOIP,CN,DIRECT` resolves `portal.cn.test` -> `127.0.0.1` via DNS and routes `DIRECT` to `target_listener`.
    thread::scope(|scope| {
        let tgt = scope.spawn(|| {
            let (mut conn, peer) = accept_until(&target_listener).unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"geoip-cn-direct");
            conn.write_all(b"cn-direct-ok").unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
            peer
        });
        let (mut cli, rep) = socks5_connect(
            proxy_addr,
            &domain_wire("portal.cn.test"),
            target_addr.port(),
        );
        assert_eq!(rep, 0);
        cli.write_all(b"geoip-cn-direct").unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut out = Vec::new();
        cli.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"cn-direct-ok");
        assert!(tgt.join().unwrap().ip().is_loopback());
    });

    // 5. `MATCH,Proxy` resolves `global.example.test` -> `198.51.100.42` (non-CN) and routes via `Proxy`.
    thread::scope(|scope| {
        let up = scope.spawn(|| forward_socks5_once(b"global.example.test"));
        let tgt = scope.spawn(|| {
            let (mut conn, _) = accept_until(&target_listener).unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"match-proxy");
            conn.write_all(b"match-ok").unwrap();
            conn.shutdown(Shutdown::Write).unwrap();
        });
        let (mut cli, rep) = socks5_connect(
            proxy_addr,
            &domain_wire("global.example.test"),
            target_addr.port(),
        );
        assert_eq!(rep, 0);
        cli.write_all(b"match-proxy").unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut out = Vec::new();
        cli.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"match-ok");
        up.join().unwrap();
        tgt.join().unwrap();
    });

    let _ = stop_tx.send(());
    dns_thread.join().unwrap();
    daemon.stop();
}
