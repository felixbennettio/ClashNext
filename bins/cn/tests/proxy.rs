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
    let path =
        std::env::temp_dir().join(format!("clashnext-proxy-{}-{name}.yaml", std::process::id()));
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
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cn"));
    cmd.args(["proxy", "--profile"])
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
        .expect("timed out waiting for cn proxy readiness")
        .expect("cn proxy exited before binding")
        .unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap();
    let addr: SocketAddr = ready["listening"].as_str().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    (server, addr)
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

    // 1. Verify `cn why` route explanations match the exact targets exercised below.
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
                "why",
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
            "cn why failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(), expected);
    }

    let (mut proxy_proc, proxy_addr) = spawn_proxy(&cfg, &[]);

    // 2. Client -> cn proxy -> authenticated SOCKS5 upstream -> controlled target server.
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

        let (mut client, rep) =
            socks5_connect(proxy_addr, &domain_wire("api.service.test"), target_addr.port());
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

    // 3. Verify loopback `DIRECT` control route also matches `cn why` on the same daemon.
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

        let (mut client, rep) =
            socks5_connect(proxy_addr, &[1, 127, 0, 0, 1], target_addr.port());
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

    let closed_up = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_port = closed_up.local_addr().unwrap().port();
    drop(closed_up);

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
        let (mut c_ext, rep_ext) =
            socks5_connect(proxy_addr, &[1, 198, 51, 100, 7], trap_port);
        assert_eq!(rep_ext, 2);
        assert_eq!(c_ext.read(&mut [0u8; 1]).unwrap(), 0);

        // Offline upstream targeting reachable 127.0.0.1:trap_port -> ConnectionRefused (5), never direct!
        let (mut c_off, rep_off) =
            socks5_connect(proxy_addr, &[1, 127, 0, 0, 1], trap_port);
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
            "hostname-upstream",
            "proxies:\n  - {name: edge, type: socks5, server: proxy.example.org, port: 1080}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "numeric IP",
        ),
        (
            "unsupported-proto",
            "proxies:\n  - {name: edge, type: http, server: 127.0.0.1, port: 8080}\nrules:\n  - MATCH,edge\n",
            vec!["--listen", "127.0.0.1:0"],
            "not supported",
        ),
        (
            "unsupported-group",
            "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: LB, type: load-balance, proxies: [edge]}\nrules:\n  - MATCH,LB\n",
            vec!["--listen", "127.0.0.1:0"],
            "proxy group type is not supported",
        ),
    ];

    for (name, yaml, extra, expected_reason) in cases {
        let cfg = profile(name, yaml);
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["proxy", "--profile"])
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
                panic!("cn proxy did not reject invalid case `{name}` before timeout");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success(), "case `{name}` unexpectedly succeeded");
        assert!(out.stdout.is_empty(), "case `{name}` wrote readiness output");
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
    cmd.args(["proxy", "--profile"])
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
    fs::write(&cfg.0, "mode: global\nrules: ['MATCH,DIRECT']\n").unwrap();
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
