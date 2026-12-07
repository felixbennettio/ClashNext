use std::{
    fs,
    io::{self, BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(5);
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Profile(PathBuf);
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn socket() -> UdpSocket {
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}
fn upstream_pair() -> io::Result<(UdpSocket, TcpListener)> {
    const WSAEACCES: i32 = 10013;
    let mut retries = 7;
    loop {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => {
                udp.set_read_timeout(Some(WAIT))?;
                return Ok((udp, tcp));
            }
            Err(err)
                if retries > 0
                    && (err.kind() == io::ErrorKind::AddrInUse
                        || (cfg!(windows) && err.raw_os_error() == Some(WSAEACCES))) =>
            {
                retries -= 1;
            }
            Err(err) => return Err(err),
        }
    }
}
fn profile(name: &str, text: &str) -> Profile {
    let p = std::env::temp_dir().join(format!("clashnext-dns-{}-{name}.yaml", std::process::id()));
    fs::write(&p, text).unwrap();
    Profile(p)
}
fn query(name: &str, kind: u8) -> Vec<u8> {
    let mut b = vec![0x42, 0x19, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        b.push(l.len() as u8);
        b.extend_from_slice(l.as_bytes());
    }
    b.extend([0, 0, kind, 0, 1]);
    b
}

#[test]
fn profile_controls_listener_synthesis_and_three_upstreams() {
    let (up, upstream_tcp) = upstream_pair().unwrap();
    let domestic = socket();
    let magic = socket();
    let cfg=profile("routes", &format!("dns:\n  enable: true\n  listen: 127.0.0.1:0\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.19.7.0/24\n  fake-ip-filter: ['+.bypass.test']\n  nameserver: ['udp://{}']\n  direct-nameserver: ['{}']\n  x-clashnext-domestic-suffixes: [lan]\n  x-clashnext-magic-domain: mesh.test\n  x-clashnext-magic-nameserver: '{}'\n",up.local_addr().unwrap(),domestic.local_addr().unwrap(),magic.local_addr().unwrap()));
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["dns", "serve", "--profile"])
            .arg(&cfg.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = server.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready = rx
        .recv_timeout(WAIT)
        .unwrap()
        .expect("server exited before binding")
        .unwrap();
    let info: serde_json::Value = serde_json::from_str(&ready).unwrap();
    let addr: SocketAddr = info["listening"].as_str().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    let client = socket();
    client.connect(addr).unwrap();
    let mut buf = [0; 512];
    client.send(&query("public.test", 1)).unwrap();
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..2], &[0x42, 0x19]);
    assert_eq!(&buf[6..8], &[0, 1]);
    assert_eq!(&buf[n - 4..n], &[198, 19, 7, 1]);
    let lookup = Command::new(env!("CARGO_BIN_EXE_cn"))
        .args(["dns", "query", "public.test", "--resolver"])
        .arg(addr.to_string())
        .output()
        .unwrap();
    assert!(
        lookup.status.success(),
        "{}",
        String::from_utf8_lossy(&lookup.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&lookup.stdout).unwrap();
    assert_eq!(answer["resolver"], addr.to_string());
    assert_eq!(answer["address"], "198.19.7.1");
    client.send(&query("public.test", 28)).unwrap();
    client.recv(&mut buf).unwrap();
    assert_eq!(&buf[6..8], &[0, 0]);
    for (name, resolver) in [
        ("host.mesh.test", &magic),
        ("printer.lan", &domestic),
        ("a.bypass.test", &up),
    ] {
        let q = query(name, 1);
        client.send(&q).unwrap();
        let (n, from) = resolver
            .recv_from(&mut buf)
            .expect("query did not reach configured resolver");
        assert_eq!(&buf[..n], q.as_slice());
        let mut reply = q;
        reply[2] = 0x81;
        reply[3] = 0x83;
        resolver.send_to(&reply, from).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], reply.as_slice());
    }

    // A private DNS response does not have to fit the classic 512-byte UDP limit.
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let q = query("large.bypass.test", 16);
    let mut full = q.clone();
    full[2] = 0x81;
    full[3] = 0x80;
    full[7] = 1;
    full.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 2, 0]);
    for _ in 0..2 {
        full.push(255);
        full.extend([b'x'; 255]);
    }
    let upstream = thread::scope(|scope| {
        let backend = scope.spawn(|| {
            upstream_tcp.set_nonblocking(true).unwrap();
            for _ in 0..2 {
                let (n, from) = up.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], q.as_slice());
                let mut cut = q.clone();
                cut[2] = 0x83;
                cut[7] = 1;
                up.send_to(&cut, from).unwrap();
                let until = std::time::Instant::now() + WAIT;
                let mut stream = loop {
                    match upstream_tcp.accept() {
                        Ok((s, _)) => break s,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < until =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("upstream TCP accept: {e}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(WAIT)).unwrap();
                let mut prefix = [0; 2];
                stream.read_exact(&mut prefix).unwrap();
                let mut input = vec![0; u16::from_be_bytes(prefix) as usize];
                stream.read_exact(&mut input).unwrap();
                assert_eq!(input, q);
                stream
                    .write_all(&(full.len() as u16).to_be_bytes())
                    .unwrap();
                stream.write_all(&full).unwrap();
            }
        });
        client.send(&q).unwrap();
        let mut small = [0; 513];
        let n = client.recv(&mut small).unwrap();
        assert!(n <= 512 && n >= 12);
        assert_eq!(&small[..2], &q[..2]);
        assert_ne!(small[2] & 2, 0);
        let mut tcp = TcpStream::connect_timeout(&addr, WAIT).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        tcp.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        tcp.write_all(&q).unwrap();
        let mut prefix = [0; 2];
        tcp.read_exact(&mut prefix).unwrap();
        let mut answer = vec![0; u16::from_be_bytes(prefix) as usize];
        tcp.read_exact(&mut answer).unwrap();
        backend.join().unwrap();
        answer
    });
    assert_eq!(upstream, full);
}
#[test]
fn invalid_listeners_and_encrypted_transports_fail_before_readiness() {
    for (listen, up, why) in [
        ("0.0.0.0:1053", "127.0.0.1:53", "loopback"),
        (
            "127.0.0.1:1053",
            "https://private.example/query",
            "numeric UDP",
        ),
        ("127.0.0.1:1053", "127.0.0.1:1053", "points to listener"),
    ] {
        let cfg=profile("invalid", &format!("dns:\n  listen: '{listen}'\n  nameserver: ['{up}']\n  direct-nameserver: ['127.0.0.1:53']\n"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["dns", "serve", "--profile"])
            .arg(&cfg.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().unwrap();
                panic!(
                    "cn dns serve did not reject listen={listen}, nameserver={up} before timeout"
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(why));
    }
}

#[test]
fn dot_tls_upstream_serves_encrypted_queries_in_cli_process() {
    use cn_dns::test_pki::issue_localhost_chain;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record},
        serialize::binary::{BinDecodable, BinDecoder},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("dot.cli.test", [31u8; 32], [41u8; 32]);
    let ca_file = std::env::temp_dir().join(format!("clashnext-dot-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    struct CaGuard(PathBuf);
    impl Drop for CaGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _ca_guard = CaGuard(ca_file.clone());

    let domestic = socket();
    domestic.set_nonblocking(true).unwrap();
    let dot_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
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
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(req.recursion_desired())
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(198, 51, 100, 88))),
                ));
            let bytes = resp.to_vec().unwrap();
            tls.write_u16(bytes.len() as u16).await.unwrap();
            tls.write_all(&bytes).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        });
    });

    let cfg = profile(
        "dot",
        &format!(
            "dns:\n  enable: true\n  listen: 127.0.0.1:0\n  enhanced-mode: redir-host\n  nameserver: ['tls://{dot_addr}#dot.cli.test']\n  direct-nameserver: ['{}']\n",
            domestic.local_addr().unwrap()
        ),
    );
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["dns", "serve", "--profile"])
            .arg(&cfg.0)
            .arg("--tls-ca-cert")
            .arg(&ca_file)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = server.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let info: serde_json::Value = serde_json::from_str(&ready).unwrap();
    let addr: SocketAddr = info["listening"].as_str().unwrap().parse().unwrap();

    let client = socket();
    client.connect(addr).unwrap();
    let q = query("encrypted.example.org", 1);
    client.send(&q).unwrap();
    let mut buf = [0u8; 512];
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[198, 51, 100, 88]);
    assert_eq!(
        domestic.recv(&mut [0u8; 16]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    dot_thread.join().unwrap();
}

#[test]
fn doh_https_upstream_serves_encrypted_queries_in_cli_process() {
    use cn_dns::test_pki::issue_localhost_chain;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record},
        serialize::binary::{BinDecodable, BinDecoder},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let chain = issue_localhost_chain("doh.cli.test", [53u8; 32], [63u8; 32]);
    let ca_file = std::env::temp_dir().join(format!("clashnext-doh-ca-{}.der", std::process::id()));
    fs::write(&ca_file, &chain.ca_der).unwrap();
    struct CaGuard(PathBuf);
    impl Drop for CaGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _ca_guard = CaGuard(ca_file.clone());

    let domestic = socket();
    domestic.set_nonblocking(true).unwrap();
    let doh_std = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    doh_std.set_nonblocking(true).unwrap();
    let doh_addr = doh_std.local_addr().unwrap();
    let server_cfg = chain.server_config();

    let doh_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(doh_std).unwrap();
            let acceptor = TlsAcceptor::from(server_cfg);
            let (tcp, _) = tokio::time::timeout(WAIT, listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 512];
            let head_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = tls.read(&mut chunk).await.unwrap();
                raw.extend_from_slice(&chunk[..n]);
            };
            let head = std::str::from_utf8(&raw[..head_end]).unwrap();
            assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
            let clen: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut qbuf = raw[head_end..].to_vec();
            while qbuf.len() < clen {
                let n = tls.read(&mut chunk).await.unwrap();
                qbuf.extend_from_slice(&chunk[..n]);
            }
            let mut dec = BinDecoder::new(&qbuf[..clen]);
            let req = Message::read(&mut dec).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(req.recursion_desired())
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(198, 51, 100, 99))),
                ));
            let bytes = resp.to_vec().unwrap();
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            tls.write_all(http_resp.as_bytes()).await.unwrap();
            tls.write_all(&bytes).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        });
    });

    let cfg = profile(
        "doh",
        &format!(
            "dns:\n  enable: true\n  listen: 127.0.0.1:0\n  enhanced-mode: redir-host\n  nameserver: ['https://{doh_addr}/dns-query#doh.cli.test']\n  direct-nameserver: ['{}']\n",
            domestic.local_addr().unwrap()
        ),
    );
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_cn"))
            .args(["dns", "serve", "--profile"])
            .arg(&cfg.0)
            .arg("--tls-ca-cert")
            .arg(&ca_file)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = server.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(BufReader::new(stdout).lines().next());
    });
    let ready = rx.recv_timeout(WAIT).unwrap().unwrap().unwrap();
    let info: serde_json::Value = serde_json::from_str(&ready).unwrap();
    let addr: SocketAddr = info["listening"].as_str().unwrap().parse().unwrap();

    let client = socket();
    client.connect(addr).unwrap();
    let q = query("doh.example.org", 1);
    client.send(&q).unwrap();
    let mut buf = [0u8; 512];
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[198, 51, 100, 99]);
    assert_eq!(
        domestic.recv(&mut [0u8; 16]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    doh_thread.join().unwrap();
}
