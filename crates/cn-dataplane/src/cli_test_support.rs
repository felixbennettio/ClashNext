use std::{
    fs,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::oneshot,
};

pub(super) struct CliProxy {
    child: Option<Child>,
    directory: PathBuf,
    address: SocketAddr,
}

impl Drop for CliProxy {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl CliProxy {
    pub(super) async fn start(yaml: &str, ca_der: Option<&[u8]>) -> Self {
        Self::start_with_format(yaml, "clash", ca_der).await
    }

    pub(super) async fn start_with_format(
        config: &str,
        format: &str,
        ca_der: Option<&[u8]>,
    ) -> Self {
        let executable = std::env::var_os("CLASHNEXT_TEST_CN").expect("path to built cn CLI");
        let directory =
            std::env::temp_dir().join(format!("clashnext-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let mut proxy = Self {
            child: None,
            directory,
            address: (Ipv4Addr::LOCALHOST, 0).into(),
        };
        let profile = proxy.directory.join("profile.conf");
        fs::write(&profile, config).unwrap();
        let mut command = Command::new(executable);
        command
            .args(["proxy", "serve", "--listen", "127.0.0.1:0", "--profile"])
            .arg(profile)
            .args(["--format", format, "--sandbox-loopback"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(der) = ca_der {
            let path = proxy.directory.join("test-ca.der");
            fs::write(&path, der).unwrap();
            command.arg("--tls-ca-cert").arg(path);
        }
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        proxy.child = Some(child);
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(BufReader::new(stdout).lines().next());
        });
        let line = rx
            .await
            .unwrap()
            .expect("cn proxy serve exited before readiness")
            .unwrap();
        let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
        proxy.address = ready["listening"].as_str().unwrap().parse().unwrap();
        assert!(proxy.address.ip().is_loopback());
        proxy
    }

    pub(super) async fn request(&self, command: u8, address: &[u8]) -> (TcpStream, SocketAddr) {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        stream.write_all(&[5, command, 0]).await.unwrap();
        stream.write_all(address).await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..3], &[5, 0, 0]);
        let bound = match reply[3] {
            1 => {
                let mut addr = [0; 4];
                stream.read_exact(&mut addr).await.unwrap();
                (Ipv4Addr::from(addr), stream.read_u16().await.unwrap()).into()
            }
            4 => {
                let mut addr = [0; 16];
                stream.read_exact(&mut addr).await.unwrap();
                (Ipv6Addr::from(addr), stream.read_u16().await.unwrap()).into()
            }
            kind => panic!("unexpected SOCKS5 reply address type {kind}"),
        };
        (stream, bound)
    }

    pub(super) async fn check_tcp(&self, domain: &str, port: u16) {
        let (mut stream, _) = self.request(1, &target(domain, port)).await;
        stream.write_all(b"tcp ping").await.unwrap();
        let mut reply = [0; 8];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tcp pong");
    }

    pub(super) async fn check_udp(&self, domain: &str, port: u16) {
        let (_control, relay) = self.request(3, &[1, 0, 0, 0, 0, 0, 0]).await;
        assert!(relay.ip().is_loopback());
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        socket.connect(relay).await.unwrap();
        let mut frame = vec![0, 0, 0];
        frame.extend_from_slice(&target(domain, port));
        let header_len = frame.len();
        frame.extend_from_slice(b"udp ping");
        assert_eq!(socket.send(&frame).await.unwrap(), frame.len());
        let mut reply = [0; 512];
        let n = socket.recv(&mut reply).await.unwrap();
        assert_eq!(&reply[..header_len], &frame[..header_len]);
        assert_eq!(&reply[header_len..n], b"udp pong");
    }
}

fn target(domain: &str, port: u16) -> Vec<u8> {
    let mut wire = vec![3, u8::try_from(domain.len()).unwrap()];
    wire.extend_from_slice(domain.as_bytes());
    wire.extend_from_slice(&port.to_be_bytes());
    wire
}
