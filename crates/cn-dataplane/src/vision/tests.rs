use super::{RecordIo, CONTINUE, DIRECT, END};
use crate::cli_test_support::CliProxy;
use cn_dns::test_pki::issue_localhost_chain;
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const ID: &str = "e64900e6-607a-43da-8a78-860ae600ea90";
const NAME: &str = "vision.peer.test";
const ADDRESS: &[u8] = b"\x03\x09echo.test\x01\xbb";
const CLIENT_HELLO: &[u8] = b"\x16\x03\x01\x00\x04\x01\x00\x00\x00";
const CLIENT_APP: &[u8] = b"\x17\x03\x03\x00\x11abcdefghijklmnopq";
const CLIENT_RAW: &[u8] = b"\x17\x03\x03\x00\x11bcdefghijklmnopqr";
const SERVER_APP: &[u8] = b"\x17\x03\x03\x00\x11cdefghijklmnopqrs";
const SERVER_RAW: &[u8] = b"\x17\x03\x03\x00\x11defghijklmnopqrst";

fn server_hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([9; 32]);
    body.extend_from_slice(b"\x00\x13\x01\x00\x00\x06\x00\x2b\x00\x02\x03\x04");
    let mut handshake = vec![2, 0, 0, body.len() as u8];
    handshake.extend(body);
    let mut record = vec![22, 3, 3, 0, handshake.len() as u8];
    record.extend(handshake);
    record
}

fn profile(port: u16) -> String {
    format!(
        "proxies:
  - name: edge
    type: vless
    server: 127.0.0.1
    port: {port}
    uuid: {ID}
    tls: true
    servername: {NAME}
    flow: xtls-rprx-vision
    udp: false
rules: ['MATCH,edge']
"
    )
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> (u8, Vec<u8>) {
    let command = reader.read_u8().await.unwrap();
    let size = usize::from(reader.read_u16().await.unwrap());
    let padding = usize::from(reader.read_u16().await.unwrap());
    let mut payload = vec![0; size + padding];
    reader.read_exact(&mut payload).await.unwrap();
    payload.truncate(size);
    (command, payload)
}

fn peer_frame(out: &mut Vec<u8>, command: u8, data: &[u8]) {
    out.push(command);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&7u16.to_be_bytes());
    out.extend_from_slice(data);
    out.extend([0; 7]);
}

async fn cli_peer(direct: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chain = issue_localhost_chain(NAME, [108; 32], [109; 32]);
    let cli = CliProxy::start(
        &profile(listener.local_addr().unwrap().port()),
        Some(&chain.ca_der),
    )
    .await;
    let transport = async {
        let (socket, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(chain.server_config())
            .accept(RecordIo::new(Box::new(socket)))
            .await
            .unwrap()
    };
    let id = *uuid::Uuid::parse_str(ID).unwrap().as_bytes();
    cli_vision_tcp(&cli, id, direct, transport).await;
}

pub(crate) async fn cli_vision_tcp(
    cli: &CliProxy,
    id: [u8; 16],
    direct: bool,
    transport: impl std::future::Future<Output = tokio_rustls::server::TlsStream<RecordIo>>,
) {
    let peer = async {
        let mut tls = transport.await;
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );

        let mut header = vec![0];
        header.extend_from_slice(&id);
        header.extend_from_slice(b"\x12\x0a\x10xtls-rprx-vision\x01\x01\xbb\x02\x09echo.test");
        let mut received = vec![0; header.len()];
        tls.read_exact(&mut received).await.unwrap();
        assert_eq!(received, header);
        let mut uuid = [0; 16];
        tls.read_exact(&mut uuid).await.unwrap();
        assert_eq!(uuid, id);
        assert_eq!(read_frame(&mut tls).await, (CONTINUE, Vec::new()));

        let mut reply = vec![0, 0];
        reply.extend_from_slice(&id);
        if direct {
            assert_eq!(
                read_frame(&mut tls).await,
                (CONTINUE, CLIENT_HELLO.to_vec())
            );
            let hello = server_hello();
            peer_frame(&mut reply, CONTINUE, &hello[..6]);
            peer_frame(&mut reply, CONTINUE, &hello[6..]);
            peer_frame(&mut reply, DIRECT, SERVER_APP);
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
            tls.get_mut()
                .0
                .raw_mut()
                .write_all(SERVER_RAW)
                .await
                .unwrap();

            assert_eq!(read_frame(&mut tls).await, (DIRECT, CLIENT_APP.to_vec()));
            let mut raw = [0; CLIENT_RAW.len()];
            tls.get_mut()
                .0
                .raw_mut()
                .read_exact(&mut raw)
                .await
                .unwrap();
            assert_eq!(raw, CLIENT_RAW);
            tls.get_mut().0.raw_mut().shutdown().await.unwrap();
        } else {
            assert_eq!(read_frame(&mut tls).await, (END, b"plain input".to_vec()));
            peer_frame(&mut reply, CONTINUE, b"plain ");
            peer_frame(&mut reply, END, b"reply");
            reply.extend_from_slice(b" over TLS");
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
            let mut tail = [0; 4];
            tls.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"tail");
            tls.shutdown().await.unwrap();
        }
    };
    let client = async {
        let (mut socket, _) = cli.request(1, ADDRESS).await;
        if direct {
            socket.write_all(CLIENT_HELLO).await.unwrap();
            let mut expected = server_hello();
            expected.extend_from_slice(SERVER_APP);
            expected.extend_from_slice(SERVER_RAW);
            let mut received = vec![0; expected.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            socket
                .write_all(&[CLIENT_APP, CLIENT_RAW].concat())
                .await
                .unwrap();
        } else {
            socket.write_all(b"plain input").await.unwrap();
            let mut received = [0; 20];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"plain reply over TLS");
            socket.write_all(b"tail").await.unwrap();
        }
        let mut eof = [0; 1];
        assert_eq!(socket.read(&mut eof).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(12), async {
        tokio::join!(peer, client)
    })
    .await
    .expect("Vision CLI peer deadline");
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_vless_vision_tls_and_direct() {
    cli_peer(false).await;
    cli_peer(true).await;
}

#[test]
fn recognizes_fragmented_server_hello_plus_application_record() {
    let mut probe = super::ServerTls::default();
    for byte in server_hello() {
        probe.observe(&[byte]);
    }
    assert!(probe.tls13());
    assert!(!probe.can_read_raw());
    for byte in SERVER_APP {
        probe.observe(&[*byte]);
    }
    assert!(probe.can_read_raw());
    let mut probe = super::ServerTls::default();
    probe.observe(b"plaintext");
    probe.observe(SERVER_APP);
    assert!(!probe.can_read_raw());
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_vless_vision_xudp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chain = issue_localhost_chain(NAME, [108; 32], [109; 32]);
    let yaml = profile(listener.local_addr().unwrap().port()).replace("udp: false", "udp: true");
    let cli = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
    let transport = async {
        let (socket, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(chain.server_config())
            .accept(socket)
            .await
            .unwrap()
    };
    let id = *uuid::Uuid::parse_str(ID).unwrap().as_bytes();
    cli_vision_xudp(&cli, &listener, id, transport).await;
}

pub(crate) async fn cli_vision_xudp<T: AsyncRead + AsyncWrite + Unpin>(
    cli: &CliProxy,
    listener: &TcpListener,
    id: [u8; 16],
    transport: impl std::future::Future<Output = tokio_rustls::server::TlsStream<T>>,
) {
    timeout(Duration::from_secs(12), async {
        let peer = async {
            let mut tls = transport.await;
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            let mut expected = vec![0];
            expected.extend_from_slice(&id);
            expected.extend_from_slice(b"\x12\x0a\x10xtls-rprx-vision\x03");
            let mut received = vec![0; expected.len()];
            tls.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            let mut uuid = [0; 16];
            tls.read_exact(&mut uuid).await.unwrap();
            assert_eq!(uuid, id);
            assert_eq!(read_frame(&mut tls).await, (CONTINUE, Vec::new()));

            const NEW: &[u8] = b"\0\x12\0\0\x01\x01\x02\0\x35\x02\x09echo.test\0\x05first";
            assert_eq!(read_frame(&mut tls).await, (END, NEW.to_vec()));
            let mut reply = vec![0, 0];
            reply.extend_from_slice(&id);
            peer_frame(&mut reply, CONTINUE, b"\0\x04\0");
            peer_frame(&mut reply, END, b"\0\x02\x01\0\x03one");
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
        };
        let client = async {
            let (_control, relay) = cli.request(3, &[1, 0, 0, 0, 0, 0, 0]).await;
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(relay).await.unwrap();
            let mut reply = [0; 64];
            let send = b"\0\0\0\x03\x09echo.test\0\x35first";
            assert_eq!(socket.send(send).await.unwrap(), send.len());
            let n = socket.recv(&mut reply).await.unwrap();
            assert_eq!(&reply[..n], b"\0\0\0\x03\x09echo.test\0\x35one");
            let denied = b"\0\0\0\x03\x09echo.test\x01\xbbblocked";
            assert_eq!(socket.send(denied).await.unwrap(), denied.len());
            tokio::select! {
                result = socket.recv(&mut reply) => panic!("unexpected UDP/443 reply: {result:?}"),
                result = listener.accept() => panic!("UDP/443 dialed the relay: {result:?}"),
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("Vision XUDP CLI peer deadline");
}
