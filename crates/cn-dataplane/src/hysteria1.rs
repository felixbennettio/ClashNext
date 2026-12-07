//! Hysteria 1 TCP on the protocol v3 QUIC control and request streams.

use crate::hysteria_cc::{BrutalConfig, PacedSocket};
mod quic;
mod udp;
pub(crate) use udp::Hysteria1Udp;

use crate::{
    bootstrap::SocketProtector,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{bind_udp_matching, parse_node_endpoint, BoxStream, UpstreamEndpoint},
    quic_obfs::{self, PacketMask},
    telemetry::FailureKind,
    Reply,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cn_ir::model::{OutboundNode, OutboundSettings};
use quinn::{crypto::rustls::QuicClientConfig, Connection, Endpoint, RecvStream, SendStream};
use rustls::{pki_types::ServerName, RootCertStore};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{Mutex, Semaphore},
    time::timeout,
};
use zeroize::Zeroizing;

const PROTOCOL_VERSION: u8 = 3;
const DEFAULT_ALPN: &str = "hysteria";
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_AUTH: usize = 4096;

#[derive(Clone)]
pub(crate) struct Hysteria1Upstream {
    endpoint: UpstreamEndpoint,
    server_name: String,
    config: quinn::ClientConfig,
    hello: Arc<Zeroizing<Vec<u8>>>,
    session: Arc<Mutex<Option<Arc<Session>>>>,
    udp_enabled: bool,
    udp_slots: Arc<Semaphore>,
    packet_mask: Option<PacketMask>,
    upload_bps: u64,
    hopping: Option<quic_obfs::PortHopping>,
}

struct Session {
    connection: Connection,
    _endpoint: Endpoint,
}

impl Hysteria1Upstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let err =
            |field, reason| ConfigError::new(format!("proxies[{}].{field}", node.name), reason);
        let OutboundSettings::Hysteria {
            auth_str,
            auth_base64,
            obfs,
            up_mbps,
            down_mbps,
            port_hopping,
            hop_interval_secs,
        } = &node.settings
        else {
            return Err(err("type", "expected Hysteria 1 settings"));
        };
        if node.dialer_proxy.is_some() {
            return Err(err("dialer-proxy", "Hysteria 1 requires direct QUIC"));
        }
        let packet_mask = match obfs.as_deref() {
            None | Some("") => None,
            Some(key) if key.len() <= MAX_AUTH => Some(PacketMask::XPlus(Arc::new(
                Zeroizing::new(key.as_bytes().to_vec()),
            ))),
            Some(_) => return Err(err("obfs", "Hysteria 1 XPlus key exceeds 4096 bytes")),
        };
        if *up_mbps == 0 || *down_mbps == 0 {
            return Err(err("bandwidth", "Hysteria 1 requires nonzero rates"));
        }
        let hopping = quic_obfs::PortHopping::parse(port_hopping.as_deref(), *hop_interval_secs)
            .map_err(|reason| {
                err(
                    if matches!(hop_interval_secs, Some(1..=7)) {
                        "hop-interval"
                    } else {
                        "ports"
                    },
                    reason,
                )
            })?;
        let endpoint = parse_node_endpoint(node, "Hysteria 1")?;
        let auth = Zeroizing::new(match auth_base64 {
            Some(encoded) if auth_str.is_empty() && encoded.len() <= 4 * MAX_AUTH.div_ceil(3) => {
                STANDARD
                    .decode(encoded)
                    .map_err(|_| err("auth", "invalid Hysteria 1 base64 authentication"))?
            }
            None => auth_str.as_bytes().to_vec(),
            Some(_) => return Err(err("auth", "invalid Hysteria 1 authentication fields")),
        });
        if auth.len() > MAX_AUTH {
            return Err(err("auth", "Hysteria 1 authentication exceeds 4096 bytes"));
        }
        let mut hello = Zeroizing::new(Vec::with_capacity(19 + auth.len()));
        hello.push(PROTOCOL_VERSION);
        hello.extend_from_slice(&(u64::from(*up_mbps) * 125_000).to_be_bytes());
        hello.extend_from_slice(&(u64::from(*down_mbps) * 125_000).to_be_bytes());
        hello.extend_from_slice(&(auth.len() as u16).to_be_bytes());
        hello.extend_from_slice(&auth);

        let mut server_name = node.server.clone();
        let mut alpn = vec![DEFAULT_ALPN.as_bytes().to_vec()];
        if let Some(tls) = &node.tls {
            if !tls.enabled
                || tls.skip_cert_verify
                || tls.reality.is_some()
                || tls.utls_fingerprint.is_some()
                || tls.ech_config.is_some()
            {
                return Err(err("tls", "Hysteria 1 requires verified standard TLS"));
            }
            if let Some(sni) = &tls.sni {
                server_name.clone_from(sni);
            }
            if !tls.alpn.is_empty() {
                if tls.alpn.len() > 8 || tls.alpn.iter().any(|id| id.is_empty() || id.len() > 255) {
                    return Err(err("tls.alpn", "invalid Hysteria 1 ALPN list"));
                }
                alpn = tls.alpn.iter().map(|id| id.as_bytes().to_vec()).collect();
            }
        }
        ServerName::try_from(server_name.as_str())
            .map_err(|_| err("tls.sni", "invalid TLS server name"))?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| err("tls", "could not configure Hysteria 1 TLS"))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        tls.alpn_protocols = alpn;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| err("tls", "could not configure Hysteria 1 TLS"))?;
        let crypto = Arc::new(crypto);
        let config = if node.udp {
            quinn::ClientConfig::new(Arc::new(quic::LegacyDatagrams(crypto)))
        } else {
            quinn::ClientConfig::new(crypto)
        };
        Ok(Self {
            endpoint,
            server_name,
            config,
            hello: Arc::new(hello),
            session: Arc::new(Mutex::new(None)),
            udp_enabled: node.udp,
            udp_slots: Arc::new(Semaphore::new(32)),
            packet_mask,
            hopping,
            upload_bps: u64::from(*up_mbps) * 125_000,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    async fn session(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
    ) -> Result<Arc<Session>, DialFailure> {
        let mut slot = self.session.lock().await;
        if let Some(session) = slot
            .as_ref()
            .filter(|s| s.connection.close_reason().is_none())
        {
            return Ok(session.clone());
        }
        let session = Arc::new(self.connect_session(remote, protector).await?);
        *slot = Some(session.clone());
        Ok(session)
    }

    async fn connect_session(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
    ) -> Result<Session, DialFailure> {
        let socket = quic_obfs::hysteria_socket(
            bind_udp_matching(remote),
            protector,
            self.packet_mask.clone(),
            remote,
            self.hopping.clone(),
        )
        .map_err(|_| DialFailure::general())?;
        let brutal = BrutalConfig::hysteria1(self.upload_bps);
        let signal = brutal.clone();
        let socket = PacedSocket::new(socket, move || signal.pacing_rate());
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|_| DialFailure::general())?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(self.udp_enabled.then_some(128 * 1024))
            .datagram_send_buffer_size(if self.udp_enabled { 128 * 1024 } else { 0 })
            .congestion_controller_factory(brutal.clone());
        let mut config = self.config.clone();
        config.transport_config(Arc::new(transport));
        let connection = endpoint
            .connect_with(config, remote, &self.server_name)
            .map_err(|_| DialFailure::general())?
            .await
            .map_err(|_| DialFailure::general())?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|_| DialFailure::general())?;
        send.write_all(self.hello.as_slice())
            .await
            .map_err(|_| DialFailure::general())?;
        let mut response = [0u8; 19];
        recv.read_exact(&mut response)
            .await
            .map_err(|_| DialFailure::general())?;
        match response[0] {
            0 => {
                return Err(DialFailure {
                    reply: Reply::NotAllowed,
                    kind: FailureKind::AuthenticationFailed,
                })
            }
            1 if response[1..9] != [0; 8] && response[9..17] != [0; 8] => {}
            _ => return Err(DialFailure::protocol()),
        }
        discard_message(&mut recv, [response[17], response[18]]).await?;
        let recv_bps = u64::from_be_bytes(response[9..17].try_into().unwrap());
        brutal.set_rate(recv_bps);
        let _ = send.finish();
        Ok(Session {
            connection,
            _endpoint: endpoint,
        })
    }

    pub(crate) async fn connect(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let request = tcp_request(target)?;
        timeout(OPEN_TIMEOUT, async {
            let session = self.session(remote, protector).await?;
            let (mut send, mut recv) = session
                .connection
                .open_bi()
                .await
                .map_err(|_| DialFailure::general())?;
            send.write_all(&request)
                .await
                .map_err(|_| DialFailure::general())?;
            let mut response = [0u8; 7];
            recv.read_exact(&mut response)
                .await
                .map_err(|_| DialFailure::general())?;
            match response[0] {
                0 => {
                    return Err(DialFailure {
                        reply: Reply::HostUnreachable,
                        kind: FailureKind::GeneralFailure,
                    })
                }
                1 => {}
                _ => return Err(DialFailure::protocol()),
            }
            discard_message(&mut recv, [response[5], response[6]]).await?;
            Ok(Box::new(TcpStream {
                send,
                recv,
                _session: session,
            }) as BoxStream)
        })
        .await
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::TimedOut,
        })?
    }
}

fn target_host(target: TargetAddr<'_>) -> Result<String, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure::protocol());
    }
    match target.host {
        TargetHost::Ip(address) => Ok(address.to_string()),
        TargetHost::Domain(domain)
            if !domain.is_empty()
                && domain.len() <= 255
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) =>
        {
            Ok(domain.to_owned())
        }
        TargetHost::Domain(_) => Err(DialFailure::protocol()),
    }
}

fn tcp_request(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    let host = target_host(target)?;
    let mut frame = Vec::with_capacity(5 + host.len());
    frame.push(0); // TCP
    frame.extend_from_slice(&(host.len() as u16).to_be_bytes());
    frame.extend_from_slice(host.as_bytes());
    frame.extend_from_slice(&target.port.to_be_bytes());
    Ok(frame)
}

async fn discard_message(stream: &mut RecvStream, length: [u8; 2]) -> Result<(), DialFailure> {
    let size = usize::from(u16::from_be_bytes(length));
    let mut scratch = [0; 512];
    let mut remaining = size;
    while remaining > 0 {
        let part = remaining.min(scratch.len());
        stream
            .read_exact(&mut scratch[..part])
            .await
            .map_err(|_| DialFailure::general())?;
        remaining -= part;
    }
    Ok(())
}

struct TcpStream {
    send: SendStream,
    recv: RecvStream,
    _session: Arc<Session>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
