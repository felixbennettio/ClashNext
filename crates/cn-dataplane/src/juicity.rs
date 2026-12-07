//! Juicity v0 QUIC stream transport as implemented by the v0.5.0 peer.

mod wire;

use crate::{
    bootstrap::SocketProtector,
    outbound::{ConfigError, DialFailure, TargetAddr},
    protocols::{
        bind_udp_matching, encode_socks5_target, parse_node_endpoint, BoxStream, UpstreamEndpoint,
    },
    quic_obfs::quinn_client_endpoint,
    telemetry::FailureKind,
    Reply,
};
use cn_ir::model::{OutboundNode, OutboundSettings};
use quinn::{
    congestion, crypto::rustls::QuicClientConfig, Connection, Endpoint, RecvStream, SendStream,
};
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
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
    time::timeout,
};
use uuid::Uuid;
pub(crate) use wire::JuicityUdp;

const TCP: u8 = 1;
const UDP: u8 = 3;
const MAX_STREAMS: usize = 30;
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct JuicityUpstream {
    endpoint: UpstreamEndpoint,
    server_name: String,
    config: quinn::ClientConfig,
    uuid: Uuid,
    password: Arc<str>,
    udp: bool,
    pool: Arc<Mutex<Option<PoolEntry>>>,
}

struct PoolEntry {
    session: Arc<Session>,
    opened: usize,
}

struct Session {
    connection: Connection,
    _endpoint: Endpoint,
}

impl JuicityUpstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let err = |key, reason| ConfigError::new(format!("proxies[{}].{key}", node.name), reason);
        let OutboundSettings::Juicity {
            uuid,
            password,
            congestion_control,
            pinned_certchain_sha256,
        } = &node.settings
        else {
            return Err(err("type", "expected Juicity settings"));
        };
        if node.dialer_proxy.is_some() {
            return Err(err(
                "dialer-proxy",
                "Juicity requires a direct QUIC endpoint",
            ));
        }
        let endpoint = parse_node_endpoint(node, "Juicity")?;
        let uuid = Uuid::parse_str(uuid).map_err(|_| err("uuid", "invalid Juicity UUID"))?;
        if password.is_empty() || password.len() > 4096 {
            return Err(err("password", "invalid Juicity password"));
        }
        let controller: Arc<dyn congestion::ControllerFactory + Send + Sync> =
            match congestion_control.as_str() {
                "bbr" => Arc::new(congestion::BbrConfig::default()),
                "cubic" => Arc::new(congestion::CubicConfig::default()),
                "new_reno" | "new-reno" => Arc::new(congestion::NewRenoConfig::default()),
                _ => {
                    return Err(err(
                        "congestion-controller",
                        "unsupported Juicity congestion controller",
                    ))
                }
            };
        let mut server_name = node.server.clone();
        if let Some(opts) = &node.tls {
            if !opts.enabled
                || opts.skip_cert_verify
                || opts.utls_fingerprint.is_some()
                || opts.reality.is_some()
                || opts.ech_config.is_some()
            {
                return Err(err("tls", "Juicity requires verified standard TLS"));
            }
            if !opts.alpn.is_empty() && (opts.alpn.len() != 1 || opts.alpn[0] != "h3") {
                return Err(err("tls.alpn", "Juicity requires h3 ALPN"));
            }
            if let Some(sni) = &opts.sni {
                server_name.clone_from(sni);
            }
        }
        ServerName::try_from(server_name.as_str())
            .map_err(|_| err("tls.sni", "invalid TLS server name"))?;
        let pin = pinned_certchain_sha256
            .as_deref()
            .map(|encoded| {
                wire::decode_pin(encoded).ok_or_else(|| {
                    err("pinned-certchain-sha256", "expected a SHA-256 chain digest")
                })
            })
            .transpose()?;
        let tls = wire::client_tls(roots, pin)
            .ok_or_else(|| err("tls", "could not configure Juicity TLS"))?;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| err("tls", "could not configure Juicity TLS"))?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .congestion_controller_factory(controller)
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            endpoint,
            server_name,
            config,
            uuid,
            password: Arc::from(password.as_str()),
            udp: node.udp,
            pool: Arc::new(Mutex::new(None)),
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn new_session(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
    ) -> Result<Session, DialFailure> {
        let endpoint = quinn_client_endpoint(bind_udp_matching(remote), protector)
            .map_err(|_| DialFailure::general())?;
        let connection = endpoint
            .connect_with(self.config.clone(), remote, &self.server_name)
            .map_err(|_| DialFailure::general())?
            .await
            .map_err(|_| DialFailure::general())?;
        let mut auth = [0; 50];
        auth[2..18].copy_from_slice(self.uuid.as_bytes());
        connection
            .export_keying_material(
                &mut auth[18..],
                self.uuid.as_bytes(),
                self.password.as_bytes(),
            )
            .map_err(|_| DialFailure::protocol())?;
        let mut stream = connection
            .open_uni()
            .await
            .map_err(|_| DialFailure::general())?;
        stream
            .write_all(&auth)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.finish().map_err(|_| DialFailure::general())?;
        Ok(Session {
            connection,
            _endpoint: endpoint,
        })
    }

    async fn open(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        network: u8,
        address: &[u8],
    ) -> Result<JuicityStream, DialFailure> {
        timeout(OPEN_TIMEOUT, async {
            let session = {
                let mut pool = self.pool.lock().await;
                if pool.as_ref().map_or(true, |entry| {
                    entry.opened >= MAX_STREAMS || entry.session.connection.close_reason().is_some()
                }) {
                    *pool = Some(PoolEntry {
                        session: Arc::new(self.new_session(remote, protector).await?),
                        opened: 0,
                    });
                }
                let entry = pool.as_mut().expect("initialized session");
                entry.opened += 1;
                entry.session.clone()
            };
            let (mut send, recv) = session
                .connection
                .open_bi()
                .await
                .map_err(|_| DialFailure::general())?;
            let mut header = Vec::with_capacity(address.len() + 1);
            header.push(network);
            header.extend_from_slice(address);
            send.write_all(&header)
                .await
                .map_err(|_| DialFailure::general())?;
            Ok(JuicityStream {
                send,
                recv,
                _session: session,
            })
        })
        .await
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::TimedOut,
        })?
    }

    pub(crate) async fn connect(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        Ok(Box::new(
            self.open(remote, protector, TCP, &target_wire(target)?)
                .await?,
        ))
    }

    pub(crate) async fn open_udp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<JuicityUdp, DialFailure> {
        if !self.udp {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let address = target_wire(target)?;
        let stream = self.open(remote, protector, UDP, &address).await?;
        Ok(JuicityUdp::new(address, stream))
    }
}

fn target_wire(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure::protocol());
    }
    encode_socks5_target(target)
}

struct JuicityStream {
    send: SendStream,
    recv: RecvStream,
    _session: Arc<Session>,
}

impl AsyncRead for JuicityStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for JuicityStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
