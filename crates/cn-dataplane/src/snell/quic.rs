//! Snell v5 QUIC relay. Wire specification: OpenSnell v1.0.4 README, QUIC envelope layout.

use crate::{
    bootstrap::{bind_protected_udp, SocketProtector},
    outbound::{DialFailure, TargetAddr, TargetHost},
    protocols::bind_udp_matching,
};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
#[cfg(feature = "direct_edition")]
use tokio::sync::watch;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, Mutex},
    task::JoinSet,
    time::sleep,
};
use zeroize::Zeroizing;

const MAX_DATAGRAM: usize = 65_507;
const IDLE: Duration = Duration::from_secs(120);

fn encode_target_prefix(target: TargetAddr<'_>) -> Result<Vec<u8>, DialFailure> {
    let host = match target.host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(host) => host.to_owned(),
    };
    if host.is_empty() || host.len() > 255 || target.port == 0 {
        return Err(DialFailure::protocol());
    }
    let mut prefix = vec![1, 1, 0, host.len() as u8];
    prefix.extend_from_slice(host.as_bytes());
    prefix.extend_from_slice(&target.port.to_be_bytes());
    Ok(prefix)
}

#[cfg(feature = "direct_edition")]
pub(crate) struct Upstream {
    server: SocketAddr,
    psk: Arc<Zeroizing<Vec<u8>>>,
    alive: watch::Receiver<()>,
}

#[cfg(feature = "direct_edition")]
impl Upstream {
    pub(crate) fn new(server: SocketAddr, psk: &str, alive: watch::Receiver<()>) -> Self {
        Self {
            server,
            psk: Arc::new(Zeroizing::new(psk.as_bytes().to_vec())),
            alive,
        }
    }

    pub(crate) fn route(self: &Arc<Self>, target: TargetAddr<'_>) -> Result<Route, DialFailure> {
        Ok(Route {
            server: self.server,
            protector: None,
            psk: Arc::clone(&self.psk),
            prefix: encode_target_prefix(target)?,
            alive: Some(self.alive.clone()),
        })
    }
}

async fn run_guarded<T>(
    #[cfg(feature = "direct_edition")] alive: &Option<watch::Receiver<()>>,
    operation: impl Future<Output = Result<T, DialFailure>>,
) -> Result<T, DialFailure> {
    #[cfg(feature = "direct_edition")]
    if let Some(alive) = alive {
        return crate::bridge::while_worker_alive(alive, operation).await;
    }
    operation.await
}

#[derive(Clone)]
pub(crate) struct Route {
    server: SocketAddr,
    protector: Option<SocketProtector>,
    psk: Arc<Zeroizing<Vec<u8>>>,
    prefix: Vec<u8>,
    #[cfg(feature = "direct_edition")]
    alive: Option<watch::Receiver<()>>,
}

impl Route {
    pub(crate) fn native(
        server: SocketAddr,
        protector: Option<SocketProtector>,
        psk: Arc<Zeroizing<Vec<u8>>>,
        target: TargetAddr<'_>,
    ) -> Result<Self, DialFailure> {
        Ok(Self {
            server,
            protector,
            psk,
            prefix: encode_target_prefix(target)?,
            #[cfg(feature = "direct_edition")]
            alive: None,
        })
    }

    pub(crate) async fn open(&self) -> Result<Session, DialFailure> {
        let server = self.server;
        let protector = self.protector.as_ref();
        let socket = run_guarded(
            #[cfg(feature = "direct_edition")]
            &self.alive,
            async {
                let socket = bind_protected_udp(bind_udp_matching(server), protector)
                    .map_err(|_| DialFailure::general())?;
                // A connected UDP socket filters replies by both peer IP and port.
                socket
                    .connect(server)
                    .await
                    .map_err(|_| DialFailure::general())?;
                Ok(socket)
            },
        )
        .await?;
        Ok(Session {
            socket,
            route: self.clone(),
            first: Mutex::new(true),
        })
    }

    fn envelope(&self, initial: &[u8]) -> Result<Vec<u8>, DialFailure> {
        let len = self.prefix.len() + initial.len();
        // Salt, 7-byte encrypted frame header, and two GCM tags.
        if len + 55 > MAX_DATAGRAM || !is_initial(initial) {
            return Err(DialFailure::protocol());
        }
        let mut salt = [0; 16];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| DialFailure::general())?;
        let params = Params::new(8, 3, 1, Some(32)).map_err(|_| DialFailure::general())?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(&self.psk, &salt, &mut *key)
            .map_err(|_| DialFailure::general())?;
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &key[..16])
                .map_err(|_| DialFailure::general())?,
        );
        // The independent header and body records use little-endian counters 0 and 1.
        let seal = |wire: &mut Vec<u8>, start: usize, counter: u8| -> Result<(), DialFailure> {
            let mut nonce = [0; 12];
            nonce[0] = counter;
            let tag = key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::empty(),
                    &mut wire[start..],
                )
                .map_err(|_| DialFailure::general())?;
            wire.extend_from_slice(tag.as_ref());
            Ok(())
        };
        let mut wire = Vec::with_capacity(len + 55);
        wire.extend_from_slice(&salt);
        let header = wire.len();
        wire.extend_from_slice(&[4, 0, 0, 0, 0]);
        wire.extend_from_slice(&(len as u16).to_be_bytes());
        seal(&mut wire, header, 0)?;
        let body = wire.len();
        wire.extend_from_slice(&self.prefix);
        wire.extend_from_slice(initial);
        seal(&mut wire, body, 1)?;
        Ok(wire)
    }
}

// The QUIC stack at the endpoints authenticates the inner packets. Limit new
// mappings to the v1/v2 Initial header forms and their minimum datagram size.
fn is_initial(packet: &[u8]) -> bool {
    packet.len() >= 1200
        && matches!(
            (packet[0] & 0xf0, &packet[1..5]),
            (0xc0, [0, 0, 0, 1]) | (0xd0, [0x6b, 0x33, 0x43, 0xcf])
        )
}

pub(crate) struct Session {
    socket: UdpSocket,
    route: Route,
    first: Mutex<bool>,
}

impl Session {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        run_guarded(
            #[cfg(feature = "direct_edition")]
            &self.route.alive,
            async {
                if payload.is_empty() || payload.len() > MAX_DATAGRAM {
                    return Err(DialFailure::protocol());
                }
                let mut first = self.first.lock().await;
                let envelope;
                let wire = if *first {
                    envelope = self.route.envelope(payload)?;
                    &envelope[..]
                } else {
                    payload
                };
                let n = self
                    .socket
                    .send(wire)
                    .await
                    .map_err(|_| DialFailure::general())?;
                if n != wire.len() {
                    return Err(DialFailure::general());
                }
                *first = false;
                Ok(())
            },
        )
        .await
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        run_guarded(
            #[cfg(feature = "direct_edition")]
            &self.route.alive,
            async {
                let mut packet = vec![0; 65_535];
                let n = self
                    .socket
                    .recv(&mut packet)
                    .await
                    .map_err(|_| DialFailure::general())?;
                packet.truncate(n);
                Ok(packet)
            },
        )
        .await
    }
}

struct Flow {
    client: SocketAddr,
    header: Vec<u8>,
    route: Route,
    upload: mpsc::Sender<Vec<u8>>,
}

/// Owned by one SOCKS UDP association. Dropping the JoinSet on control EOF
/// cancels all readers before the association's relay socket is released.
#[derive(Default)]
pub(crate) struct Association {
    flows: Vec<Flow>,
    tasks: JoinSet<()>,
}

impl Association {
    pub(crate) async fn forward(
        &mut self,
        relay: &Arc<UdpSocket>,
        client: SocketAddr,
        header: Vec<u8>,
        route: Route,
        data: &[u8],
    ) {
        while self.tasks.try_join_next().is_some() {}
        self.flows.retain(|flow| !flow.upload.is_closed());
        if let Some(flow) = self.flows.iter().find(|flow| {
            flow.client == client
                && flow.header == header
                && flow.route.prefix == route.prefix
                && flow.route.server == route.server
                && Arc::ptr_eq(&flow.route.psk, &route.psk)
        }) {
            let _ = flow.upload.try_send(data.to_vec());
            return;
        }
        if self.flows.len() >= 16 || !is_initial(data) {
            return;
        }
        let Ok(session) = route.open().await else {
            return;
        };
        if session.send(data).await.is_err() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
        self.flows.push(Flow {
            client,
            header: header.clone(),
            route,
            upload: tx,
        });
        let relay = relay.clone();
        self.tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = sleep(IDLE) => break,
                    next = rx.recv() => {
                        let Some(next) = next else { break; };
                        if session.send(&next).await.is_err() { break; }
                    }
                    reply = session.recv() => {
                        let Ok(reply) = reply else { break; };
                        let mut frame = header.clone();
                        frame.extend_from_slice(&reply);
                        if relay.send_to(&frame, client).await.is_err() { break; }
                    }
                }
            }
        });
    }
}
