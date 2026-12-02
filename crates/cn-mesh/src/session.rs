use crate::{endpoints, Output, Peer};
use cn_ir::wireguard::SplitPeerConfig;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};

const CAPACITY: usize = 32;

pub struct Session {
    input: mpsc::Sender<Vec<u8>>,
    output: mpsc::Receiver<Vec<u8>>,
    worker: Option<JoinHandle<io::Result<()>>>,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    mtu: usize,
}

impl Session {
    pub async fn start(
        config: &SplitPeerConfig,
        socket: UdpSocket,
        index: u32,
    ) -> io::Result<Self> {
        let mut peer = Peer::from_split_config(config, index)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid peer"))?;
        socket.connect(config.endpoint).await?;
        let outer = IpAddr::V4(*config.endpoint.ip());
        let local = config.interface;
        let remote = config.route.addr();
        let mtu = usize::from(config.mtu);
        let (input, mut requests) = mpsc::channel::<Vec<u8>>(CAPACITY);
        let (responses, output) = mpsc::channel(CAPACITY);
        let worker = tokio::spawn(async move {
            let mut timer = time::interval(Duration::from_millis(250));
            timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut buffer = vec![0; 65535];
            loop {
                let (result, drain) = tokio::select! {
                    _ = timer.tick() => (peer.tick(), false),
                    packet = requests.recv() => match packet { Some(packet) => (peer.send(&packet), false), None => return Ok(()) },
                    received = socket.recv(&mut buffer) => (peer.receive(outer, &buffer[..received?]), true),
                };
                let Ok(out) = result else {
                    continue;
                };
                let flush = drain && matches!(out, Output::Network(_));
                deliver(out, &socket, &responses, local, mtu).await?;
                if flush {
                    while let Ok(Output::Network(packet)) = peer.drain() {
                        socket.send(packet).await?;
                    }
                }
            }
        });
        Ok(Self {
            input,
            output,
            worker: Some(worker),
            local,
            remote,
            mtu,
        })
    }

    pub fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        if endpoints(packet, self.mtu) != Ok((IpAddr::V4(self.local), IpAddr::V4(self.remote))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet outside configured route",
            ));
        }
        let permit = self.input.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        })?;
        permit.send(packet.to_vec());
        Ok(())
    }
    pub fn try_recv(&mut self) -> io::Result<Vec<u8>> {
        self.output.try_recv().map_err(|e| match e {
            mpsc::error::TryRecvError::Empty => io::ErrorKind::WouldBlock.into(),
            mpsc::error::TryRecvError::Disconnected => io::ErrorKind::BrokenPipe.into(),
        })
    }
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.output.recv().await
    }
    pub async fn stop(mut self) -> io::Result<()> {
        let task = self.worker.take().unwrap();
        task.abort();
        match task.await {
            Ok(r) => r,
            Err(e) if e.is_cancelled() => Ok(()),
            Err(e) => Err(io::Error::other(e)),
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(task) = &self.worker {
            task.abort();
        }
    }
}
async fn deliver(
    out: Output<'_>,
    socket: &UdpSocket,
    responses: &mpsc::Sender<Vec<u8>>,
    local: Ipv4Addr,
    mtu: usize,
) -> io::Result<()> {
    match out {
        Output::Network(b) => {
            socket.send(b).await?;
        }
        Output::Tunnel(b) if endpoints(b, mtu).is_ok_and(|(_, dst)| dst == IpAddr::V4(local)) => {
            // Drop on congestion rather than blocking handshake traffic behind the consumer.
            if let Ok(permit) = responses.try_reserve() {
                permit.send(b.to_vec());
            }
        }
        _ => (),
    }
    Ok(())
}
