//! Pace QUIC transmissions at the loss-compensated Brutal upload rate.
//! Quinn's controller API supplies a congestion window but has no pacer hook.

use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{sleep_until, Instant, Sleep};

pub(crate) struct PacedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    bytes_per_second: Box<dyn Fn() -> u64 + Send + Sync>,
    // Virtual finish time of the most recently transmitted bytes.
    finish: Mutex<Instant>,
}

impl PacedSocket {
    pub(crate) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        rate: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            bytes_per_second: Box::new(rate),
            finish: Mutex::new(Instant::now()),
        })
    }

    fn ready_at(finish: Instant, now: Instant, rate: u64) -> Instant {
        if rate == 0 {
            return now;
        }
        // Allow a short burst after idle, without accumulating unbounded credit.
        let burst = Duration::from_secs_f64((10.0 * 1252.0 / rate as f64).max(0.004));
        finish.checked_sub(burst).unwrap_or(now)
    }
}

impl fmt::Debug for PacedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacedSocket").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct PacedPoller {
    socket: Arc<PacedSocket>,
    inner: Pin<Box<dyn UdpPoller>>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl UdpPoller for PacedPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let now = Instant::now();
        let finish = *self.socket.finish.lock().unwrap();
        let deadline = PacedSocket::ready_at(finish, now, (self.socket.bytes_per_second)());
        if deadline > now {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
            if timer.deadline() != deadline {
                timer.as_mut().reset(deadline);
            }
            std::task::ready!(timer.as_mut().poll(cx));
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for PacedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PacedPoller {
            inner: self.inner.clone().create_io_poller(),
            socket: self,
            timer: None,
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut finish = self.finish.lock().unwrap();
        let rate = (self.bytes_per_second)();
        let now = Instant::now();
        if Self::ready_at(*finish, now, rate) > now {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)?;
        if rate != 0 {
            *finish = now.max(*finish)
                + Duration::from_secs_f64(transmit.contents.len() as f64 / rate as f64);
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
