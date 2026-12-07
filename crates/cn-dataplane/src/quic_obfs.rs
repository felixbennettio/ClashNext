//! UDP socket adapters for QUIC packet obfuscation and remote port hopping.

mod hopping;
use crate::bootstrap::{bind_protected_std_udp, SocketProtector};
use blake2::{digest::consts::U32, Blake2b, Digest};
pub(crate) use hopping::PortHopping;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Sha256;
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) enum PacketMask {
    Salamander(Arc<[u8]>),
    XPlus(Arc<Zeroizing<Vec<u8>>>),
}

impl PacketMask {
    fn salt_len(&self) -> usize {
        match self {
            Self::Salamander(_) => 8,
            Self::XPlus(_) => 16,
        }
    }

    fn digest(&self, salt: &[u8]) -> [u8; 32] {
        match self {
            Self::Salamander(key) => salamander_key(key, salt),
            Self::XPlus(key) => {
                let mut hash = Sha256::new();
                hash.update(key.as_slice());
                hash.update(salt);
                hash.finalize().into()
            }
        }
    }
}

/// `remote` is the stable peer address passed to Quinn's `connect_with`.
pub(crate) fn hysteria_socket(
    bind: SocketAddr,
    protector: Option<&SocketProtector>,
    mask: Option<PacketMask>,
    remote: SocketAddr,
    hopping: Option<PortHopping>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = bind_udp(bind, protector)?;
    let socket = match hopping {
        Some(config) => hopping::socket(socket, remote, config)?,
        None => socket,
    };
    Ok(with_mask(socket, mask))
}

pub(crate) fn quinn_client_endpoint(
    bind: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<quinn::Endpoint> {
    let socket = bind_udp(bind, protector)?;
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
}

fn bind_udp(
    bind: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = bind_protected_std_udp(bind, protector)?;
    TokioRuntime.wrap_udp_socket(socket)
}
fn with_mask(socket: Arc<dyn AsyncUdpSocket>, mask: Option<PacketMask>) -> Arc<dyn AsyncUdpSocket> {
    match mask {
        Some(mask) => Arc::new(MaskedSocket {
            inner: socket,
            mask,
        }),
        None => socket,
    }
}

struct MaskedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mask: PacketMask,
}

impl fmt::Debug for MaskedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskedSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for MaskedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let salt_len = self.mask.salt_len();
        let mut salt_buf = [0; 16];
        let salt = &mut salt_buf[..salt_len];
        SystemRandom::new()
            .fill(salt)
            .map_err(|_| io::Error::other("QUIC packet salt generation failed"))?;
        let key = self.mask.digest(salt);
        let mut packet = Vec::with_capacity(salt_len + transmit.contents.len());
        packet.extend_from_slice(salt);
        packet.extend(
            transmit
                .contents
                .iter()
                .zip(key.iter().cycle())
                .map(|(&b, &k)| b ^ k),
        );
        self.inner.try_send(&Transmit {
            contents: &packet,
            segment_size: None,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let salt_len = self.mask.salt_len();
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (buf, meta) in bufs.iter_mut().zip(&mut meta[..n]) {
            let stride = meta.stride;
            if stride <= salt_len || meta.len <= salt_len || meta.len > buf.len() {
                meta.len = 0;
                meta.stride = 1;
                continue;
            }
            let mut written = 0;
            // The underlying socket may receive multiple UDP segments in one GRO buffer.
            for offset in (0..meta.len).step_by(stride) {
                let end = (offset + stride).min(meta.len);
                if end - offset <= salt_len {
                    break;
                }
                let key = self.mask.digest(&buf[offset..offset + salt_len]);
                let len = end - offset - salt_len;
                buf.copy_within(offset + salt_len..end, written);
                for (byte, key) in buf[written..written + len]
                    .iter_mut()
                    .zip(key.iter().cycle())
                {
                    *byte ^= key;
                }
                written += len;
            }
            meta.len = written;
            meta.stride = stride - salt_len;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    // Each wire datagram needs its own salt, so UDP transmit segmentation is disabled.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hash = Blake2b::<U32>::new();
    hash.update(password);
    hash.update(salt);
    hash.finalize().into()
}
