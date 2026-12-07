//! Hysteria 1 UDP associations, each on a dedicated authenticated connection.

use super::{discard_message, target_host, Hysteria1Upstream, Session, OPEN_TIMEOUT};
use crate::{
    bootstrap::SocketProtector,
    outbound::{DialFailure, TargetAddr},
    telemetry::FailureKind,
    Reply,
};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{RecvStream, SendStream};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit},
    time::{timeout, Instant},
};

const OVERHEAD: usize = 14;
const MAX_PAYLOAD: usize = 65_507;
const MAX_PENDING: usize = 4;
const FRAGMENT_LIFETIME: Duration = Duration::from_secs(2);

pub(crate) struct Hysteria1Udp {
    session: Arc<Session>,
    id: u32,
    host: String,
    ip: Option<IpAddr>,
    port: u16,
    next_message: Mutex<u16>,
    receiver: Mutex<Receiver>,
    _hold: SendStream,
    _permit: OwnedSemaphorePermit,
}

impl Hysteria1Upstream {
    pub(crate) fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) async fn open_udp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<Hysteria1Udp, DialFailure> {
        if !self.udp_enabled {
            return Err(DialFailure::protocol());
        }
        let host = target_host(target)?;
        let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        let permit = self
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| DialFailure::general())?;
        timeout(OPEN_TIMEOUT, async {
            let session = Arc::new(self.connect_session(remote, protector).await?);
            let (mut send, mut recv) = session
                .connection
                .open_bi()
                .await
                .map_err(|_| DialFailure::general())?;
            // UDP request with an empty host and zero port. The datagrams carry the fixed target.
            send.write_all(&[1, 0, 0, 0, 0])
                .await
                .map_err(|_| DialFailure::general())?;
            let mut response = [0u8; 7];
            recv.read_exact(&mut response)
                .await
                .map_err(|_| DialFailure::general())?;
            match response[0] {
                0 => {
                    return Err(DialFailure {
                        reply: Reply::NotAllowed,
                        kind: FailureKind::PermissionDenied,
                    })
                }
                1 => {}
                _ => return Err(DialFailure::protocol()),
            }
            let id = u32::from_be_bytes([response[1], response[2], response[3], response[4]]);
            discard_message(&mut recv, [response[5], response[6]]).await?;
            if session.connection.max_datagram_size().is_none() {
                return Err(DialFailure::protocol());
            }
            Ok(Hysteria1Udp {
                session,
                id,
                host,
                ip,
                port: target.port,
                next_message: Mutex::new(1),
                receiver: Mutex::new(Receiver {
                    control: recv,
                    fragments: Reassembly::default(),
                }),
                _hold: send,
                _permit: permit,
            })
        })
        .await
        .map_err(|_| DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::TimedOut,
        })?
    }
}

impl Hysteria1Udp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_PAYLOAD {
            return Err(DialFailure::protocol());
        }
        let mut next = self.next_message.lock().await;
        let chunk_size = self
            .session
            .connection
            .max_datagram_size()
            .and_then(|size| size.checked_sub(OVERHEAD + self.host.len()))
            .filter(|&size| size > 0)
            .ok_or_else(DialFailure::protocol)?;
        let count = payload.len().max(1).div_ceil(chunk_size);
        let count = u8::try_from(count).map_err(|_| DialFailure::protocol())?;
        let message = if count == 1 {
            0
        } else {
            let id = *next;
            *next = id.wrapping_add(1).max(1);
            id
        };
        for index in 0..count {
            let start = index as usize * chunk_size;
            let end = (start + chunk_size).min(payload.len());
            let frame = encode(
                self.id,
                &self.host,
                self.port,
                message,
                index,
                count,
                &payload[start..end],
            );
            self.session
                .connection
                .send_datagram_wait(frame)
                .await
                .map_err(|_| DialFailure::general())?;
        }
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut receiver = self.receiver.lock().await;
        loop {
            let datagram = tokio::select! {
                biased;
                _ = receiver.control.read_chunk(1, true) => return Err(DialFailure::general()),
                frame = self.session.connection.read_datagram() => frame.map_err(|_| DialFailure::general())?,
            };
            let Some(frame) = Frame::decode(&datagram) else {
                continue;
            };
            if frame.session != self.id || frame.port != self.port {
                continue;
            }
            // Hysteria replies with the peer-resolved numeric address. For literal
            // targets bind to both the IP and port, including mapped addresses.
            let Ok(source) = frame.host.parse::<IpAddr>() else {
                continue;
            };
            let source = source.to_canonical();
            if self.ip.is_some_and(|ip| ip != source) {
                continue;
            }
            if let Some(payload) = receiver.fragments.push(source, frame) {
                return Ok(payload);
            }
        }
    }
}

impl Drop for Hysteria1Udp {
    fn drop(&mut self) {
        self.session.connection.close(0u32.into(), b"");
    }
}

struct Receiver {
    control: RecvStream,
    fragments: Reassembly,
}

fn encode(
    session: u32,
    host: &str,
    port: u16,
    message: u16,
    index: u8,
    count: u8,
    payload: &[u8],
) -> Bytes {
    let mut frame = BytesMut::with_capacity(OVERHEAD + host.len() + payload.len());
    frame.put_u32(session);
    frame.put_u16(host.len() as u16);
    frame.extend_from_slice(host.as_bytes());
    frame.put_u16(port);
    frame.put_u16(message);
    frame.put_u8(index);
    frame.put_u8(count);
    frame.put_u16(payload.len() as u16);
    frame.extend_from_slice(payload);
    frame.freeze()
}

struct Frame<'a> {
    session: u32,
    host: &'a str,
    port: u16,
    message: u16,
    index: u8,
    count: u8,
    payload: &'a [u8],
}

impl<'a> Frame<'a> {
    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let session = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
        let host_len = u16::from_be_bytes(bytes.get(4..6)?.try_into().ok()?) as usize;
        if !(1..=255).contains(&host_len) {
            return None;
        }
        let host_end = 6 + host_len;
        let host = std::str::from_utf8(bytes.get(6..host_end)?).ok()?;
        let fields = bytes.get(host_end..host_end + 8)?;
        let port = u16::from_be_bytes([fields[0], fields[1]]);
        let message = u16::from_be_bytes([fields[2], fields[3]]);
        let index = fields[4];
        let count = fields[5];
        let payload_len = u16::from_be_bytes([fields[6], fields[7]]) as usize;
        let payload = bytes.get(host_end + 8..)?;
        if index >= count
            || (count > 1 && (message == 0 || payload.is_empty()))
            || payload_len != payload.len()
            || payload_len > MAX_PAYLOAD
        {
            return None;
        }
        Some(Self {
            session,
            host,
            port,
            message,
            index,
            count,
            payload,
        })
    }
}

#[derive(Default)]
struct Reassembly {
    pending: HashMap<(IpAddr, u16), Partial>,
}

struct Partial {
    expires: Instant,
    parts: Vec<Option<Vec<u8>>>,
    total: usize,
    received: usize,
}

impl Reassembly {
    fn push(&mut self, source: IpAddr, frame: Frame<'_>) -> Option<Vec<u8>> {
        if frame.count == 1 {
            return Some(frame.payload.to_vec());
        }
        let now = Instant::now();
        self.pending.retain(|_, part| part.expires > now);
        let key = (source, frame.message);
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            return None;
        }
        let partial = self.pending.entry(key).or_insert_with(|| Partial {
            expires: now + FRAGMENT_LIFETIME,
            parts: vec![None; frame.count as usize],
            total: 0,
            received: 0,
        });
        if partial.parts.len() != frame.count as usize {
            self.pending.remove(&key);
            return None;
        }
        let slot = &mut partial.parts[frame.index as usize];
        if let Some(previous) = slot {
            if previous.as_slice() != frame.payload {
                self.pending.remove(&key);
            }
            return None;
        }
        partial.total += frame.payload.len();
        if partial.total > MAX_PAYLOAD {
            self.pending.remove(&key);
            return None;
        }
        *slot = Some(frame.payload.to_vec());
        partial.received += 1;
        let complete = partial.received == partial.parts.len();
        if !complete {
            return None;
        }
        let partial = self.pending.remove(&key)?;
        let mut payload = Vec::with_capacity(partial.total);
        for part in partial.parts {
            payload.extend(part?);
        }
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_lengths_and_out_of_order_fragments() {
        let source = "::1".parse().unwrap();
        let mut fragments = Reassembly::default();
        let first = encode(0, "::1", 9, 42, 0, 2, b"first");
        let last = encode(0, "::1", 9, 42, 1, 2, b"last");
        assert!(Frame::decode(&last[..last.len() - 1]).is_none());
        assert!(fragments
            .push(source, Frame::decode(&last).unwrap())
            .is_none());
        assert!(fragments
            .push(source, Frame::decode(&last).unwrap())
            .is_none());
        assert_eq!(
            fragments
                .push(source, Frame::decode(&first).unwrap())
                .unwrap(),
            b"firstlast"
        );
        let invalid = encode(0, "::1", 9, 0, 0, 2, b"invalid");
        assert!(Frame::decode(&invalid).is_none());
    }
}
