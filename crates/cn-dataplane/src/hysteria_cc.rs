//! Hysteria v1.3.5 and v2.6.4 Brutal senders. Quinn controls
//! bytes in flight. Its private pacer refills at 1.25 * window / smoothed RTT,
//! so an outbound socket pacer must apply `BrutalConfig::pacing_rate`
//! to reproduce Brutal's independent send budget.

mod pacing;
pub(crate) use pacing::PacedSocket;

use quinn::congestion::{Bbr, BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INITIAL_WINDOW: u64 = 10_240;
const MAX_SLOTS: usize = 5;
const MIN_SAMPLES: u128 = 50;
const FULL_DELIVERY_PPM: u32 = 1_000_000;
const MIN_DELIVERY_PPM: u32 = 800_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn sample_seconds(self) -> usize {
        match self {
            Self::V1 => 4,
            Self::V2 => 5,
        }
    }
}

/// Shared only by the socket, controller and handshake of one QUIC session.
#[derive(Debug)]
pub(crate) struct BrutalConfig {
    version: Version,
    requested: u64,
    target: AtomicU64,
    delivery_ppm: AtomicU32,
}

impl BrutalConfig {
    /// Install this factory on the session's transport before `connect_with`.
    pub(crate) fn hysteria1(requested_upload: u64) -> Arc<Self> {
        let requested = requested_upload.max(1);
        Arc::new(Self {
            version: Version::V1,
            requested,
            target: AtomicU64::new(requested),
            delivery_ppm: AtomicU32::new(FULL_DELIVERY_PPM),
        })
    }

    /// Start HY2 in BBR with the independent socket pacer disabled until auth.
    pub(crate) fn hysteria2(upload: u64) -> Arc<Self> {
        Arc::new(Self {
            version: Version::V2,
            requested: upload,
            target: AtomicU64::new(0),
            delivery_ppm: AtomicU32::new(FULL_DELIVERY_PPM),
        })
    }

    /// None means the HY2 server requested automatic congestion control.
    pub(crate) fn negotiate_hysteria2(&self, server_rx: Option<u64>) {
        let target = match server_rx {
            None => 0,
            Some(0) => self.requested,
            Some(cap) => cap.min(self.requested),
        };
        self.target.store(target, Relaxed);
    }

    /// The validated server hello's second rate (`RecvBPS`) limits client upload.
    pub(crate) fn set_rate(&self, server_recv: u64) {
        self.target
            .store(server_recv.clamp(1, self.requested), Relaxed);
    }

    /// Loss-compensated socket pacing budget in bytes per second.
    pub(crate) fn pacing_rate(&self) -> u64 {
        let target = u128::from(self.target.load(Relaxed));
        let delivery = u128::from(self.delivery_ppm.load(Relaxed));
        (target * u128::from(FULL_DELIVERY_PPM) / delivery).min(u128::from(u64::MAX)) as u64
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        if self.version == Version::V2 {
            let bbr = Bbr::new(Arc::new(BbrConfig::default()), current_mtu);
            if self.requested == 0 {
                return Box::new(bbr);
            }
            Box::new(Negotiated {
                brutal: Brutal::new(self, now, current_mtu),
                bbr,
            })
        } else {
            Box::new(Brutal::new(self, now, current_mtu))
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Slot {
    second: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Brutal {
    rate: Arc<BrutalConfig>,
    epoch: Instant,
    slots: [Slot; MAX_SLOTS],
    mtu: u16,
    rtt: Duration,
}

impl Brutal {
    fn new(rate: Arc<BrutalConfig>, epoch: Instant, mtu: u16) -> Self {
        Self {
            rate,
            epoch,
            slots: [Slot::default(); MAX_SLOTS],
            mtu,
            rtt: Duration::ZERO,
        }
    }

    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let slots = &mut self.slots[..self.rate.version.sample_seconds()];
        let count = slots.len() as u64;
        let slot = &mut slots[(second % count) as usize];
        if slot.second != second {
            *slot = Slot {
                second,
                ..Slot::default()
            };
        }
        slot.acked = slot.acked.saturating_add(acked);
        slot.lost = slot.lost.saturating_add(lost);
        let mut acked = 0u128;
        let mut total = 0u128;
        for s in slots {
            if second.saturating_sub(s.second) < count {
                acked += u128::from(s.acked);
                total += u128::from(s.acked) + u128::from(s.lost);
            }
        }
        // v1.3.5 assigns both guards, then accidentally overwrites them with
        // the raw ratio. Honor its named bounds, including all-loss samples.
        let delivery = if total < MIN_SAMPLES {
            FULL_DELIVERY_PPM
        } else {
            ((acked * u128::from(FULL_DELIVERY_PPM) / total) as u32).max(MIN_DELIVERY_PPM)
        };
        self.rate.delivery_ppm.store(delivery, Relaxed);
    }

    fn min_window(&self) -> u64 {
        // Quinn blocks when in-flight + next packet >= window. Permit two
        // whole packets even on a tiny RTT so delayed ACKs can make progress.
        2 * u64::from(self.mtu) + 1
    }
}

impl Controller for Brutal {
    fn on_ack(&mut self, now: Instant, _: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        self.rtt = rtt.get();
        self.record(now, 1, 0);
    }

    fn on_congestion_event(&mut self, now: Instant, _: Instant, _: bool, lost_bytes: u64) {
        // Quinn batches loss in bytes. Estimate the packet count with path MTU.
        // A zero-byte report is ECN and contributes no lost packets.
        if lost_bytes != 0 {
            self.record(now, 0, lost_bytes.div_ceil(u64::from(self.mtu).max(1)));
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        if self.rtt.is_zero() {
            return self.initial_window();
        }
        // v1 uses 1.5 BDP and v2 uses 2 BDP, both compensated for loss.
        let half_bdps = if self.rate.version == Version::V1 {
            3
        } else {
            4
        };
        let rate = u128::from(self.rate.pacing_rate());
        let window = rate
            .saturating_mul(self.rtt.as_nanos())
            .saturating_mul(half_bdps)
            / 2_000_000_000;
        // Quinn disables its pacer for windows larger than u32::MAX.
        window.clamp(u128::from(self.min_window()), u128::from(u32::MAX)) as u64
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW.max(self.min_window())
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// Quinn fixes the factory before the QUIC handshake. Dispatch on the authenticated
// rate so the live connection can switch from BBR to Brutal without reconnecting.
#[derive(Clone)]
struct Negotiated {
    brutal: Brutal,
    bbr: Bbr,
}

impl Negotiated {
    fn active(&self) -> &dyn Controller {
        if self.brutal.rate.target.load(Relaxed) == 0 {
            &self.bbr
        } else {
            &self.brutal
        }
    }

    fn active_mut(&mut self) -> &mut dyn Controller {
        if self.brutal.rate.target.load(Relaxed) == 0 {
            &mut self.bbr
        } else {
            &mut self.brutal
        }
    }
}

impl Controller for Negotiated {
    fn on_sent(&mut self, now: Instant, bytes: u64, number: u64) {
        self.active_mut().on_sent(now, bytes, number);
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.active_mut().on_ack(now, sent, bytes, limited, rtt);
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, largest: Option<u64>) {
        self.active_mut()
            .on_end_acks(now, in_flight, limited, largest);
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.active_mut()
            .on_congestion_event(now, sent, persistent, lost);
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.bbr.on_mtu_update(mtu);
        self.brutal.on_mtu_update(mtu);
    }
    fn initial_window(&self) -> u64 {
        self.active().initial_window()
    }
    fn window(&self) -> u64 {
        self.active().window()
    }
    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        self.active().metrics()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(requested: u64, now: Instant) -> (Arc<BrutalConfig>, Brutal) {
        let rate = BrutalConfig::hysteria1(requested);
        let controller = rate
            .clone()
            .build(now, 1200)
            .into_any()
            .downcast::<Brutal>()
            .unwrap();
        (rate, *controller)
    }

    #[test]
    fn hy2_switches_live_controller_and_pacer_only_for_negotiated_fixed_upload() {
        let now = Instant::now();
        for (requested, peer, expected) in [
            (0, None, 0),
            (0, Some(0), 0),
            (0, Some(125_000), 0),
            (250_000, None, 0),
            (250_000, Some(0), 250_000),
            (250_000, Some(u64::MAX), 250_000),
            (250_000, Some(125_000), 125_000),
        ] {
            let rate = BrutalConfig::hysteria2(requested);
            let controller = rate.clone().build(now, 1200);
            let bbr_window = Bbr::new(Arc::new(BbrConfig::default()), 1200).initial_window();
            assert_eq!(controller.initial_window(), bbr_window);
            assert_eq!(rate.pacing_rate(), 0);
            rate.negotiate_hysteria2(peer);
            assert_eq!(rate.pacing_rate(), expected);
            assert_eq!(
                controller.window(),
                if expected == 0 {
                    bbr_window
                } else {
                    INITIAL_WINDOW
                }
            );
        }
    }

    #[test]
    fn hy2_uses_two_bdps_and_five_seconds_of_delivery_samples() {
        let now = Instant::now();
        let rate = BrutalConfig::hysteria2(100_000);
        rate.negotiate_hysteria2(Some(0));
        let mut cc = Brutal::new(rate, now, 1200);
        cc.rtt = Duration::from_millis(100);
        cc.record(now, 40, 10);
        cc.record(now + Duration::from_secs(4), 0, 0);
        assert_eq!(cc.window(), 25_000);
        cc.record(now + Duration::from_secs(5), 0, 0);
        assert_eq!(cc.window(), 20_000);
    }

    #[test]
    fn negotiation_changes_only_this_sessions_rate_and_window() {
        let now = Instant::now();
        let (rate, mut cc) = sender(1_000_000, now);
        let (other, _) = sender(1_000_000, now);
        assert_eq!(cc.window(), 10_240);
        cc.rtt = Duration::from_millis(100);
        assert_eq!(cc.window(), 150_000);
        rate.set_rate(125_000);
        assert_eq!(cc.window(), 18_750);
        assert_eq!(rate.pacing_rate(), 125_000);
        assert_eq!(other.pacing_rate(), 1_000_000);
        rate.set_rate(u64::MAX);
        assert_eq!(rate.pacing_rate(), 1_000_000);
    }

    #[test]
    fn delivery_samples_expire_and_compensation_is_bounded() {
        let now = Instant::now();
        let (rate, mut cc) = sender(900_000, now);
        cc.record(now, 45, 0);
        cc.on_congestion_event(now, now, false, 4 * 1200);
        assert_eq!(rate.pacing_rate(), 900_000); // 49 samples
        cc.on_congestion_event(now, now, false, 0); // ECN
        assert_eq!(rate.pacing_rate(), 900_000);
        cc.on_congestion_event(now, now, false, 1);
        assert_eq!(rate.pacing_rate(), 1_000_000); // 45 / 50
        let next = now + Duration::from_secs(3);
        cc.record(next, 0, 100);
        assert_eq!(rate.pacing_rate(), 1_125_000); // 80% floor
        cc.record(now + Duration::from_secs(7), 1, 0);
        assert_eq!(rate.pacing_rate(), 900_000);
    }

    #[test]
    fn window_preserves_progress_and_fits_quinns_pacer() {
        let now = Instant::now();
        let (rate, mut cc) = sender(u64::MAX, now);
        cc.record(now, 0, 50);
        cc.rtt = Duration::MAX;
        assert_eq!(rate.pacing_rate(), u64::MAX);
        assert_eq!(cc.window(), u64::from(u32::MAX));
        rate.set_rate(1);
        cc.rtt = Duration::from_nanos(1);
        cc.on_mtu_update(1400);
        assert_eq!(cc.window(), 2801);
    }
}
