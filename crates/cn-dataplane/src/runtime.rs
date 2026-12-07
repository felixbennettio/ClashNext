//! Atomic policy hot-reload (`ArcSwap`), DNS/Fake-IP integration, and stateful group/telemetry coordinator.

use crate::{
    anytls::AnyTlsUdp,
    bootstrap::{
        bind_protected_udp, connect_happy_eyeballs, BootstrapDns, NetworkScope, SocketProtector,
    },
    hysteria1::Hysteria1Udp,
    hysteria2::Hysteria2Udp,
    juicity::JuicityUdp,
    map_connect_error,
    masque::MasqueUdp,
    outbound::{
        hash_target_addr, ConfigError, DialFailure, OutboundTable, RouteAction, SelectionError,
        Socks5UdpSession, TargetAddr, TargetHost, MAX_CHAIN_HOPS,
    },
    prober::ProbeError,
    protocols::{
        bind_udp_matching, BoxStream, ShadowsocksUdpSession, ShadowsocksUpstream, TrojanUdpSession,
        UpstreamEndpoint, VlessUpstream, UDP_BUFFER_LEN,
    },
    snell::SnellUdp,
    ss2022::Shadowsocks2022Udp,
    telemetry::{
        now_unix_ms, ConnectionSnapshot, FailureKind, NodeLease, RuntimeEventKind, SessionGuard,
        Telemetry, TelemetrySnapshot, TrafficWindowSnapshot,
    },
    tuic::TuicUdp,
    vless_udp::VlessUdp,
    vmess::VmessUdp,
    wg_outbound::{OuterSocket, TunnelUdp},
    Host, Reply, Request,
};
use arc_swap::ArcSwap;
use cn_dns::{configured::SharedDns, resolver::webpki_root_store};
use cn_ir::model::{IrProfile, RoutingMode, RuleType};
use cn_rules::{
    cnrb::LoadError as CnrbLoadError, CatalogError, CompileError as RuleCompileError, Decision,
    Query, RuleCatalog, RuleTable,
};
use parking_lot::RwLock;
use rustls::RootCertStore;
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    io::{self as tokio_io, AsyncReadExt},
    net::UdpSocket,
    sync::mpsc,
    time::timeout,
};

const WG_OUTER_QUEUE: usize = 8;
const WG_OUTER_IO_TIMEOUT: Duration = Duration::from_secs(3);
const fn encode_routing_mode(mode: RoutingMode) -> u8 {
    match mode {
        RoutingMode::Rule => 0,
        RoutingMode::Global => 1,
        RoutingMode::Direct => 2,
    }
}

const fn decode_routing_mode(raw: u8) -> RoutingMode {
    match raw {
        1 => RoutingMode::Global,
        2 => RoutingMode::Direct,
        _ => RoutingMode::Rule,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineBackend {
    #[default]
    RustNative,
    Mihomo,
    SingBox,
    Xray,
}

const fn encode_engine_backend(engine: EngineBackend) -> u8 {
    match engine {
        EngineBackend::RustNative => 0,
        EngineBackend::Mihomo => 1,
        EngineBackend::SingBox => 2,
        EngineBackend::Xray => 3,
    }
}

const fn decode_engine_backend(raw: u8) -> EngineBackend {
    match raw {
        1 => EngineBackend::Mihomo,
        2 => EngineBackend::SingBox,
        3 => EngineBackend::Xray,
        _ => EngineBackend::RustNative,
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Rules(#[from] RuleCompileError),
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error(transparent)]
    Cnrb(#[from] CnrbLoadError),
    #[error(transparent)]
    Outbound(#[from] ConfigError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub struct CompiledPolicy {
    pub rules: Arc<RuleTable>,
    pub outbounds: Arc<OutboundTable>,
    can_drop: bool,
    first_domain_drop: Option<usize>,
}

impl CompiledPolicy {
    fn new(rules: Arc<RuleTable>, outbounds: Arc<OutboundTable>) -> Self {
        let mut can_drop = false;
        let mut first_domain_drop = None;
        for (i, (kind, target)) in rules.rule_targets().enumerate() {
            if outbounds.can_drop(target) {
                can_drop = true;
                if matches!(
                    kind,
                    RuleType::Domain
                        | RuleType::DomainSuffix
                        | RuleType::DomainKeyword
                        | RuleType::DomainRegex
                        | RuleType::Geosite
                        | RuleType::RuleSet
                ) {
                    first_domain_drop = Some(i);
                    break;
                }
            }
        }
        Self {
            rules,
            outbounds,
            can_drop,
            first_domain_drop,
        }
    }
}

pub(crate) enum UdpDispatch {
    Reply(Vec<u8>),
    SnellQuic(crate::snell::quic::Route),
}

pub(crate) enum UdpFlowTransport {
    Direct(UdpSocket),
    Socks5(Socks5UdpSession),
    Shadowsocks {
        upstream: ShadowsocksUpstream,
        server_addr: SocketAddr,
        protector: Option<SocketProtector>,
        host: Host,
        port: u16,
    },
    Trojan(TrojanUdpSession),
    Proxy(ProxyUdpSession),
    Tunnel(TunnelUdp),
}

pub(crate) enum ProxyUdpSession {
    #[cfg(feature = "direct_edition")]
    Bridge(ShadowsocksUdpSession, tokio::sync::watch::Receiver<()>),
    SnellQuic(crate::snell::quic::Session),
    Snell(SnellUdp),
    Vless(VlessUdp),
    Vmess(VmessUdp),
    Shadowsocks2022(Shadowsocks2022Udp),
    Hysteria1(Hysteria1Udp),
    Hysteria2(Hysteria2Udp),
    Masque(MasqueUdp),
    Tuic(TuicUdp),
    Juicity(JuicityUdp),
    AnyTls(AnyTlsUdp),
}

impl ProxyUdpSession {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        match self {
            #[cfg(feature = "direct_edition")]
            Self::Bridge(session, alive) => {
                crate::bridge::while_worker_alive(alive, session.send(payload)).await
            }
            Self::SnellQuic(session) => session.send(payload).await,
            Self::Snell(session) => session.send(payload).await,
            Self::Vmess(session) => session.send(payload).await,
            Self::Vless(session) => session.send(payload).await,
            Self::Shadowsocks2022(session) => session.send(payload).await,
            Self::Hysteria1(session) => session.send(payload).await,
            Self::Hysteria2(session) => session.send(payload).await,
            Self::Masque(session) => session.send(payload).await,
            Self::Tuic(session) => session.send(payload).await,
            Self::Juicity(session) => session.send(payload).await,
            Self::AnyTls(session) => session.send(payload).await,
        }
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        match self {
            #[cfg(feature = "direct_edition")]
            Self::Bridge(session, alive) => {
                crate::bridge::while_worker_alive(alive, async {
                    let mut buf = vec![0; UDP_BUFFER_LEN];
                    loop {
                        if let Some(payload) = session.recv(&mut buf).await? {
                            return Ok(payload.to_vec());
                        }
                    }
                })
                .await
            }
            Self::SnellQuic(session) => session.recv().await,
            Self::Snell(session) => session.recv().await,
            Self::Vmess(session) => session.recv().await,
            Self::Vless(session) => session.recv().await,
            Self::Shadowsocks2022(session) => session.recv().await,
            Self::Hysteria1(session) => session.recv().await,
            Self::Hysteria2(session) => session.recv().await,
            Self::Masque(session) => session.recv().await,
            Self::Tuic(session) => session.recv().await,
            Self::Juicity(session) => session.recv().await,
            Self::AnyTls(session) => session.recv().await,
        }
    }
}

enum WireGuardOuterTransport {
    Proxy(UdpFlowTransport),
    Shadowsocks(ShadowsocksUdpSession),
}

pub(crate) struct UdpFlow {
    pub(crate) transport: UdpFlowTransport,
    pub(crate) node: Option<String>,
    pub(crate) _leases: Vec<NodeLease>,
}

pub(crate) fn udp_target(host: &Host, port: u16) -> TargetAddr<'_> {
    let host = match host {
        Host::Ip(ip) => TargetHost::Ip(*ip),
        Host::Domain(name) => TargetHost::Domain(name),
    };
    TargetAddr { host, port }
}

pub struct ProxyRuntime {
    policy: ArcSwap<CompiledPolicy>,
    selections: RwLock<BTreeMap<String, String>>,
    dns: RwLock<Option<SharedDns>>,
    bootstrap: RwLock<Arc<BootstrapDns>>,
    scope: RwLock<NetworkScope>,
    protector: RwLock<Option<SocketProtector>>,
    tls_roots: RwLock<RootCertStore>,
    rule_assets: RwLock<(Option<PathBuf>, Option<PathBuf>, Option<PathBuf>)>,
    telemetry: Arc<Telemetry>,
    listener_addr: RwLock<Option<SocketAddr>>,
    mode: AtomicU8,
    engine: AtomicU8,
    sniff_enabled: AtomicBool,
    signed_rule_source: AtomicBool,
    supervised_outbounds: AtomicBool,
}
impl ProxyRuntime {
    pub fn new(rules: Arc<RuleTable>, outbounds: Arc<OutboundTable>) -> Arc<Self> {
        Self::new_with_roots(rules, outbounds, webpki_root_store())
    }

    pub fn new_with_roots(
        rules: Arc<RuleTable>,
        outbounds: Arc<OutboundTable>,
        roots: RootCertStore,
    ) -> Arc<Self> {
        let telemetry = Arc::new(Telemetry::new());
        telemetry.ensure_nodes(outbounds.proxy_node_names());
        let selections = outbounds.default_selections();
        Arc::new(Self {
            policy: ArcSwap::from_pointee(CompiledPolicy::new(rules, outbounds)),
            selections: RwLock::new(selections),
            dns: RwLock::new(None),
            bootstrap: RwLock::new(Arc::new(BootstrapDns::empty())),
            scope: RwLock::new(NetworkScope::Standard),
            protector: RwLock::new(None),
            tls_roots: RwLock::new(roots),
            rule_assets: RwLock::new((None, None, None)),
            telemetry,
            listener_addr: RwLock::new(None),
            mode: AtomicU8::new(encode_routing_mode(RoutingMode::Rule)),
            engine: AtomicU8::new(encode_engine_backend(EngineBackend::RustNative)),
            sniff_enabled: AtomicBool::new(false),
            signed_rule_source: AtomicBool::new(false),
            supervised_outbounds: AtomicBool::new(false),
        })
    }

    pub fn routing_mode(&self) -> RoutingMode {
        decode_routing_mode(self.mode.load(Ordering::Acquire))
    }

    pub fn set_routing_mode(&self, mode: RoutingMode) {
        let prev = self.mode.swap(encode_routing_mode(mode), Ordering::AcqRel);
        let prev_mode = decode_routing_mode(prev);
        if prev_mode != mode {
            self.telemetry.record_event(
                RuntimeEventKind::ModeChanged,
                "routing_mode",
                &format!(
                    "{} -> {}",
                    cn_client::routing_mode_slug(prev_mode),
                    cn_client::routing_mode_slug(mode)
                ),
            );
        }
    }

    pub fn engine_backend(&self) -> EngineBackend {
        decode_engine_backend(self.engine.load(Ordering::Acquire))
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn set_engine_backend(&self, engine: EngineBackend) {
        self.engine
            .store(encode_engine_backend(engine), Ordering::Release);
    }

    pub fn lock_supervised_outbounds(&self) {
        self.supervised_outbounds.store(true, Ordering::Release);
    }

    pub fn set_network_scope(&self, scope: NetworkScope) {
        *self.scope.write() = scope;
    }

    pub fn network_scope(&self) -> NetworkScope {
        *self.scope.read()
    }

    pub fn set_socket_protector(&self, protector: Option<SocketProtector>) {
        *self.protector.write() = protector;
    }

    pub fn socket_protector(&self) -> Option<SocketProtector> {
        self.protector.read().clone()
    }

    pub fn bootstrap_dns(&self) -> Arc<BootstrapDns> {
        Arc::clone(&self.bootstrap.read())
    }

    pub(crate) fn set_bootstrap_dns(&self, bootstrap: Arc<BootstrapDns>) {
        *self.bootstrap.write() = bootstrap;
    }

    pub fn set_rule_asset_paths(
        &self,
        rule_set_dir: Option<PathBuf>,
        geoip_path: Option<PathBuf>,
        geosite_path: Option<PathBuf>,
    ) {
        *self.rule_assets.write() = (rule_set_dir, geoip_path, geosite_path);
    }

    pub fn from_profile(profile: &IrProfile) -> Result<Arc<Self>, RuntimeError> {
        Self::from_profile_with_roots(profile, webpki_root_store())
    }

    pub fn from_profile_with_roots(
        profile: &IrProfile,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        let catalog = RuleCatalog::from_profile(profile, None, None, None)?;
        Self::from_profile_with_catalog_and_roots(profile, &catalog, roots)
    }

    pub fn from_profile_with_catalog_and_roots(
        profile: &IrProfile,
        catalog: &RuleCatalog,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::compile_profile(profile, catalog)?);
        let outbounds = Arc::new(OutboundTable::from_profile_with_roots(profile, &roots)?);
        let bootstrap = Arc::new(BootstrapDns::from_dns_config(&profile.dns, &roots));
        let runtime = Self::new_with_roots(rules, outbounds, roots);
        runtime.set_bootstrap_dns(bootstrap);
        runtime.set_routing_mode(profile.mode);
        Ok(runtime)
    }

    /// Builds a runtime whose rule table is backed directly by a memory-mapped
    /// `CNRB` v1 file (`memmap2::Mmap`), keeping 100k+ rule sets off dirty heap pages.
    pub fn from_profile_and_cnrb_mmap(
        profile: &IrProfile,
        cnrb_path: &Path,
        verify_sha256: bool,
    ) -> Result<Arc<Self>, RuntimeError> {
        Self::from_profile_and_cnrb_mmap_with_roots(
            profile,
            cnrb_path,
            verify_sha256,
            webpki_root_store(),
        )
    }

    pub fn from_profile_and_cnrb_mmap_with_roots(
        profile: &IrProfile,
        cnrb_path: &Path,
        verify_sha256: bool,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        let rules = RuleTable::mmap_cnrb(cnrb_path, verify_sha256)?;
        Self::from_profile_and_rules_with_roots(profile, rules, roots)
    }

    pub fn from_profile_and_rules_with_roots(
        profile: &IrProfile,
        rules: RuleTable,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        if profile.allow_lan {
            return Err(ConfigError::new("profile.allow-lan", "proxy requires loopback").into());
        }
        let outbounds = Arc::new(OutboundTable::from_all_outbounds_with_roots(
            profile, &roots,
        )?);
        Self::validate_rule_targets(&rules, &outbounds)?;
        let bootstrap = Arc::new(BootstrapDns::from_dns_config(&profile.dns, &roots));
        let runtime = Self::new_with_roots(Arc::new(rules), outbounds, roots);
        runtime.set_bootstrap_dns(bootstrap);
        runtime.set_routing_mode(profile.mode);
        Ok(runtime)
    }

    fn validate_rule_targets(
        rules: &RuleTable,
        outbounds: &OutboundTable,
    ) -> Result<(), ConfigError> {
        for (index, (_, target)) in rules.rule_targets().enumerate() {
            if !outbounds.has_target(target) {
                return Err(ConfigError::new(
                    format!("rules[{index}].target"),
                    "unknown rule target",
                ));
            }
        }
        Ok(())
    }

    /// Fix the source of routing rules before making this runtime available to controllers.
    pub fn require_signed_rule_updates(&self) {
        self.signed_rule_source.store(true, Ordering::Release);
    }

    fn allow_profile_reload(&self) -> Result<(), RuntimeError> {
        if self.supervised_outbounds.load(Ordering::Acquire) {
            return Err(ConfigError::new(
                "proxies",
                "profile reload cannot replace supervised external workers",
            )
            .into());
        }
        if self.signed_rule_source.load(Ordering::Acquire) {
            return Err(
                ConfigError::new("rules", "profile reload would replace signed rules").into(),
            );
        }
        Ok(())
    }

    /// Replace just the routing rules, preserving the compiled outbounds and active sessions.
    pub fn reload_rules(&self, rules: RuleTable) -> Result<(), RuntimeError> {
        // All policy writers serialize on this lock (including group selection).
        let _guard = self.selections.write();
        let outbounds = Arc::clone(&self.policy.load().outbounds);
        Self::validate_rule_targets(&rules, &outbounds)?;
        let hdr = rules.header();
        let rule_count = hdr.rule_count;
        let sha = hdr.sha256_hex();
        let short_sha = &sha[..12.min(sha.len())];
        self.policy
            .store(Arc::new(CompiledPolicy::new(Arc::new(rules), outbounds)));
        self.telemetry.record_event(
            RuntimeEventKind::RulesUpdated,
            "rules",
            &format!("rules={rule_count} sha256={short_sha}"),
        );
        Ok(())
    }

    pub fn from_profile_with_dns(
        profile: &IrProfile,
        dns: SharedDns,
    ) -> Result<Arc<Self>, RuntimeError> {
        let runtime = Self::from_profile(profile)?;
        runtime.attach_dns(Some(dns));
        Ok(runtime)
    }

    pub fn attach_dns(&self, dns: Option<SharedDns>) {
        #[cfg(feature = "direct_edition")]
        if let (Some(dns), Some(tail)) = (&dns, self.policy.load().outbounds.tail()) {
            let weak = Arc::downgrade(tail);
            let zone = tail.suffix.clone();
            dns.set_magic_lookup(Arc::new(move |name| {
                crate::tail::in_zone(name, &zone).then(|| {
                    weak.upgrade()
                        .map_or_else(Vec::new, |tail| tail.addresses(name))
                })
            }));
        }
        *self.dns.write() = dns;
    }

    pub fn dns(&self) -> Option<SharedDns> {
        self.dns.read().clone()
    }

    pub(crate) fn bind_listener(&self, listener: SocketAddr) -> io::Result<()> {
        self.policy.load().outbounds.ensure_not_listener(listener)?;
        *self.listener_addr.write() = Some(listener);
        Ok(())
    }

    /// Atomically compiles and swaps in a new `IrProfile` without interrupting
    /// active TCP sessions or dropping Fake-IP mappings. If validation fails,
    /// the previous snapshot and group selections remain untouched.
    pub fn reload_profile(&self, profile: &IrProfile) -> Result<(), RuntimeError> {
        let (rs_dir, geoip, geosite) = self.rule_assets.read().clone();
        let catalog = RuleCatalog::from_profile(
            profile,
            rs_dir.as_deref(),
            geoip.as_deref(),
            geosite.as_deref(),
        )?;
        self.reload_profile_with_catalog(profile, &catalog)
    }

    pub fn reload_profile_with_catalog(
        &self,
        profile: &IrProfile,
        catalog: &RuleCatalog,
    ) -> Result<(), RuntimeError> {
        self.allow_profile_reload()?;
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::compile_profile(profile, catalog)?);
        let outbounds = {
            let roots = self.tls_roots.read();
            Arc::new(OutboundTable::from_profile_with_roots(profile, &roots)?)
        };
        self.swap_compiled_policy(profile, rules, outbounds)
    }

    /// Atomically swaps in a memory-mapped `CNRB` v1 rule table and updated outbounds.
    pub fn reload_profile_and_cnrb_mmap(
        &self,
        profile: &IrProfile,
        cnrb_path: &Path,
        verify_sha256: bool,
    ) -> Result<(), RuntimeError> {
        self.allow_profile_reload()?;
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::mmap_cnrb(cnrb_path, verify_sha256)?);
        let outbounds = {
            let roots = self.tls_roots.read();
            Arc::new(OutboundTable::from_all_outbounds_with_roots(
                profile, &roots,
            )?)
        };
        Self::validate_rule_targets(&rules, &outbounds)?;
        self.swap_compiled_policy(profile, rules, outbounds)
    }

    fn swap_compiled_policy(
        &self,
        profile: &IrProfile,
        rules: Arc<RuleTable>,
        outbounds: Arc<OutboundTable>,
    ) -> Result<(), RuntimeError> {
        #[cfg(feature = "direct_edition")]
        if self.policy.load().outbounds.tail().is_some() {
            return Err(ConfigError::new(
                "tail-control",
                "restart the control session to change profiles",
            )
            .into());
        }
        if let Some(bound) = *self.listener_addr.read() {
            outbounds.ensure_not_listener(bound)?;
        }
        self.telemetry.ensure_nodes(outbounds.proxy_node_names());
        let next_bootstrap = {
            let roots = self.tls_roots.read();
            Arc::new(BootstrapDns::from_dns_config(&profile.dns, &roots))
        };
        {
            let mut selections = self.selections.write();
            let mut next = outbounds.default_selections();
            for (group, previous_member) in selections.iter() {
                if outbounds.validate_selection(group, previous_member).is_ok() {
                    if profile
                        .find_group(group)
                        .map_or(true, |ir_group| ir_group.selected.is_none())
                    {
                        next.insert(group.clone(), previous_member.clone());
                    }
                }
            }
            *selections = next;
            *self.bootstrap.write() = next_bootstrap;
            self.set_routing_mode(profile.mode);
            let rule_count = rules.header().rule_count;
            let node_count = outbounds.proxy_node_names().count();
            self.policy
                .store(Arc::new(CompiledPolicy::new(rules, outbounds)));
            self.telemetry.record_event(
                RuntimeEventKind::ProfileReloaded,
                "profile",
                &format!(
                    "nodes={} groups={} rules={}",
                    node_count,
                    profile.groups.len(),
                    rule_count
                ),
            );
        }
        Ok(())
    }

    pub fn rules(&self) -> Arc<RuleTable> {
        Arc::clone(&self.policy.load().rules)
    }

    /// Shrinks dynamic in-memory caches (Fake-IP pool and traffic ring buffer) in response to
    /// OS memory-pressure notifications (`NEPacketTunnelProvider` / `onTrimMemory`).
    pub fn on_memory_warning(&self) -> usize {
        let dns_evicted = self
            .dns
            .read()
            .as_ref()
            .map_or(0, SharedDns::on_memory_warning);
        let bootstrap_evicted = self.bootstrap.read().shrink_on_memory_warning();
        let total = dns_evicted
            .saturating_add(bootstrap_evicted)
            .saturating_add(self.telemetry.shrink_on_memory_warning());
        self.telemetry.record_event(
            RuntimeEventKind::MemoryWarning,
            "memory_pressure",
            &format!("evicted={total}"),
        );
        total
    }

    pub fn set_sniff_enabled(&self, enabled: bool) {
        self.sniff_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn sniff_enabled(&self) -> bool {
        self.sniff_enabled.load(Ordering::Relaxed)
    }

    pub fn active_connections(&self) -> Vec<ConnectionSnapshot> {
        self.telemetry.active_connections_list()
    }

    pub fn close_connection(&self, id: u64) -> bool {
        self.telemetry.close_connection(id)
    }

    pub fn close_all_connections(&self) -> usize {
        self.telemetry.close_all_connections()
    }

    pub fn sample_traffic(&self) -> TrafficWindowSnapshot {
        self.telemetry.sample_traffic_window()
    }

    pub fn refresh_traffic_rates(&self) -> TrafficWindowSnapshot {
        self.telemetry.refresh_traffic_rates()
    }

    pub(crate) fn policy_arc(&self) -> Arc<CompiledPolicy> {
        self.policy.load_full()
    }

    pub(crate) fn tls_roots_clone(&self) -> RootCertStore {
        self.tls_roots.read().clone()
    }

    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.dns
            .read()
            .as_ref()
            .and_then(|d| d.lookup_fake_ip_domain(ip))
            .is_some()
    }

    pub(crate) fn primary_candidate_leaf(
        &self,
        policy: &CompiledPolicy,
        target_name: &str,
    ) -> Option<String> {
        let selections = self.selections.read();
        policy
            .outbounds
            .resolve_candidates(target_name, &selections, &self.telemetry)
            .into_iter()
            .find(|(_, action)| action.upstream_endpoint().is_some())
            .map(|(name, _)| name.to_owned())
    }

    /// Classify an opening packet without I/O, before smoltcp can ACK it or DNS hijack can answer.
    pub(crate) fn drop_tun_open(
        &self,
        destination: SocketAddr,
        src_port: u16,
        network: &str,
    ) -> bool {
        let mode = self.routing_mode();
        if mode == RoutingMode::Direct {
            return false;
        }
        let policy = self.policy.load();
        if mode == RoutingMode::Rule && !policy.can_drop {
            return false;
        }
        if mode == RoutingMode::Global && !policy.outbounds.can_drop("GLOBAL") {
            return false;
        }
        let domain = {
            let dns_guard = self.dns.read();
            dns_guard
                .as_ref()
                .and_then(|d| d.lookup_fake_ip_domain(destination.ip()))
        };
        let target: &str = match mode {
            RoutingMode::Global => "GLOBAL",
            RoutingMode::Direct => return false,
            RoutingMode::Rule => {
                let address = if domain.is_some() {
                    None
                } else {
                    Some(destination.ip())
                };
                let Decision::Matched { target, .. } = policy.rules.evaluate(&Query {
                    domain: domain.as_deref(),
                    destination: address,
                    dst_port: Some(destination.port()),
                    src_port: Some(src_port),
                    network: Some(network),
                    ..Query::default()
                }) else {
                    return false;
                };
                if !policy.outbounds.can_drop(target) {
                    return false;
                }
                target
            }
        };
        let host = domain
            .as_deref()
            .map_or(TargetHost::Ip(destination.ip()), TargetHost::Domain);
        let hash = hash_target_addr(TargetAddr {
            host,
            port: destination.port(),
        });
        let candidates = {
            let selections = self.selections.read();
            policy
                .outbounds
                .resolve_candidates_hashed(target, &selections, &self.telemetry, hash)
        };
        let drop = candidates
            .into_iter()
            .find(|(_, action)| network != "udp" || action.supports_udp())
            .is_some_and(|(_, action)| matches!(action, RouteAction::RejectDrop));
        if drop {
            self.telemetry.record_rejected();
        }
        drop
    }

    /// A raw-IP client may wait for CONNECT success before sending SNI. With a pending
    /// domain drop, require those bytes before acknowledging rather than bypassing the rule.
    pub(crate) fn sniff_reply_policy(&self, request: &Request, src_port: u16) -> (bool, bool) {
        let Host::Ip(ip) = &request.host else {
            return (false, false);
        };
        let policy = self.policy.load();
        match self.routing_mode() {
            RoutingMode::Direct => return (false, false),
            RoutingMode::Global => return (policy.outbounds.can_drop("GLOBAL"), false),
            RoutingMode::Rule => {}
        }
        if !policy.can_drop {
            return (false, false);
        }
        let decision = policy.rules.evaluate(&Query {
            destination: Some(*ip),
            dst_port: Some(request.port),
            src_port: Some(src_port),
            network: Some("tcp"),
            ..Query::default()
        });
        let Decision::Matched { index, target, .. } = decision else {
            return (true, policy.first_domain_drop.is_some());
        };
        let require_prefix = policy.first_domain_drop.is_some_and(|i| i < index);
        (
            require_prefix || policy.outbounds.can_drop(target),
            require_prefix,
        )
    }

    pub(crate) async fn dial_named_target(
        &self,
        policy: &CompiledPolicy,
        target_name: &str,
        target_addr: TargetAddr<'_>,
    ) -> Result<(BoxStream, Option<String>, Vec<NodeLease>), ProbeError> {
        let hash_key = hash_target_addr(target_addr);
        let candidates = {
            let selections = self.selections.read();
            policy.outbounds.resolve_candidates_hashed(
                target_name,
                &selections,
                &self.telemetry,
                hash_key,
            )
        };
        #[cfg(feature = "direct_edition")]
        let candidates = policy.outbounds.isolate_tail(candidates, target_addr, None);
        if candidates.is_empty() {
            return Err(ProbeError::Rejected);
        }
        let dns = self.dns.read().clone();
        let mut saw_reject = false;
        for (node_name, action) in candidates {
            match action {
                RouteAction::RejectDrop => return Err(ProbeError::Rejected),
                RouteAction::Reject => {
                    saw_reject = true;
                }
                RouteAction::Direct => {
                    let scope = self.network_scope();
                    let listener = *self.listener_addr.read();
                    let ips = match target_addr.host {
                        TargetHost::Ip(ip) => vec![ip],
                        TargetHost::Domain(name) => {
                            if name
                                .strip_suffix('.')
                                .unwrap_or(name)
                                .eq_ignore_ascii_case("localhost")
                            {
                                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
                            } else if let Some(dns_handle) = dns.as_ref() {
                                let ip = dns_handle
                                    .resolve_ip_for_routing(name)
                                    .await
                                    .ok()
                                    .flatten()
                                    .ok_or(ProbeError::ConnectFailed)?;
                                vec![ip]
                            } else {
                                let resolved = self
                                    .bootstrap_dns()
                                    .resolve(name, scope)
                                    .await
                                    .map_err(|_| ProbeError::ConnectFailed)?;
                                if resolved.is_empty() {
                                    return Err(ProbeError::ConnectFailed);
                                }
                                resolved
                            }
                        }
                    };
                    let allowed: Vec<SocketAddr> = ips
                        .into_iter()
                        .filter(|&ip| scope.allows_direct_ip(ip, target_addr.port, listener))
                        .map(|ip| SocketAddr::new(ip, target_addr.port))
                        .collect();
                    if allowed.is_empty() {
                        return Err(ProbeError::Rejected);
                    }
                    let protector = self.socket_protector();
                    if let Ok(tcp) = connect_happy_eyeballs(&allowed, protector.as_ref()).await {
                        return Ok((Box::new(tcp), None, Vec::new()));
                    }
                }
                _ => {
                    if let Ok((stream, _, leases)) = self
                        .dial_route_action(policy, node_name, action, target_addr, None, 1)
                        .await
                    {
                        return Ok((stream, Some(node_name.to_owned()), leases));
                    }
                }
            }
        }
        if saw_reject {
            Err(ProbeError::Rejected)
        } else {
            Err(ProbeError::ConnectFailed)
        }
    }

    pub fn select_group(&self, group: &str, member: &str) -> Result<(), SelectionError> {
        let mut selections = self.selections.write();
        let policy = self.policy.load_full();
        policy.outbounds.validate_selection(group, member)?;
        if selections
            .get(group)
            .is_some_and(|current| current.as_str() == member)
        {
            return Ok(());
        }
        let outbounds = policy.outbounds.refresh_wireguard_detours(group);
        selections.insert(group.to_owned(), member.to_owned());
        if let Some(outbounds) = outbounds {
            self.policy.store(Arc::new(CompiledPolicy {
                rules: Arc::clone(&policy.rules),
                outbounds: Arc::new(outbounds),
                can_drop: policy.can_drop,
                first_domain_drop: policy.first_domain_drop,
            }));
        }
        self.telemetry
            .record_event(RuntimeEventKind::GroupSelected, group, member);
        Ok(())
    }

    pub fn record_probe_rtt(&self, node: &str, rtt: Duration) {
        self.telemetry.record_probe_rtt(node, rtt);
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let selections = self.selections.read().clone();
        self.telemetry.snapshot(selections)
    }

    pub fn proxies_json(&self) -> serde_json::Map<String, serde_json::Value> {
        let snap = self.snapshot();
        let policy = self.policy.load();
        policy
            .outbounds
            .describe_proxies(&snap.selections, &self.telemetry, &snap)
    }

    pub fn snapshot_v2_typed(&self, tun_active: bool) -> cn_client::RuntimeSnapshotV2 {
        let sampled_unix_ms = now_unix_ms();
        let traffic_win = self.telemetry.refresh_traffic_rates();
        let snap = self.snapshot();
        let policy = self.policy.load();
        let listen_addr = (*self.listener_addr.read()).map(|a| a.to_string());
        let dns_opt = self.dns.read().clone();
        let fake_ip_pool = dns_opt.as_ref().map(|d| {
            let usage = d.fake_pool_usage();
            cn_client::FakeIpPoolSnapshotV2 {
                ipv4_used: usage[0],
                ipv4_capacity: usage[1],
                ipv6_used: usage[2],
                ipv6_capacity: usage[3],
            }
        });
        let network_scope = match self.network_scope() {
            NetworkScope::Standard => "standard",
            NetworkScope::LoopbackSandbox => "loopback_sandbox",
        };
        let engine = match self.engine_backend() {
            EngineBackend::RustNative => "rust-native",
            EngineBackend::Mihomo => "mihomo",
            EngineBackend::SingBox => "sing-box",
            EngineBackend::Xray => "xray",
        };
        let (group_order, groups) = policy
            .outbounds
            .snapshot_groups_v2(&snap.selections, &self.telemetry);
        let nodes = policy.outbounds.snapshot_nodes_v2(&snap);
        let connections = self
            .telemetry
            .active_connections_list()
            .into_iter()
            .map(|c| cn_client::ConnectionSnapshotV2 {
                id: c.id,
                started_unix_ms: c.started_unix_ms,
                network: c.network,
                source_port: c.source_port,
                destination_ip: c.destination_ip,
                destination_port: c.destination_port,
                host: c.host,
                rule: c.rule,
                rule_index: c.rule_index,
                rule_kind: c.rule_kind,
                dns_status: c.dns_status,
                chains: c.chains,
                upload: c.upload,
                download: c.download,
                upload_bps: c.upload_bps,
                download_bps: c.download_bps,
            })
            .collect();
        let history = traffic_win
            .history
            .into_iter()
            .map(|s| cn_client::TrafficSampleV2 {
                unix_sec: s.unix_sec,
                up_bps: s.up_bps,
                down_bps: s.down_bps,
            })
            .collect();

        cn_client::RuntimeSnapshotV2 {
            schema_version: cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            origin: "live_runtime".to_string(),
            status: "ok".to_string(),
            sampled_unix_ms,
            mode: cn_client::routing_mode_slug(self.routing_mode()).to_string(),
            engine: engine.to_string(),
            rule_count: policy.rules.header().rule_count,
            takeover: cn_client::TakeoverSnapshotV2 {
                proxy_listening: listen_addr.is_some(),
                listen_addr,
                tun_active,
                network_scope: network_scope.to_string(),
                dns_enabled: dns_opt.is_some(),
                sniff_enabled: self.sniff_enabled(),
                fake_ip_pool,
            },
            traffic: cn_client::TrafficSnapshotV2 {
                up_bps: traffic_win.up_bps,
                down_bps: traffic_win.down_bps,
                bytes_uploaded: snap.bytes_uploaded,
                bytes_downloaded: snap.bytes_downloaded,
                history,
            },
            counts: cn_client::CountsSnapshotV2 {
                active_connections: snap.active_connections,
                total_connections: snap.total_connections,
                direct_connections: snap.direct_connections,
                proxied_connections: snap.proxied_connections,
                rejected_connections: snap.rejected_connections,
            },
            groups,
            group_order,
            nodes,
            connections,
            events: self.telemetry.events_snapshot(),
        }
    }

    pub fn snapshot_v2(&self, tun_active: bool) -> serde_json::Value {
        serde_json::to_value(self.snapshot_v2_typed(tun_active)).unwrap_or_else(|_| {
            serde_json::json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "live_runtime",
                "status": "error"
            })
        })
    }

    pub fn trace_live_typed(
        &self,
        target: &str,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> cn_client::RouteTraceV2 {
        let make_err = |category: &str| cn_client::RouteTraceV2 {
            schema_version: cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            origin: "live_runtime".to_string(),
            status: "error".to_string(),
            profile_id: None,
            input: None,
            mode: None,
            dns_step: None,
            rule_step: None,
            group_hops: Vec::new(),
            outbound_chain: Vec::new(),
            final_action: None,
            error: Some(cn_client::ContractErrorV2 {
                category: category.to_string(),
            }),
        };

        let policy = self.policy.load();
        let selections = self.selections.read().clone();
        let dns = self.dns.read().clone();
        let mode = self.routing_mode();
        let mode_str = cn_client::routing_mode_slug(mode).to_string();

        if let Some(id) = conn_id {
            let Some(conn) = self.telemetry.find_connection(id) else {
                return make_err("connection_not_found");
            };
            let target_str = if !conn.host.is_empty() {
                conn.host.clone()
            } else {
                conn.destination_ip.clone().unwrap_or_default()
            };
            let dns_status_str = conn.dns_status.clone().unwrap_or_else(|| {
                if conn.host.is_empty() {
                    "numeric_ip".to_string()
                } else {
                    "domain_passthrough".to_string()
                }
            });
            let mapped_fake_ip = if !conn.host.is_empty() {
                dns.as_ref()
                    .and_then(|d| d.peek_domain_fake_ip(&conn.host))
                    .map(|f| f.to_string())
            } else {
                None
            };
            let dns_step = cn_client::TraceDnsStepV2 {
                status: dns_status_str.clone(),
                recovered_domain: (dns_status_str == "fake_ip_recovered")
                    .then(|| conn.host.clone()),
                mapped_fake_ip,
                resolved_ip: conn.destination_ip.clone(),
            };
            let rule_step =
                if conn.rule_index.is_none() && matches!(conn.rule.as_str(), "GLOBAL" | "DIRECT") {
                    cn_client::TraceRuleStepV2 {
                        status: "bypassed_by_mode".to_string(),
                        rule_index: None,
                        kind: None,
                        target: Some(conn.rule.clone()),
                    }
                } else {
                    cn_client::TraceRuleStepV2 {
                        status: "matched".to_string(),
                        rule_index: conn.rule_index,
                        kind: conn.rule_kind.clone(),
                        target: conn.chains.last().cloned(),
                    }
                };
            let leaf = conn.chains.first().map(String::as_str).unwrap_or("DIRECT");
            let (outbound_chain, final_action) =
                policy
                    .outbounds
                    .build_outbound_chain_v2(leaf, &selections, &self.telemetry, 0);
            return cn_client::RouteTraceV2 {
                schema_version: cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                origin: "live_runtime".to_string(),
                status: "ok".to_string(),
                profile_id: None,
                input: Some(cn_client::TraceInputV2 {
                    target: target_str,
                    domain: (!conn.host.is_empty()).then(|| conn.host.clone()),
                    ip: conn.destination_ip,
                    port: Some(conn.destination_port),
                    network: conn.network,
                    process: None,
                    connection_id: Some(conn.id),
                }),
                mode: Some(mode_str),
                dns_step: Some(dns_step),
                rule_step: Some(rule_step),
                group_hops: conn.group_hops,
                outbound_chain,
                final_action,
                error: None,
            };
        }

        if target.is_empty()
            || target.len() > 255
            || target.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return make_err("invalid_query");
        }
        let net_str = match network {
            None => "tcp",
            Some(n) if matches!(n, "tcp" | "udp") => n,
            Some(_) => return make_err("invalid_query"),
        };
        let parsed_target_ip = target.parse::<IpAddr>().ok();
        if parsed_target_ip.is_some() && ip.is_some() && parsed_target_ip != ip {
            return make_err("invalid_query");
        }

        let (domain_owned, effective_ip, dns_step) = match parsed_target_ip {
            Some(raw_ip) => match dns.as_ref().and_then(|d| d.peek_fake_ip_domain(raw_ip)) {
                Some(recovered) => (
                    Some(recovered.clone()),
                    None,
                    cn_client::TraceDnsStepV2 {
                        status: "fake_ip_recovered".to_string(),
                        recovered_domain: Some(recovered),
                        mapped_fake_ip: Some(raw_ip.to_string()),
                        resolved_ip: None,
                    },
                ),
                None => (
                    None,
                    Some(raw_ip),
                    cn_client::TraceDnsStepV2 {
                        status: "numeric_ip".to_string(),
                        recovered_domain: None,
                        mapped_fake_ip: None,
                        resolved_ip: Some(raw_ip.to_string()),
                    },
                ),
            },
            None => {
                let cached_fake = dns.as_ref().and_then(|d| d.peek_domain_fake_ip(target));
                let synth_ip = ip.or_else(|| {
                    target
                        .strip_suffix('.')
                        .unwrap_or(target)
                        .eq_ignore_ascii_case("localhost")
                        .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST))
                });
                let status = if synth_ip.is_some() {
                    "dns_resolved"
                } else if cached_fake.is_some() {
                    "fake_ip_cached"
                } else {
                    "domain_passthrough"
                };
                (
                    Some(target.to_owned()),
                    synth_ip,
                    cn_client::TraceDnsStepV2 {
                        status: status.to_string(),
                        recovered_domain: None,
                        mapped_fake_ip: cached_fake.map(|f| f.to_string()),
                        resolved_ip: synth_ip.map(|i| i.to_string()),
                    },
                )
            }
        };

        #[cfg(feature = "direct_edition")]
        let effective_ip = match (
            effective_ip,
            domain_owned.as_deref(),
            policy.outbounds.tail(),
        ) {
            (None, Some(name), Some(tail)) if tail.owns_name(name) => {
                tail.addresses(name).first().copied()
            }
            _ => effective_ip,
        };

        let hash_port = port.unwrap_or(443);
        let hash_key = match (domain_owned.as_deref(), effective_ip) {
            (Some(name), _) => hash_target_addr(TargetAddr {
                host: TargetHost::Domain(name),
                port: hash_port,
            }),
            (None, Some(addr)) => hash_target_addr(TargetAddr {
                host: TargetHost::Ip(addr),
                port: hash_port,
            }),
            (None, None) => 0,
        };

        let (rule_step, group_hops, outbound_chain, final_action) = match mode {
            RoutingMode::Direct => (
                cn_client::TraceRuleStepV2 {
                    status: "bypassed_by_mode".to_string(),
                    rule_index: None,
                    kind: None,
                    target: Some("DIRECT".to_string()),
                },
                Vec::new(),
                Vec::new(),
                Some("direct".to_string()),
            ),
            RoutingMode::Global => {
                let (ghops, leaf_opt) = policy.outbounds.resolve_live_group_hops(
                    "GLOBAL",
                    &selections,
                    &self.telemetry,
                    hash_key,
                );
                let (ochain, action) = match leaf_opt {
                    Some((leaf, _)) => policy.outbounds.build_outbound_chain_v2(
                        leaf,
                        &selections,
                        &self.telemetry,
                        hash_key,
                    ),
                    None => (Vec::new(), None),
                };
                (
                    cn_client::TraceRuleStepV2 {
                        status: "bypassed_by_mode".to_string(),
                        rule_index: None,
                        kind: None,
                        target: Some("GLOBAL".to_string()),
                    },
                    ghops,
                    ochain,
                    action,
                )
            }
            RoutingMode::Rule => {
                let q = Query {
                    domain: domain_owned.as_deref(),
                    destination: effective_ip,
                    dst_port: port,
                    process_name: process,
                    network: Some(net_str),
                    ..Query::default()
                };
                match policy.rules.evaluate(&q) {
                    Decision::Matched {
                        index,
                        kind,
                        target: rule_target,
                    } => {
                        let (ghops, leaf_opt) = policy.outbounds.resolve_live_group_hops(
                            rule_target,
                            &selections,
                            &self.telemetry,
                            hash_key,
                        );
                        let (ochain, action) = match leaf_opt {
                            Some((leaf, _)) => policy.outbounds.build_outbound_chain_v2(
                                leaf,
                                &selections,
                                &self.telemetry,
                                hash_key,
                            ),
                            None => (Vec::new(), None),
                        };
                        (
                            cn_client::TraceRuleStepV2 {
                                status: "matched".to_string(),
                                rule_index: Some(index),
                                kind: Some(cn_client::rule_type_slug(kind)),
                                target: Some(rule_target.to_string()),
                            },
                            ghops,
                            ochain,
                            action,
                        )
                    }
                    Decision::NeedsAddress { index } => (
                        cn_client::TraceRuleStepV2 {
                            status: "needs_address".to_string(),
                            rule_index: Some(index),
                            kind: None,
                            target: None,
                        },
                        Vec::new(),
                        Vec::new(),
                        None,
                    ),
                    Decision::NoMatch => (
                        cn_client::TraceRuleStepV2 {
                            status: "no_match".to_string(),
                            rule_index: None,
                            kind: None,
                            target: None,
                        },
                        Vec::new(),
                        Vec::new(),
                        None,
                    ),
                }
            }
        };

        cn_client::RouteTraceV2 {
            schema_version: cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
            origin: "live_runtime".to_string(),
            status: "ok".to_string(),
            profile_id: None,
            input: Some(cn_client::TraceInputV2 {
                target: target.to_string(),
                domain: domain_owned,
                ip: effective_ip.map(|i| i.to_string()),
                port,
                network: net_str.to_string(),
                process: process.map(str::to_owned),
                connection_id: None,
            }),
            mode: Some(mode_str),
            dns_step: Some(dns_step),
            rule_step: Some(rule_step),
            group_hops,
            outbound_chain,
            final_action,
            error: None,
        }
    }

    pub fn trace_live(
        &self,
        target: &str,
        ip: Option<IpAddr>,
        port: Option<u16>,
        network: Option<&str>,
        process: Option<&str>,
        conn_id: Option<u64>,
    ) -> serde_json::Value {
        serde_json::to_value(self.trace_live_typed(target, ip, port, network, process, conn_id))
            .unwrap_or_else(|_| {
                serde_json::json!({
                    "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                    "origin": "live_runtime",
                    "status": "error",
                    "error": { "category": "serialization_failed" }
                })
            })
    }

    pub(crate) fn telemetry(&self) -> &Arc<Telemetry> {
        &self.telemetry
    }

    pub(crate) async fn connect_request(
        &self,
        request: Request,
        src_port: u16,
        guard: &mut SessionGuard,
    ) -> Result<(BoxStream, Option<SocketAddr>), Reply> {
        self.connect_request_with_sniff(request, None, src_port, guard)
            .await
    }

    pub(crate) async fn connect_request_with_sniff(
        &self,
        request: Request,
        sniffed_domain: Option<&str>,
        src_port: u16,
        guard: &mut SessionGuard,
    ) -> Result<(BoxStream, Option<SocketAddr>), Reply> {
        let policy = self.policy.load_full();
        let dns = self.dns.read().clone();

        // Step 1: Recover Fake-IP domain first; otherwise enrich raw-IP connections with
        // sniffed TLS SNI / HTTP Host while preserving the original IP for CIDR/Direct.
        let (domain_owned, mut destination, mut dns_status): (
            Option<String>,
            Option<IpAddr>,
            &'static str,
        ) = match request.host {
            Host::Ip(ip) => match dns.as_ref().and_then(|d| d.lookup_fake_ip_domain(ip)) {
                Some(recovered) => (Some(recovered), None, "fake_ip_recovered"),
                None => match sniffed_domain {
                    Some(sniffed) => (Some(sniffed.to_owned()), Some(ip), "numeric_ip"),
                    None => (None, Some(ip), "numeric_ip"),
                },
            },
            Host::Domain(name) => {
                let ip = name
                    .strip_suffix('.')
                    .unwrap_or(&name)
                    .eq_ignore_ascii_case("localhost")
                    .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let status = if ip.is_some() {
                    "dns_resolved"
                } else {
                    "domain_passthrough"
                };
                (Some(name), ip, status)
            }
        };
        let domain = domain_owned.as_deref();
        #[cfg(feature = "direct_edition")]
        if let (Some(name), Some(tail)) = (domain, policy.outbounds.tail()) {
            if tail.owns_name(name) && destination.is_none() {
                destination = Some(*tail.addresses(name).first().ok_or(Reply::HostUnreachable)?);
            }
        }

        let (target, rule_label, rule_index_opt, rule_kind_opt): (
            &str,
            String,
            Option<usize>,
            Option<String>,
        ) = match self.routing_mode() {
            RoutingMode::Direct => ("DIRECT", "DIRECT".to_string(), None, None),
            RoutingMode::Global => ("GLOBAL", "GLOBAL".to_string(), None, None),
            RoutingMode::Rule => {
                let mut decision = policy.rules.evaluate(&Query {
                    domain,
                    destination,
                    dst_port: Some(request.port),
                    src_port: Some(src_port),
                    network: Some("tcp"),
                    ..Query::default()
                });

                // Step 2: Route-isolated on-demand DNS resolution when an IP-CIDR rule requires an address.
                if matches!(decision, Decision::NeedsAddress { .. }) {
                    let (Some(domain_name), Some(dns_handle)) = (domain, dns.as_ref()) else {
                        self.telemetry.record_rejected();
                        return Err(Reply::NotAllowed);
                    };
                    match dns_handle.resolve_ip_for_routing(domain_name).await {
                        Ok(Some(resolved_ip)) => {
                            destination = Some(resolved_ip);
                            if dns_status == "domain_passthrough" {
                                dns_status = "dns_resolved";
                            }
                            decision = policy.rules.evaluate(&Query {
                                domain,
                                destination,
                                dst_port: Some(request.port),
                                src_port: Some(src_port),
                                network: Some("tcp"),
                                ..Query::default()
                            });
                        }
                        Ok(None) | Err(_) => {
                            self.telemetry.record_event(
                                RuntimeEventKind::DnsError,
                                domain_name,
                                "resolution_failed",
                            );
                            self.telemetry.record_rejected();
                            return Err(Reply::HostUnreachable);
                        }
                    }
                }

                let Decision::Matched {
                    index: rule_idx,
                    kind: rule_kind,
                    target,
                } = decision
                else {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                };
                let kind_name = cn_client::rule_type_slug(rule_kind);
                let label = format!("{kind_name}[{rule_idx}]");
                (target, label, Some(rule_idx), Some(kind_name))
            }
        };

        let target_addr = match (domain, destination) {
            (Some(name), _) => TargetAddr {
                host: TargetHost::Domain(name),
                port: request.port,
            },
            (None, Some(ip)) => TargetAddr {
                host: TargetHost::Ip(ip),
                port: request.port,
            },
            (None, None) => {
                self.telemetry.record_rejected();
                return Err(Reply::HostUnreachable);
            }
        };
        let hash_key = hash_target_addr(target_addr);

        let (group_hops, candidates) = {
            let selections = self.selections.read();
            let (hops, _) = policy.outbounds.resolve_live_group_hops(
                target,
                &selections,
                &self.telemetry,
                hash_key,
            );
            let cands = policy.outbounds.resolve_candidates_hashed(
                target,
                &selections,
                &self.telemetry,
                hash_key,
            );
            (hops, cands)
        };
        #[cfg(feature = "direct_edition")]
        let candidates = policy
            .outbounds
            .isolate_tail(candidates, target_addr, destination);
        if candidates.is_empty() {
            self.telemetry.record_rejected();
            return Err(Reply::NotAllowed);
        }

        let mut last_failure = Reply::NotAllowed;
        for (node_name, action) in candidates {
            match action {
                RouteAction::RejectDrop => {
                    self.telemetry.record_rejected();
                    // Both stream ingress paths own the handshake timeout and cancellation.
                    // Keeping this future idle emits neither a protocol reply nor an early FIN.
                    return std::future::pending().await;
                }
                RouteAction::Reject => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let scope = self.network_scope();
                    let listener = *self.listener_addr.read();
                    let resolved_ips = match (destination, domain, dns.as_ref()) {
                        (Some(ip), _, _) => vec![ip],
                        (None, Some(name), Some(dns_handle)) => {
                            match dns_handle.resolve_ip_for_routing(name).await {
                                Ok(Some(ip)) => {
                                    if dns_status == "domain_passthrough" {
                                        dns_status = "dns_resolved";
                                    }
                                    vec![ip]
                                }
                                Ok(None) | Err(_) => {
                                    self.telemetry.record_event(
                                        RuntimeEventKind::DnsError,
                                        name,
                                        "resolution_failed",
                                    );
                                    self.telemetry.record_rejected();
                                    return Err(Reply::HostUnreachable);
                                }
                            }
                        }
                        (None, Some(name), None) => {
                            match self.bootstrap_dns().resolve(name, scope).await {
                                Ok(ips) if !ips.is_empty() => {
                                    if dns_status == "domain_passthrough" {
                                        dns_status = "dns_resolved";
                                    }
                                    ips
                                }
                                _ => {
                                    self.telemetry.record_event(
                                        RuntimeEventKind::DnsError,
                                        name,
                                        "resolution_failed",
                                    );
                                    self.telemetry.record_rejected();
                                    return Err(Reply::HostUnreachable);
                                }
                            }
                        }
                        (None, None, _) => {
                            self.telemetry.record_rejected();
                            return Err(Reply::HostUnreachable);
                        }
                    };
                    let allowed: Vec<SocketAddr> = resolved_ips
                        .into_iter()
                        .filter(|&ip| scope.allows_direct_ip(ip, request.port, listener))
                        .map(|ip| SocketAddr::new(ip, request.port))
                        .collect();
                    if allowed.is_empty() {
                        self.telemetry.record_rejected();
                        return Err(Reply::NotAllowed);
                    }
                    let protector = self.socket_protector();
                    match connect_happy_eyeballs(&allowed, protector.as_ref()).await {
                        Ok(stream) => {
                            let peer_ip = stream
                                .peer_addr()
                                .ok()
                                .map(|addr| addr.ip())
                                .or_else(|| Some(allowed[0].ip()));
                            let local = stream.local_addr().ok();
                            let chains = if target == "DIRECT" {
                                vec!["DIRECT".to_string()]
                            } else {
                                vec!["DIRECT".to_string(), target.to_owned()]
                            };
                            self.telemetry.record_direct();
                            guard.set_route_metadata_v2(
                                "tcp",
                                src_port,
                                peer_ip,
                                request.port,
                                domain.unwrap_or(""),
                                rule_label,
                                rule_index_opt,
                                rule_kind_opt,
                                Some(dns_status),
                                group_hops,
                                chains,
                            );
                            return Ok((Box::new(stream), local));
                        }
                        Err(err) => {
                            last_failure = map_connect_error(err);
                            continue;
                        }
                    }
                }
                _ => match self
                    .dial_route_action(&policy, node_name, action, target_addr, destination, 1)
                    .await
                {
                    Ok((stream, local, leases)) => {
                        self.telemetry.record_proxied();
                        guard.attach_leases(leases);
                        let chains = if target == node_name {
                            vec![node_name.to_owned()]
                        } else {
                            vec![node_name.to_owned(), target.to_owned()]
                        };
                        guard.set_route_metadata_v2(
                            "tcp",
                            src_port,
                            destination,
                            request.port,
                            domain.unwrap_or(""),
                            rule_label,
                            rule_index_opt,
                            rule_kind_opt,
                            Some(dns_status),
                            group_hops,
                            chains,
                        );
                        return Ok((stream, local));
                    }
                    Err(DialFailure { reply, .. }) => {
                        last_failure = reply;
                    }
                },
            }
        }
        let _ = FailureKind::TimedOut;
        Err(last_failure)
    }

    fn dial_route_action<'a>(
        &'a self,
        policy: &'a CompiledPolicy,
        node_name: &'a str,
        action: &'a RouteAction,
        target: TargetAddr<'a>,
        destination: Option<IpAddr>,
        hop_num: usize,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<(BoxStream, Option<SocketAddr>, Vec<NodeLease>), DialFailure>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if hop_num > MAX_CHAIN_HOPS {
                return Err(DialFailure::protocol());
            }
            let started = Instant::now();
            let opened = async {
                let protector = self.socket_protector();
                #[cfg(feature = "direct_edition")]
                if let RouteAction::Tail(tail) = action {
                    return Ok((
                        tail.tcp(target, destination, protector.as_ref()).await?,
                        None,
                        Vec::new(),
                    ));
                }
                let endpoint = action.upstream_endpoint().ok_or(DialFailure {
                    reply: Reply::NotAllowed,
                    kind: FailureKind::PermissionDenied,
                })?;
                if let RouteAction::WireGuard(upstream, _) = action {
                    let remote = self.resolve_ip_tunnel_target(target, destination).await?;
                    let outer = self.open_wireguard_outer(policy, endpoint, hop_num);
                    let stream = upstream.connect_tcp(remote, outer).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::Hysteria1(upstream) = action {
                    let peer = self.resolve_direct_upstream(endpoint).await?;
                    let stream = upstream.connect(peer, protector.as_ref(), target).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::Hysteria2(upstream) = action {
                    let peer = self.resolve_direct_upstream(endpoint).await?;
                    let stream = upstream.connect(peer, protector.as_ref(), &target).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::AnyTls(upstream) = action {
                    let addrs = self.resolve_direct_upstream_addrs(endpoint).await?;
                    let stream = upstream.connect(&addrs, protector.as_ref(), target).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::Juicity(upstream) = action {
                    let peer = self.resolve_direct_upstream(endpoint).await?;
                    let stream = upstream.connect(peer, protector.as_ref(), target).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::Tuic(upstream) = action {
                    let peer = self.resolve_direct_upstream(endpoint).await?;
                    let stream = upstream.connect(peer, protector.as_ref(), target).await?;
                    return Ok((stream, None, Vec::new()));
                }
                if let RouteAction::Ssh(upstream) = action {
                    let addrs = self.resolve_direct_upstream_addrs(endpoint).await?;
                    let (stream, local_addr) =
                        upstream.connect(&addrs, protector.as_ref(), target).await?;
                    return Ok((stream, local_addr, Vec::new()));
                }
                if let RouteAction::Masque(upstream) = action {
                    if !upstream.is_connect_ip() {
                        return Err(DialFailure {
                            reply: Reply::CommandNotSupported,
                            kind: FailureKind::ProtocolError,
                        });
                    }
                    let peer = self.resolve_direct_upstream(endpoint).await?;
                    let remote = self.resolve_ip_tunnel_target(target, destination).await?;
                    let stream = upstream
                        .connect_ip_tcp(peer, protector.as_ref(), remote)
                        .await?;
                    return Ok((stream, None, Vec::new()));
                }
                if matches!(action, RouteAction::ShadowTls(_)) {
                    return Err(DialFailure::protocol());
                }
                if let RouteAction::Vless(upstream) = action {
                    let (upload, download, local, leases) = self
                        .open_vless_transports(policy, upstream, hop_num)
                        .await?;
                    let stream = upstream
                        .connect_over_stream(upload, download, target)
                        .await?;
                    return Ok((stream, local, leases));
                }
                let (transport, local_addr, leases) = self
                    .open_endpoint_transport(
                        policy,
                        endpoint,
                        hop_num,
                        matches!(
                            action,
                            RouteAction::Shadowsocks(_) | RouteAction::Shadowsocks2022(_)
                        ),
                    )
                    .await?;
                let stream = match action {
                    #[cfg(feature = "direct_edition")]
                    RouteAction::Tail(_) => unreachable!(),
                    RouteAction::Direct
                    | RouteAction::Reject
                    | RouteAction::RejectDrop
                    | RouteAction::WireGuard(..)
                    | RouteAction::Ssh(_)
                    | RouteAction::Tuic(_)
                    | RouteAction::Juicity(_)
                    | RouteAction::AnyTls(_)
                    | RouteAction::ShadowTls(_)
                    | RouteAction::Masque(_)
                    | RouteAction::Hysteria1(_)
                    | RouteAction::Hysteria2(_) => {
                        unreachable!()
                    }
                    RouteAction::Socks4(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Socks5(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Naive(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Http(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Trojan(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Shadowsocks(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Shadowsocks2022(u) => {
                        u.connect_over_stream(transport, target).await
                    }
                    RouteAction::Snell(u) => u.connect_over_stream(transport, target).await,
                    RouteAction::Vless(_) => unreachable!(),
                    RouteAction::Vmess(u) => u.connect_over_stream(transport, &target).await,
                }?;
                Ok::<_, DialFailure>((stream, local_addr, leases))
            }
            .await;

            match opened {
                Ok((stream, local_addr, mut leases)) => {
                    let lease = self
                        .telemetry
                        .record_node_success(node_name, started.elapsed());
                    leases.push(lease);
                    Ok((stream, local_addr, leases))
                }
                Err(df) => {
                    self.telemetry.record_node_failure(node_name, df.kind);
                    Err(df)
                }
            }
        })
    }

    async fn open_vless_transports(
        &self,
        policy: &CompiledPolicy,
        upstream: &VlessUpstream,
        hop_num: usize,
    ) -> Result<
        (
            BoxStream,
            Option<BoxStream>,
            Option<SocketAddr>,
            Vec<NodeLease>,
        ),
        DialFailure,
    > {
        let (upload, local, mut leases) = self
            .open_endpoint_transport(policy, upstream.upstream_endpoint(), hop_num, false)
            .await?;
        let download = if let Some(endpoint) = upstream.download_endpoint() {
            let (stream, _, download_leases) = self
                .open_endpoint_transport(policy, endpoint, hop_num, false)
                .await?;
            leases.extend(download_leases);
            Some(stream)
        } else {
            None
        };
        Ok((upload, download, local, leases))
    }

    fn open_endpoint_transport<'a>(
        &'a self,
        policy: &'a CompiledPolicy,
        endpoint: &'a UpstreamEndpoint,
        hop_num: usize,
        allow_shadowtls: bool,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<(BoxStream, Option<SocketAddr>, Vec<NodeLease>), DialFailure>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            match endpoint {
                UpstreamEndpoint::Direct(_) | UpstreamEndpoint::DirectDomain { .. } => {
                    let addrs = self.resolve_direct_upstream_addrs(endpoint).await?;
                    let protector = self.socket_protector();
                    match connect_happy_eyeballs(&addrs, protector.as_ref()).await {
                        Ok(tcp) => {
                            let local = tcp.local_addr().ok();
                            Ok((Box::new(tcp) as BoxStream, local, Vec::new()))
                        }
                        Err(err) => Err(transport_io_failure(err)),
                    }
                }
                UpstreamEndpoint::Detour { via, host, port } => {
                    let detour_candidates = {
                        let selections = self.selections.read();
                        policy
                            .outbounds
                            .resolve_candidates(via, &selections, &self.telemetry)
                    };
                    let hop_target = TargetAddr {
                        host: host.as_target_host(),
                        port: *port,
                    };
                    let mut last_err = DialFailure {
                        reply: Reply::NotAllowed,
                        kind: FailureKind::PermissionDenied,
                    };
                    #[cfg(feature = "direct_edition")]
                    let detour_candidates =
                        policy
                            .outbounds
                            .isolate_tail(detour_candidates, hop_target, None);
                    for (detour_name, detour_action) in detour_candidates {
                        if matches!(
                            detour_action,
                            RouteAction::Direct | RouteAction::Reject | RouteAction::RejectDrop
                        ) {
                            last_err = DialFailure {
                                reply: Reply::NotAllowed,
                                kind: FailureKind::PermissionDenied,
                            };
                            continue;
                        }
                        if let RouteAction::ShadowTls(carrier) = detour_action {
                            if !allow_shadowtls || hop_num >= MAX_CHAIN_HOPS {
                                continue;
                            }
                            let start = Instant::now();
                            let prepare = self.open_endpoint_transport(
                                policy,
                                carrier.upstream_endpoint(),
                                hop_num + 1,
                                false,
                            );
                            let established = async {
                                let (stream, local, leases) = prepare.await?;
                                let stream = carrier.wrap(stream).await?;
                                Ok::<_, DialFailure>((stream, local, leases))
                            }
                            .await;
                            match established {
                                Ok((stream, local, mut leases)) => {
                                    leases.push(
                                        self.telemetry
                                            .record_node_success(detour_name, start.elapsed()),
                                    );
                                    return Ok((stream, local, leases));
                                }
                                Err(failure) => {
                                    self.telemetry
                                        .record_node_failure(detour_name, failure.kind);
                                    last_err = failure;
                                    continue;
                                }
                            }
                        }
                        match self
                            .dial_route_action(
                                policy,
                                detour_name,
                                detour_action,
                                hop_target,
                                None,
                                hop_num + 1,
                            )
                            .await
                        {
                            Ok(res) => return Ok(res),
                            Err(df) => last_err = df,
                        }
                    }
                    Err(last_err)
                }
            }
        })
    }

    async fn resolve_direct_upstream_addrs(
        &self,
        endpoint: &UpstreamEndpoint,
    ) -> Result<Vec<SocketAddr>, DialFailure> {
        let scope = self.network_scope();
        let listener = *self.listener_addr.read();
        match endpoint {
            UpstreamEndpoint::Direct(addr) => {
                if !scope.allows_upstream_ip(addr.ip(), addr.port(), listener) {
                    return Err(DialFailure {
                        reply: Reply::NotAllowed,
                        kind: FailureKind::PermissionDenied,
                    });
                }
                Ok(vec![*addr])
            }
            UpstreamEndpoint::DirectDomain { domain, port } => {
                let ips = match self.bootstrap_dns().resolve(domain, scope).await {
                    Ok(ips) if !ips.is_empty() => ips,
                    _ => {
                        self.telemetry.record_event(
                            RuntimeEventKind::DnsError,
                            domain,
                            "resolution_failed",
                        );
                        return Err(DialFailure {
                            reply: Reply::HostUnreachable,
                            kind: FailureKind::HostUnreachable,
                        });
                    }
                };
                let allowed: Vec<SocketAddr> = ips
                    .into_iter()
                    .filter(|&ip| scope.allows_upstream_ip(ip, *port, listener))
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect();
                if allowed.is_empty() {
                    return Err(DialFailure {
                        reply: Reply::NotAllowed,
                        kind: FailureKind::PermissionDenied,
                    });
                }
                Ok(allowed)
            }
            UpstreamEndpoint::Detour { .. } => Err(DialFailure::protocol()),
        }
    }

    async fn resolve_direct_upstream(
        &self,
        endpoint: &UpstreamEndpoint,
    ) -> Result<SocketAddr, DialFailure> {
        let addrs = self.resolve_direct_upstream_addrs(endpoint).await?;
        Ok(addrs[0])
    }

    async fn resolve_ip_tunnel_target(
        &self,
        target: TargetAddr<'_>,
        destination: Option<IpAddr>,
    ) -> Result<SocketAddr, DialFailure> {
        let ip = match (target.host, destination) {
            (TargetHost::Ip(ip), _) => Some(ip),
            // The existing DIRECT policy synthesizes loopback for localhost. A
            // domain target on WireGuard must still follow the configured DNS route.
            (TargetHost::Domain(name), Some(ip))
                if !name
                    .strip_suffix('.')
                    .unwrap_or(name)
                    .eq_ignore_ascii_case("localhost") =>
            {
                Some(ip)
            }
            (TargetHost::Domain(name), _) => match self.dns() {
                Some(dns) => dns.resolve_ip_for_routing(name).await.ok().flatten(),
                None => None,
            },
        };
        ip.map(|ip| SocketAddr::new(ip, target.port))
            .ok_or(DialFailure {
                reply: Reply::HostUnreachable,
                kind: FailureKind::HostUnreachable,
            })
    }

    async fn open_wireguard_outer(
        &self,
        policy: &CompiledPolicy,
        endpoint: &UpstreamEndpoint,
        hop_num: usize,
    ) -> Result<(OuterSocket, IpAddr), DialFailure> {
        if endpoint.is_direct() {
            let remote = self.resolve_direct_upstream(endpoint).await?;
            let protector = self.socket_protector();
            return connect_udp(remote, protector.as_ref())
                .await
                .map(|sock| (OuterSocket::direct(sock), remote.ip()))
                .map_err(transport_io_failure);
        }
        // OutboundTable's cycle check covers all group members and dialer-proxy edges.
        // The hop limit still applies when an outer UDP hop switches back to TCP.
        if hop_num >= MAX_CHAIN_HOPS {
            return Err(DialFailure::protocol());
        }
        let Some((via, target)) = endpoint.detour_target() else {
            return Err(DialFailure::protocol());
        };
        let TargetHost::Ip(ip) = target.host else {
            return Err(DialFailure::protocol());
        };
        let remote = SocketAddr::new(ip, target.port);
        let candidates = {
            let selections = self.selections.read();
            policy.outbounds.resolve_candidates_hashed(
                via,
                &selections,
                &self.telemetry,
                hash_target_addr(target),
            )
        };
        let mut last_failure = DialFailure {
            reply: Reply::NotAllowed,
            kind: FailureKind::PermissionDenied,
        };
        #[cfg(feature = "direct_edition")]
        let candidates = policy.outbounds.isolate_tail(candidates, target, None);
        for (node, action) in candidates {
            if !action.supports_wireguard_outer() {
                continue;
            }
            let started = Instant::now();
            let open = async {
                if let RouteAction::Shadowsocks(upstream) = action {
                    let ss_server = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream
                        .open_udp_session(ss_server, protector.as_ref(), remote)
                        .await?;
                    return Ok((WireGuardOuterTransport::Shadowsocks(session), Vec::new()));
                }
                let (transport, leases) = self
                    .open_udp_proxy_transport(policy, action, target, None, hop_num + 1)
                    .await?;
                Ok((WireGuardOuterTransport::Proxy(transport), leases))
            };
            let failure = match timeout(WG_OUTER_IO_TIMEOUT, open).await {
                Ok(Ok((transport, mut leases))) => {
                    leases.push(self.telemetry.record_node_success(node, started.elapsed()));
                    return Ok((
                        relay_wireguard_outer(
                            transport,
                            node.to_owned(),
                            self.telemetry.clone(),
                            leases,
                        ),
                        ip,
                    ));
                }
                Ok(Err(failure)) => failure,
                Err(_) => outer_timed_out(),
            };
            self.telemetry.record_node_failure(node, failure.kind);
            last_failure = failure;
        }
        Err(last_failure)
    }

    fn open_udp_proxy_transport<'a>(
        &'a self,
        policy: &'a CompiledPolicy,
        action: &'a RouteAction,
        target: TargetAddr<'a>,
        destination: Option<IpAddr>,
        hop_num: usize,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<(UdpFlowTransport, Vec<NodeLease>), DialFailure>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if hop_num > MAX_CHAIN_HOPS {
                return Err(DialFailure::protocol());
            }
            match action {
                RouteAction::Socks5(upstream) => {
                    #[cfg(feature = "direct_edition")]
                    if let Some(quic) = &upstream.snell_quic {
                        let session = quic.route(target)?.open().await?;
                        return Ok((
                            UdpFlowTransport::Proxy(ProxyUdpSession::SnellQuic(session)),
                            Vec::new(),
                        ));
                    }
                    #[cfg(feature = "direct_edition")]
                    if let Some((ss, alive)) = upstream.udp_ingress() {
                        let session = crate::bridge::while_worker_alive(alive, async {
                            // The pinned SSR peer returns a numeric source address. Keep
                            // the persistent AEAD session's exact reply-target check.
                            let ss_addr = ss.direct_endpoint().ok_or_else(DialFailure::protocol)?;
                            let remote = self.resolve_ip_tunnel_target(target, destination).await?;
                            ss.open_udp_session(ss_addr, None, remote).await
                        })
                        .await?;
                        let session = ProxyUdpSession::Bridge(session, alive.clone());
                        return Ok((UdpFlowTransport::Proxy(session), Vec::new()));
                    }
                    let server_addr = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream
                        .open_udp(server_addr, protector.as_ref(), target)
                        .await?;
                    Ok((UdpFlowTransport::Socks5(session), Vec::new()))
                }
                RouteAction::Trojan(upstream) => {
                    let (stream, _, leases) = self
                        .open_endpoint_transport(
                            policy,
                            upstream.upstream_endpoint(),
                            hop_num,
                            false,
                        )
                        .await?;
                    let session = upstream.open_udp_over_stream(stream, target).await?;
                    Ok((UdpFlowTransport::Trojan(session), leases))
                }
                RouteAction::Shadowsocks2022(upstream) if upstream.supports_udp() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream.open_udp(peer, protector.as_ref(), target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Shadowsocks2022(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Vless(upstream) if upstream.supports_udp_port(target.port) => {
                    let (upload, download, _, leases) = self
                        .open_vless_transports(policy, upstream, hop_num)
                        .await?;
                    let session = upstream
                        .open_udp_over_stream(upload, download, target)
                        .await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Vless(session)),
                        leases,
                    ))
                }
                RouteAction::Vmess(upstream) if upstream.supports_udp() => {
                    let (stream, _, leases) = self
                        .open_endpoint_transport(
                            policy,
                            upstream.upstream_endpoint(),
                            hop_num,
                            false,
                        )
                        .await?;
                    let session = upstream.open_udp_over_stream(stream, &target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Vmess(session)),
                        leases,
                    ))
                }
                RouteAction::Masque(upstream) if upstream.supports_udp() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    if upstream.is_connect_ip() {
                        let remote = self.resolve_ip_tunnel_target(target, destination).await?;
                        let session = upstream
                            .connect_ip_udp(peer, protector.as_ref(), remote)
                            .await?;
                        return Ok((UdpFlowTransport::Tunnel(session), Vec::new()));
                    }
                    let session = upstream.open_udp(peer, protector.as_ref(), target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Masque(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Hysteria1(upstream) if upstream.supports_udp() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream.open_udp(peer, protector.as_ref(), target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Hysteria1(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Hysteria2(upstream) if upstream.udp_enabled() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream.open_udp(peer, protector.as_ref(), &target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Hysteria2(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::AnyTls(upstream) if upstream.supports_udp() => {
                    let addrs = self
                        .resolve_direct_upstream_addrs(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream
                        .open_udp(&addrs, protector.as_ref(), target)
                        .await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::AnyTls(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Juicity(upstream) if upstream.supports_udp() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream.open_udp(peer, protector.as_ref(), target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Juicity(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Tuic(upstream) if upstream.supports_udp() => {
                    let peer = self
                        .resolve_direct_upstream(upstream.upstream_endpoint())
                        .await?;
                    let protector = self.socket_protector();
                    let session = upstream.open_udp(peer, protector.as_ref(), target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Tuic(session)),
                        Vec::new(),
                    ))
                }
                RouteAction::Snell(upstream) if upstream.supports_udp() => {
                    if upstream.is_quic() {
                        let peer = self
                            .resolve_direct_upstream(upstream.upstream_endpoint())
                            .await?;
                        let protector = self.socket_protector();
                        let session = upstream.quic_route(peer, protector, target)?.open().await?;
                        return Ok((
                            UdpFlowTransport::Proxy(ProxyUdpSession::SnellQuic(session)),
                            Vec::new(),
                        ));
                    }
                    let (stream, _, leases) = self
                        .open_endpoint_transport(
                            policy,
                            upstream.upstream_endpoint(),
                            hop_num,
                            false,
                        )
                        .await?;
                    let session = upstream.open_udp_over_stream(stream, target).await?;
                    Ok((
                        UdpFlowTransport::Proxy(ProxyUdpSession::Snell(session)),
                        leases,
                    ))
                }
                #[cfg(feature = "direct_edition")]
                RouteAction::Tail(tail) => {
                    let protector = self.socket_protector();
                    Ok((
                        UdpFlowTransport::Tunnel(
                            tail.udp(target, destination, protector.as_ref()).await?,
                        ),
                        Vec::new(),
                    ))
                }
                RouteAction::WireGuard(upstream, _) if upstream.udp_enabled() => {
                    let remote = self.resolve_ip_tunnel_target(target, destination).await?;
                    let outer =
                        self.open_wireguard_outer(policy, upstream.upstream_endpoint(), hop_num);
                    let session = upstream.connect_udp(remote, outer).await?;
                    Ok((UdpFlowTransport::Tunnel(session), Vec::new()))
                }
                _ => Err(DialFailure {
                    reply: Reply::CommandNotSupported,
                    kind: FailureKind::ProtocolError,
                }),
            }
        })
    }

    async fn resolve_udp_route<'a>(
        &self,
        policy: &'a CompiledPolicy,
        dns: Option<&SharedDns>,
        request: Request,
        src_port: u16,
    ) -> Result<(Host, Option<IpAddr>, &'a str), Reply> {
        let effective_host = match request.host {
            Host::Ip(ip) => match dns.and_then(|d| d.lookup_fake_ip_domain(ip)) {
                Some(recovered) => Host::Domain(recovered),
                None => Host::Ip(ip),
            },
            Host::Domain(name) => Host::Domain(name),
        };

        let (domain, mut destination) = match &effective_host {
            Host::Ip(ip) => (None, Some(*ip)),
            Host::Domain(name) => {
                let ip = name
                    .strip_suffix('.')
                    .unwrap_or(name)
                    .eq_ignore_ascii_case("localhost")
                    .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));
                (Some(name.as_str()), ip)
            }
        };

        #[cfg(feature = "direct_edition")]
        if let (Some(name), Some(tail)) = (domain, policy.outbounds.tail()) {
            if tail.owns_name(name) && destination.is_none() {
                destination = Some(*tail.addresses(name).first().ok_or(Reply::HostUnreachable)?);
            }
        }
        match self.routing_mode() {
            RoutingMode::Direct => return Ok((effective_host, destination, "DIRECT")),
            RoutingMode::Global => return Ok((effective_host, destination, "GLOBAL")),
            RoutingMode::Rule => {}
        }
        let mut decision = policy.rules.evaluate(&Query {
            domain,
            destination,
            dst_port: Some(request.port),
            src_port: Some(src_port),
            network: Some("udp"),
            ..Query::default()
        });

        if matches!(decision, Decision::NeedsAddress { .. }) {
            let (Some(domain_name), Some(dns_handle)) = (domain, dns) else {
                self.telemetry.record_rejected();
                return Err(Reply::NotAllowed);
            };
            match dns_handle.resolve_ip_for_routing(domain_name).await {
                Ok(Some(resolved_ip)) => {
                    destination = Some(resolved_ip);
                    decision = policy.rules.evaluate(&Query {
                        domain,
                        destination,
                        dst_port: Some(request.port),
                        src_port: Some(src_port),
                        network: Some("udp"),
                        ..Query::default()
                    });
                }
                Ok(None) | Err(_) => {
                    self.telemetry.record_event(
                        RuntimeEventKind::DnsError,
                        domain_name,
                        "resolution_failed",
                    );
                    self.telemetry.record_rejected();
                    return Err(Reply::HostUnreachable);
                }
            }
        }

        let Decision::Matched { target, .. } = decision else {
            self.telemetry.record_rejected();
            return Err(Reply::NotAllowed);
        };

        Ok((effective_host, destination, target))
    }

    async fn udp_direct_endpoint(
        &self,
        destination: Option<IpAddr>,
        target: TargetAddr<'_>,
        dns: Option<&SharedDns>,
    ) -> Result<SocketAddr, Reply> {
        let scope = self.network_scope();
        let listener = *self.listener_addr.read();
        let ips = match (destination, target.host, dns) {
            (Some(ip), _, _) => vec![ip],
            (None, TargetHost::Domain(name), Some(dns)) => {
                match dns.resolve_ip_for_routing(name).await {
                    Ok(Some(ip)) => vec![ip],
                    _ => Vec::new(),
                }
            }
            (None, TargetHost::Domain(name), None) => self
                .bootstrap_dns()
                .resolve(name, scope)
                .await
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        if ips.is_empty() {
            self.telemetry.record_rejected();
            return Err(Reply::HostUnreachable);
        }
        for ip in ips {
            if scope.allows_direct_ip(ip, target.port, listener) {
                return Ok(SocketAddr::new(ip, target.port));
            }
        }
        self.telemetry.record_rejected();
        Err(Reply::NotAllowed)
    }

    pub(crate) async fn open_udp_flow(
        &self,
        request: Request,
        src_port: u16,
        attempt_timeout: Duration,
    ) -> Result<UdpFlow, Reply> {
        let port = request.port;
        let policy = self.policy.load_full();
        let dns = self.dns();
        let (host, destination, target) = self
            .resolve_udp_route(&policy, dns.as_ref(), request, src_port)
            .await?;
        let target_addr = udp_target(&host, port);
        let candidates = {
            let selections = self.selections.read();
            policy.outbounds.resolve_candidates_hashed(
                target,
                &selections,
                &self.telemetry,
                hash_target_addr(target_addr),
            )
        };
        #[cfg(feature = "direct_edition")]
        let candidates = policy
            .outbounds
            .isolate_tail(candidates, target_addr, destination);
        if candidates.is_empty() {
            self.telemetry.record_rejected();
        }
        let mut last_failure = Reply::NotAllowed;
        for (node, action) in candidates {
            if !action.supports_udp() {
                last_failure = Reply::CommandNotSupported;
                continue;
            }
            // Try only the UDP-capable candidates permitted by the selected group.
            match action {
                RouteAction::Reject | RouteAction::RejectDrop => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let remote = self
                        .udp_direct_endpoint(destination, target_addr, dns.as_ref())
                        .await?;
                    let protector = self.socket_protector();
                    last_failure =
                        match timeout(attempt_timeout, connect_udp(remote, protector.as_ref()))
                            .await
                        {
                            Ok(Ok(socket)) => {
                                self.telemetry.record_direct();
                                return Ok(UdpFlow {
                                    transport: UdpFlowTransport::Direct(socket),
                                    node: None,
                                    _leases: Vec::new(),
                                });
                            }
                            Ok(Err(error)) => map_connect_error(error),
                            Err(_) => Reply::GeneralFailure,
                        };
                    continue;
                }
                RouteAction::Shadowsocks(upstream) => {
                    match timeout(
                        attempt_timeout,
                        self.resolve_direct_upstream(upstream.upstream_endpoint()),
                    )
                    .await
                    {
                        Ok(Ok(server_addr)) => {
                            self.telemetry.record_proxied();
                            return Ok(UdpFlow {
                                transport: UdpFlowTransport::Shadowsocks {
                                    upstream: upstream.clone(),
                                    server_addr,
                                    protector: self.socket_protector(),
                                    host,
                                    port,
                                },
                                node: Some(node.to_owned()),
                                _leases: Vec::new(),
                            });
                        }
                        Ok(Err(DialFailure { reply, kind })) => {
                            self.telemetry.record_node_failure(node, kind);
                            last_failure = reply;
                            continue;
                        }
                        Err(_) => {
                            self.telemetry
                                .record_node_failure(node, FailureKind::TimedOut);
                            last_failure = Reply::GeneralFailure;
                            continue;
                        }
                    }
                }
                _ => {}
            }
            let started = Instant::now();
            let opened =
                self.open_udp_proxy_transport(&policy, action, target_addr, destination, 1);
            match timeout(attempt_timeout, opened).await {
                Ok(Ok((transport, mut leases))) => {
                    self.telemetry.record_proxied();
                    leases.push(self.telemetry.record_node_success(node, started.elapsed()));
                    return Ok(UdpFlow {
                        transport,
                        node: Some(node.to_owned()),
                        _leases: leases,
                    });
                }
                Ok(Err(DialFailure { reply, kind })) => {
                    self.telemetry.record_node_failure(node, kind);
                    last_failure = reply;
                }
                Err(_) => {
                    self.telemetry
                        .record_node_failure(node, FailureKind::TimedOut);
                    last_failure = Reply::GeneralFailure;
                }
            }
            #[cfg(feature = "direct_edition")]
            if action.udp_worker_exited() {
                return Err(last_failure);
            }
        }
        Err(last_failure)
    }

    pub(crate) fn record_udp_flow_traffic(&self, sent: usize, received: usize) {
        self.telemetry.add_traffic(sent as u64, received as u64);
    }

    pub(crate) fn record_udp_flow_failure(&self, node: Option<&str>, kind: FailureKind) {
        if let Some(node) = node {
            self.telemetry.record_node_failure(node, kind);
        }
    }

    pub(crate) fn record_udp_exchange_success(&self, node: Option<&str>, rtt: Duration) {
        if let Some(node) = node {
            let _lease = self.telemetry.record_node_success(node, rtt);
        }
    }

    pub(crate) async fn exchange_udp_datagram(
        &self,
        request: Request,
        src_port: u16,
        payload: &[u8],
        deadline: Duration,
    ) -> Result<Vec<u8>, Reply> {
        match self
            .dispatch_udp_datagram(request, src_port, payload, deadline)
            .await?
        {
            UdpDispatch::Reply(bytes) => Ok(bytes),
            UdpDispatch::SnellQuic(route) => timeout(deadline, async {
                let session = route.open().await?;
                session.send(payload).await?;
                session.recv().await
            })
            .await
            .map_err(|_| Reply::GeneralFailure)?
            .map_err(|error| error.reply),
        }
    }

    pub(crate) async fn dispatch_udp_datagram(
        &self,
        request: Request,
        src_port: u16,
        payload: &[u8],
        deadline: Duration,
    ) -> Result<UdpDispatch, Reply> {
        let policy = self.policy.load_full();
        let dns = self.dns();
        let port = request.port;
        let (host, destination, target) = self
            .resolve_udp_route(&policy, dns.as_ref(), request, src_port)
            .await?;
        let target_addr = udp_target(&host, port);
        let hash_key = hash_target_addr(target_addr);

        let candidates = {
            let selections = self.selections.read();
            policy.outbounds.resolve_candidates_hashed(
                target,
                &selections,
                &self.telemetry,
                hash_key,
            )
        };
        #[cfg(feature = "direct_edition")]
        let candidates = policy
            .outbounds
            .isolate_tail(candidates, target_addr, destination);
        if candidates.is_empty() {
            self.telemetry.record_rejected();
            return Err(Reply::NotAllowed);
        }
        let mut last_failure = Reply::NotAllowed;
        for (node_name, action) in candidates {
            if !action.supports_udp() {
                last_failure = Reply::CommandNotSupported;
                continue;
            }
            match action {
                RouteAction::Reject | RouteAction::RejectDrop => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let remote = self
                        .udp_direct_endpoint(destination, target_addr, dns.as_ref())
                        .await?;
                    let protector = self.socket_protector();
                    let direct_res = timeout(deadline, async {
                        let sock = connect_udp(remote, protector.as_ref()).await?;
                        sock.send(payload).await?;
                        let mut buf = vec![0u8; 65_535];
                        let n = sock.recv(&mut buf).await?;
                        buf.truncate(n);
                        Ok::<Vec<u8>, io::Error>(buf)
                    })
                    .await;
                    match direct_res {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry.record_direct();
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(UdpDispatch::Reply(reply_bytes));
                        }
                        Ok(Err(err)) => {
                            last_failure = map_connect_error(err);
                            continue;
                        }
                        Err(_) => {
                            last_failure = Reply::GeneralFailure;
                            continue;
                        }
                    }
                }
                RouteAction::Socks5(u) => {
                    #[cfg(feature = "direct_edition")]
                    if let Some(quic) = &u.snell_quic {
                        return quic
                            .route(target_addr)
                            .map(UdpDispatch::SnellQuic)
                            .map_err(|err| err.reply);
                    }
                    let started = Instant::now();
                    let exchange = async {
                        #[cfg(feature = "direct_edition")]
                        if let Some((ss, alive)) = u.udp_ingress() {
                            return crate::bridge::while_worker_alive(alive, async {
                                let ss_addr =
                                    ss.direct_endpoint().ok_or_else(DialFailure::protocol)?;
                                let remote = self
                                    .resolve_ip_tunnel_target(target_addr, destination)
                                    .await?;
                                let numeric = TargetAddr {
                                    host: TargetHost::Ip(remote.ip()),
                                    port: remote.port(),
                                };
                                ss.exchange_udp_verified(ss_addr, None, numeric, payload)
                                    .await
                            })
                            .await;
                        }
                        let server_addr =
                            self.resolve_direct_upstream(u.upstream_endpoint()).await?;
                        let protector = self.socket_protector();
                        u.exchange_udp(server_addr, protector.as_ref(), target_addr, payload)
                            .await
                    };
                    match timeout(deadline, exchange).await {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry.record_proxied();
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(UdpDispatch::Reply(reply_bytes));
                        }
                        Ok(Err(DialFailure { reply, kind })) => {
                            self.telemetry.record_node_failure(node_name, kind);
                            last_failure = reply;
                        }
                        Err(_) => {
                            self.telemetry
                                .record_node_failure(node_name, FailureKind::TimedOut);
                            last_failure = Reply::GeneralFailure;
                        }
                    }
                }
                RouteAction::Shadowsocks(u) => {
                    let started = Instant::now();
                    let fut = async {
                        let server_addr =
                            self.resolve_direct_upstream(u.upstream_endpoint()).await?;
                        let protector = self.socket_protector();
                        u.exchange_udp(server_addr, protector.as_ref(), target_addr, payload)
                            .await
                    };
                    match timeout(deadline, fut).await {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry.record_proxied();
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(UdpDispatch::Reply(reply_bytes));
                        }
                        Ok(Err(DialFailure { reply, kind })) => {
                            self.telemetry.record_node_failure(node_name, kind);
                            last_failure = reply;
                        }
                        Err(_) => {
                            self.telemetry
                                .record_node_failure(node_name, FailureKind::TimedOut);
                            last_failure = Reply::GeneralFailure;
                        }
                    }
                }
                RouteAction::Trojan(u) => {
                    let started = Instant::now();
                    let fut = async {
                        let (transport, _, _leases) = self
                            .open_endpoint_transport(&policy, u.upstream_endpoint(), 1, false)
                            .await?;
                        u.exchange_udp_over_stream(transport, target_addr, payload)
                            .await
                    };
                    match timeout(deadline, fut).await {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry.record_proxied();
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(UdpDispatch::Reply(reply_bytes));
                        }
                        Ok(Err(DialFailure { reply, kind })) => {
                            self.telemetry.record_node_failure(node_name, kind);
                            last_failure = reply;
                        }
                        Err(_) => {
                            self.telemetry
                                .record_node_failure(node_name, FailureKind::TimedOut);
                            last_failure = Reply::GeneralFailure;
                        }
                    }
                }
                RouteAction::Snell(u) if u.is_quic() => {
                    let peer = match self.resolve_direct_upstream(u.upstream_endpoint()).await {
                        Ok(peer) => peer,
                        Err(DialFailure { reply, kind }) => {
                            self.telemetry.record_node_failure(node_name, kind);
                            last_failure = reply;
                            continue;
                        }
                    };
                    return u
                        .quic_route(peer, self.socket_protector(), target_addr)
                        .map(UdpDispatch::SnellQuic)
                        .map_err(|err| {
                            self.telemetry.record_node_failure(node_name, err.kind);
                            err.reply
                        });
                }
                RouteAction::Http(_)
                | RouteAction::Naive(_)
                | RouteAction::Socks4(_)
                | RouteAction::ShadowTls(_)
                | RouteAction::Ssh(_) => {
                    last_failure = Reply::CommandNotSupported;
                }
                _ => {
                    let started = Instant::now();
                    let exchange = async {
                        let (transport, _leases) = self
                            .open_udp_proxy_transport(&policy, action, target_addr, destination, 1)
                            .await?;
                        match transport {
                            UdpFlowTransport::Tunnel(session) => {
                                send_tunnel_datagram(&session, payload).await?;
                                let mut buf = vec![0; 65_535];
                                let n =
                                    session.recv(&mut buf).await.map_err(transport_io_failure)?;
                                buf.truncate(n);
                                Ok(buf)
                            }
                            UdpFlowTransport::Proxy(session) => {
                                session.send(payload).await?;
                                session.recv().await
                            }
                            _ => unreachable!(),
                        }
                    };
                    match timeout(deadline, exchange).await {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry.record_proxied();
                            self.record_udp_exchange_success(Some(node_name), started.elapsed());
                            self.record_udp_flow_traffic(payload.len(), reply_bytes.len());
                            return Ok(UdpDispatch::Reply(reply_bytes));
                        }
                        Ok(Err(DialFailure { reply, kind })) => {
                            self.telemetry.record_node_failure(node_name, kind);
                            last_failure = reply;
                        }
                        Err(_) => {
                            self.telemetry
                                .record_node_failure(node_name, FailureKind::TimedOut);
                            last_failure = Reply::GeneralFailure;
                        }
                    }
                }
            }
            #[cfg(feature = "direct_edition")]
            if action.udp_worker_exited() {
                return Err(last_failure);
            }
        }
        Err(last_failure)
    }
}

fn transport_io_failure(error: io::Error) -> DialFailure {
    let reply = map_connect_error(error);
    DialFailure {
        reply,
        kind: FailureKind::from_reply(reply, false),
    }
}

fn outer_timed_out() -> DialFailure {
    DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::TimedOut,
    }
}

pub(crate) async fn send_tunnel_datagram(
    session: &TunnelUdp,
    payload: &[u8],
) -> Result<(), DialFailure> {
    let sent = session.send(payload).await.map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidInput {
            return DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            };
        }
        transport_io_failure(error)
    })?;
    if sent != payload.len() {
        return Err(DialFailure::protocol());
    }
    Ok(())
}

fn relay_wireguard_outer(
    transport: WireGuardOuterTransport,
    node: String,
    telemetry: Arc<Telemetry>,
    leases: Vec<NodeLease>,
) -> OuterSocket {
    let (input, incoming) = mpsc::channel(WG_OUTER_QUEUE);
    let (outgoing, output) = mpsc::channel(WG_OUTER_QUEUE);
    let worker = tokio::spawn(async move {
        let _leases = leases;
        tokio::select! {
            biased;
            _ = outgoing.closed() => {},
            result = pump_wireguard_outer(transport, incoming, &outgoing) => {
                if let Err(failure) = result {
                    telemetry.record_node_failure(&node, failure.kind);
                }
            }
        }
    });
    OuterSocket::relayed(input, output, worker)
}

async fn pump_wireguard_outer(
    transport: WireGuardOuterTransport,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: &mpsc::Sender<Vec<u8>>,
) -> Result<(), DialFailure> {
    match transport {
        WireGuardOuterTransport::Proxy(UdpFlowTransport::Socks5(Socks5UdpSession {
            socket,
            mut control,
            target_wire,
        })) => {
            let upload = async {
                while let Some(payload) = input.recv().await {
                    let send = Socks5UdpSession::send(&socket, &target_wire, &payload);
                    timeout(WG_OUTER_IO_TIMEOUT, send)
                        .await
                        .map_err(|_| outer_timed_out())??;
                }
                Ok(())
            };
            let download = async {
                let mut buf = vec![0; 65_535];
                loop {
                    let n = socket.recv(&mut buf).await.map_err(transport_io_failure)?;
                    if let Ok(payload) =
                        Socks5UdpSession::reply_payload(&buf[..n], Some(&target_wire))
                    {
                        let _ = output.try_send(payload.to_vec());
                    }
                }
            };
            let mut unexpected = [0];
            tokio::select! {
                biased;
                _ = control.read(&mut unexpected) => Err(DialFailure::general()),
                result = upload => result,
                result = download => result,
            }
        }
        WireGuardOuterTransport::Proxy(UdpFlowTransport::Trojan(TrojanUdpSession {
            stream,
            target_wire,
        })) => {
            let (mut reader, mut writer) = tokio_io::split(stream);
            let upload = async {
                while let Some(payload) = input.recv().await {
                    let len = u16::try_from(payload.len()).map_err(|_| DialFailure::protocol())?;
                    let send = TrojanUdpSession::send(&mut writer, &target_wire, len, &payload);
                    timeout(WG_OUTER_IO_TIMEOUT, send)
                        .await
                        .map_err(|_| outer_timed_out())??;
                }
                Ok(())
            };
            let download = async {
                loop {
                    let atyp = reader.read_u8().await.map_err(transport_io_failure)?;
                    let read = TrojanUdpSession::read_frame(&mut reader, atyp, Some(&target_wire));
                    let payload = timeout(WG_OUTER_IO_TIMEOUT, read)
                        .await
                        .map_err(|_| outer_timed_out())??;
                    let _ = output.try_send(payload);
                }
            };
            tokio::select! {
                result = upload => result,
                result = download => result,
            }
        }
        WireGuardOuterTransport::Proxy(UdpFlowTransport::Tunnel(session)) => {
            let upload = async {
                while let Some(payload) = input.recv().await {
                    timeout(
                        WG_OUTER_IO_TIMEOUT,
                        send_tunnel_datagram(&session, &payload),
                    )
                    .await
                    .map_err(|_| outer_timed_out())??;
                }
                Ok(())
            };
            let download = async {
                let mut buf = vec![0; 65_535];
                loop {
                    let n = session.recv(&mut buf).await.map_err(transport_io_failure)?;
                    let _ = output.try_send(buf[..n].to_vec());
                }
            };
            tokio::select! {
                result = upload => result,
                result = download => result,
            }
        }
        WireGuardOuterTransport::Shadowsocks(session) => {
            let upload = async {
                while let Some(payload) = input.recv().await {
                    timeout(WG_OUTER_IO_TIMEOUT, session.send(&payload))
                        .await
                        .map_err(|_| outer_timed_out())??;
                }
                Ok(())
            };
            let download = async {
                let mut buf = vec![0; UDP_BUFFER_LEN];
                loop {
                    if let Some(payload) = session.recv(&mut buf).await? {
                        let _ = output.try_send(payload.to_vec());
                    }
                }
            };
            tokio::select! {
                result = upload => result,
                result = download => result,
            }
        }
        WireGuardOuterTransport::Proxy(
            UdpFlowTransport::Direct(_)
            | UdpFlowTransport::Shadowsocks { .. }
            | UdpFlowTransport::Proxy(_),
        ) => Err(DialFailure::protocol()),
    }
}

pub(crate) async fn connect_udp(
    remote: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<UdpSocket> {
    let socket = bind_protected_udp(bind_udp_matching(remote), protector)?;
    socket.connect(remote).await?;
    Ok(socket)
}

#[cfg(test)]
mod wireguard_outer_tests {
    use super::*;
    use crate::protocols::{accept_shadowsocks_udp_echo_once, ShadowsocksCipher};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use cn_ir::clash::import_clash_yaml;

    #[tokio::test]
    async fn new_wireguard_flow_uses_updated_shadowsocks_detour() {
        let wait = Duration::from_secs(6);
        timeout(wait, async {
            let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = direct.local_addr().unwrap().port();
            let key = StaticSecret::from([27; 32]);
            let public = PublicKey::from(&StaticSecret::from([42; 32]));
            let profile = import_clash_yaml(&format!(
                "proxies:
  - name: mesh
    type: wireguard
    server: 127.0.0.1
    port: {endpoint}
    private-key: {}
    public-key: {}
    ip: 10.77.0.2/32
    allowed-ips: ['10.77.0.1/32']
    udp: true
    dialer-proxy: outer
  - {{ name: first, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: test, udp: true }}
  - {{ name: second, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: test, udp: true }}
proxy-groups:
  - {{ name: outer, type: select, proxies: [relays] }}
  - {{ name: relays, type: select, proxies: [first, second] }}
rules: ['MATCH,mesh']
",
                STANDARD.encode(key.to_bytes()),
                STANDARD.encode(public.as_bytes()),
                first.local_addr().unwrap().port(),
                second.local_addr().unwrap().port(),
            ))
            .unwrap();
            let runtime = ProxyRuntime::from_profile(&profile).unwrap();
            let request = || Request {
                host: Host::Ip(Ipv4Addr::new(10, 77, 0, 1).into()),
                port: 8000,
            };
            let cipher = ShadowsocksCipher::Aes128Gcm;
            let first_flow = runtime.open_udp_flow(request(), 30001, wait).await.unwrap();
            let UdpFlowTransport::Tunnel(first_session) = first_flow.transport else {
                panic!("expected a WireGuard flow");
            };
            send_tunnel_datagram(&first_session, b"first").await.unwrap();
            let first_target = accept_shadowsocks_udp_echo_once(&first, cipher, "test", b"")
                .await
                .unwrap();
            assert_eq!(first_target, ("127.0.0.1".to_owned(), endpoint));

            runtime.select_group("relays", "second").unwrap();
            let second_flow = runtime.open_udp_flow(request(), 30002, wait).await.unwrap();
            let UdpFlowTransport::Tunnel(second_session) = second_flow.transport else {
                panic!("expected a WireGuard flow");
            };
            send_tunnel_datagram(&second_session, b"second").await.unwrap();
            let second_target = accept_shadowsocks_udp_echo_once(&second, cipher, "test", b"")
                .await
                .unwrap();
            assert_eq!(second_target, first_target);
            assert_eq!(
                direct.try_recv_from(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
            );
            drop(first_session);
        })
        .await
        .expect("WireGuard did not send to both configured detours");
    }
}

#[cfg(test)]
mod routing_mode_tests {
    use super::*;
    use cn_dns::IpFamily;
    use cn_ir::clash::import_clash_yaml;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    async fn spawn_tagged_socks5(tag: &'static [u8]) -> (SocketAddr, Arc<RwLock<Vec<String>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(RwLock::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let seen_inner = Arc::clone(&seen_clone);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(hdr[1])];
                    if s.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if s.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 4];
                    if s.read_exact(&mut req).await.is_err() || req[1] != 1 {
                        return;
                    }
                    let host = match req[3] {
                        1 => {
                            let mut ip = [0u8; 4];
                            if s.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            Ipv4Addr::from(ip).to_string()
                        }
                        3 => {
                            let Ok(len) = s.read_u8().await else { return };
                            let mut name = vec![0u8; usize::from(len)];
                            if s.read_exact(&mut name).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&name).into_owned()
                        }
                        _ => return,
                    };
                    let Ok(port) = s.read_u16().await else {
                        return;
                    };
                    seen_inner.write().push(format!("{host}:{port}"));
                    if s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut byte = [0u8; 1];
                    while s.read_exact(&mut byte).await.is_ok() {
                        let mut out = tag.to_vec();
                        out.push(byte[0]);
                        if s.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, seen)
    }

    #[tokio::test]
    async fn dynamic_routing_modes_and_global_selector_switch_live_without_dropping_active_stream()
    {
        let wait = Duration::from_secs(5);
        timeout(wait, async {
            let (s1_addr, s1_seen) = spawn_tagged_socks5(b"S1:").await;
            let (s2_addr, s2_seen) = spawn_tagged_socks5(b"S2:").await;

            let direct_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let direct_tcp_port = direct_tcp.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = direct_tcp.accept().await {
                    tokio::spawn(async move {
                        let mut b = [0u8; 1];
                        while stream.read_exact(&mut b).await.is_ok() {
                            if stream.write_all(&[b'D', b':', b[0]]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });

            let direct_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let direct_udp_port = direct_udp.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok((n, peer)) = direct_udp.recv_from(&mut buf).await {
                    let mut reply = b"UDPD:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = direct_udp.send_to(&reply, peer).await;
                }
            });

            let yaml = format!(
                "\
mode: global
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {{name: s1, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: s2, type: socks5, server: 127.0.0.1, port: {}}}
proxy-groups:
  - {{name: Main, type: select, proxies: [s1, s2]}}
rules:
  - IP-CIDR,127.0.0.1/32,REJECT-DROP,no-resolve
  - MATCH,REJECT
",
                s1_addr.port(),
                s2_addr.port(),
            );
            let profile = import_clash_yaml(&yaml).unwrap();
            let dns = SharedDns::from_config(&profile.dns).unwrap();
            let fake_ip = dns
                .allocate_fake_ip("global.fake.test", IpFamily::V4)
                .unwrap();
            let runtime = ProxyRuntime::from_profile_with_dns(&profile, dns).unwrap();

            assert_eq!(runtime.routing_mode(), RoutingMode::Global);
            let proxies = runtime.proxies_json();
            assert_eq!(proxies["GLOBAL"]["type"], "Selector");
            assert_eq!(proxies["GLOBAL"]["now"], "Main");
            assert_eq!(
                proxies["GLOBAL"]["all"],
                serde_json::json!(["Main", "s1", "s2", "DIRECT", "REJECT"])
            );
            assert!(!runtime.drop_tun_open(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), direct_tcp_port),
                40000,
                "tcp"
            ));

            // 1. Open long-lived TCP session in Global mode (recovering Fake-IP domain for s1).
            let mut held_guard = runtime.telemetry().enter_session();
            let (mut held_stream, _) = runtime
                .connect_request(
                    Request {
                        host: Host::Ip(fake_ip),
                        port: 8443,
                    },
                    40001,
                    &mut held_guard,
                )
                .await
                .unwrap();
            held_stream.write_all(b"1").await.unwrap();
            let mut reply4 = [0u8; 4];
            held_stream.read_exact(&mut reply4).await.unwrap();
            assert_eq!(&reply4, b"S1:1");
            assert_eq!(s1_seen.read().as_slice(), &["global.fake.test:8443"]);
            let conns = runtime.active_connections();
            assert_eq!(conns[0].rule, "GLOBAL");

            // 2. Select `s2` directly on synthesized `GLOBAL` group -> new session hits `s2`.
            runtime.select_group("GLOBAL", "s2").unwrap();
            let mut s2_guard = runtime.telemetry().enter_session();
            let (mut s2_stream, _) = runtime
                .connect_request(
                    Request {
                        host: Host::Domain("two.example".to_string()),
                        port: 8080,
                    },
                    40002,
                    &mut s2_guard,
                )
                .await
                .unwrap();
            s2_stream.write_all(b"2").await.unwrap();
            s2_stream.read_exact(&mut reply4).await.unwrap();
            assert_eq!(&reply4, b"S2:2");
            assert_eq!(s2_seen.read().as_slice(), &["two.example:8080"]);
            drop(s2_stream);
            drop(s2_guard);

            // 3. Switch to Direct mode -> bypasses REJECT-DROP / MATCH,REJECT for TCP & UDP,
            // while `held_stream` on `s1` remains active!
            runtime.set_routing_mode(RoutingMode::Direct);
            assert_eq!(runtime.routing_mode(), RoutingMode::Direct);
            assert!(!runtime.drop_tun_open(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), direct_tcp_port),
                40003,
                "tcp"
            ));
            let mut d_guard = runtime.telemetry().enter_session();
            let (mut d_stream, _) = runtime
                .connect_request(
                    Request {
                        host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                        port: direct_tcp_port,
                    },
                    40003,
                    &mut d_guard,
                )
                .await
                .unwrap();
            let mut reply2 = [0u8; 3];
            d_stream.write_all(b"a").await.unwrap();
            d_stream.read_exact(&mut reply2).await.unwrap();
            assert_eq!(&reply2, b"D:a");
            drop(d_stream);
            drop(d_guard);

            let udp_out = runtime
                .exchange_udp_datagram(
                    Request {
                        host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                        port: direct_udp_port,
                    },
                    40004,
                    b"ping",
                    wait,
                )
                .await
                .unwrap();
            assert_eq!(udp_out, b"UDPD:ping");

            held_stream.write_all(b"3").await.unwrap();
            held_stream.read_exact(&mut reply4).await.unwrap();
            assert_eq!(&reply4, b"S1:3");

            // 4. Switch to Rule mode -> REJECT-DROP and MATCH,REJECT take effect for new traffic,
            // while `held_stream` still runs uninterrupted!
            runtime.set_routing_mode(RoutingMode::Rule);
            assert!(runtime.drop_tun_open(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), direct_tcp_port),
                40005,
                "tcp"
            ));
            let mut r_guard = runtime.telemetry().enter_session();
            let err = runtime
                .connect_request(
                    Request {
                        host: Host::Domain("blocked.example".to_string()),
                        port: 443,
                    },
                    40005,
                    &mut r_guard,
                )
                .await
                .err()
                .expect("expected NotAllowed in Rule mode");
            assert_eq!(err, Reply::NotAllowed);

            held_stream.write_all(b"4").await.unwrap();
            held_stream.read_exact(&mut reply4).await.unwrap();
            assert_eq!(&reply4, b"S1:4");

            // 5. Supervised outbound lock rejects profile reload while permitting live mode/group changes.
            runtime.lock_supervised_outbounds();
            let reload_err = runtime.reload_profile(&profile).unwrap_err();
            assert!(reload_err
                .to_string()
                .contains("profile reload cannot replace supervised external workers"));
            runtime.set_routing_mode(RoutingMode::Global);
            runtime.select_group("GLOBAL", "DIRECT").unwrap();
            assert_eq!(runtime.proxies_json()["GLOBAL"]["now"], "DIRECT");
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod contract_v2_tests {
    use super::*;
    use cn_dns::IpFamily;
    use cn_ir::clash::import_clash_yaml;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    #[tokio::test]
    async fn snapshot_v2_and_trace_live_inspect_fake_ip_and_active_session_without_side_effects() {
        let s1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let s1_port = s1.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = s1.accept().await {
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if conn.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let _ = conn.write_all(&[5, 0]).await;
                    let mut hdr = [0u8; 5];
                    if conn.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let mut rest = vec![0u8; usize::from(hdr[4]) + 2];
                    let _ = conn.read_exact(&mut rest).await;
                    let _ = conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                    let mut sink = [0u8; 32];
                    while let Ok(n) = conn.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                        let _ = conn.write_all(&sink[..n]).await;
                    }
                });
            }
        });

        let yaml = format!(
            "\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {{ name: hop-entry, type: socks5, server: 127.0.0.1, port: {s1_port} }}
proxy-groups:
  - {{ name: Main, type: select, proxies: [hop-entry, DIRECT] }}
rules:
  - DOMAIN-SUFFIX,observed.test,Main
  - MATCH,REJECT
"
        );
        let profile = import_clash_yaml(&yaml).unwrap();
        let dns = SharedDns::from_config(&profile.dns).unwrap();
        let fake_ip = dns
            .allocate_fake_ip("app.observed.test", IpFamily::V4)
            .unwrap();
        let runtime = ProxyRuntime::from_profile_with_dns(&profile, dns.clone()).unwrap();

        // 1. Live trace on an unallocated hostname must NOT allocate a Fake-IP mapping!
        assert_eq!(dns.fake_ip_count(), 1);
        let uncached_trace = runtime.trace_live(
            "fresh.observed.test",
            None,
            Some(443),
            Some("tcp"),
            None,
            None,
        );
        assert_eq!(dns.fake_ip_count(), 1);
        assert_eq!(uncached_trace["schema_version"], 2);
        assert_eq!(uncached_trace["origin"], "live_runtime");
        assert_eq!(uncached_trace["dns_step"]["status"], "domain_passthrough");
        assert_eq!(uncached_trace["rule_step"]["rule_index"], 0);
        assert_eq!(uncached_trace["outbound_chain"][0]["node"], "hop-entry");
        assert_eq!(uncached_trace["final_action"], "proxy");

        // 2. Live trace on the synthetic Fake-IP recovers the domain without mutating pool count.
        let fake_trace = runtime.trace_live(
            &fake_ip.to_string(),
            None,
            Some(443),
            Some("tcp"),
            None,
            None,
        );
        assert_eq!(fake_trace["dns_step"]["status"], "fake_ip_recovered");
        assert_eq!(
            fake_trace["dns_step"]["recovered_domain"],
            "app.observed.test"
        );
        assert_eq!(fake_trace["final_action"], "proxy");

        // 3. Open an active connection using the Fake-IP, then trace by connection ID (`conn_id`).
        let mut guard = runtime.telemetry().enter_session();
        let conn_id = guard.id();
        let (mut stream, _) = runtime
            .connect_request(
                Request {
                    host: Host::Ip(fake_ip),
                    port: 8443,
                },
                41111,
                &mut guard,
            )
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"ping");

        let by_id = runtime.trace_live("", None, None, None, None, Some(conn_id));
        assert_eq!(by_id["status"], "ok");
        assert_eq!(by_id["input"]["connection_id"], conn_id);
        assert_eq!(by_id["input"]["domain"], "app.observed.test");
        assert_eq!(by_id["dns_step"]["status"], "fake_ip_recovered");
        assert_eq!(by_id["group_hops"][0]["group"], "Main");
        assert_eq!(by_id["group_hops"][0]["selected"], "hop-entry");
        assert_eq!(by_id["outbound_chain"][0]["node"], "hop-entry");

        // 4. Verify `snapshot_v2` captures counts, takeover, groups, nodes, connections, and events.
        runtime.select_group("Main", "DIRECT").unwrap();
        let snap_v2 = runtime.snapshot_v2(false);
        assert_eq!(snap_v2["schema_version"], 2);
        assert_eq!(snap_v2["origin"], "live_runtime");
        assert_eq!(snap_v2["takeover"]["dns_enabled"], true);
        assert_eq!(snap_v2["takeover"]["fake_ip_pool"]["ipv4_used"], 1);
        assert_eq!(snap_v2["counts"]["active_connections"], 1);
        assert_eq!(snap_v2["counts"]["proxied_connections"], 1);
        assert_eq!(snap_v2["groups"]["Main"]["now"], "DIRECT");
        assert!(snap_v2["nodes"]["hop-entry"]["handshake_rtt_ms"].is_number());
        assert!(!snap_v2["events"].as_array().unwrap().is_empty());
    }
}
