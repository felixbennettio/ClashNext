//! Atomic policy hot-reload (`ArcSwap`), DNS/Fake-IP integration, and stateful group/telemetry coordinator.

use crate::{
    map_connect_error,
    outbound::{
        hash_target_addr, ConfigError, DialFailure, OutboundTable, RouteAction, SelectionError,
        Socks5UdpSession, TargetAddr, TargetHost, MAX_CHAIN_HOPS,
    },
    prober::ProbeError,
    protocols::{
        bind_udp_matching, BoxStream, ShadowsocksUpstream, TrojanUdpSession, UpstreamEndpoint,
    },
    telemetry::{
        ConnectionSnapshot, FailureKind, NodeLease, SessionGuard, Telemetry, TelemetrySnapshot,
        TrafficWindowSnapshot,
    },
    Host, Reply, Request,
};
use arc_swap::ArcSwap;
use cn_dns::{configured::SharedDns, resolver::webpki_root_store};
use cn_ir::model::IrProfile;
use cn_rules::{cnrb::LoadError as CnrbLoadError, CompileError as RuleCompileError, Decision, Query, RuleTable};
use parking_lot::RwLock;
use rustls::RootCertStore;
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Rules(#[from] RuleCompileError),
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
}

pub(crate) enum UdpFlowTransport {
    Direct(UdpSocket),
    Socks5(Socks5UdpSession),
    Shadowsocks {
        upstream: ShadowsocksUpstream,
        host: Host,
        port: u16,
    },
    Trojan(TrojanUdpSession),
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
    tls_roots: RwLock<RootCertStore>,
    telemetry: Arc<Telemetry>,
    listener_addr: RwLock<Option<SocketAddr>>,
    sniff_enabled: AtomicBool,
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
            policy: ArcSwap::from_pointee(CompiledPolicy { rules, outbounds }),
            selections: RwLock::new(selections),
            dns: RwLock::new(None),
            tls_roots: RwLock::new(roots),
            telemetry,
            listener_addr: RwLock::new(None),
            sniff_enabled: AtomicBool::new(false),
        })
    }

    pub fn from_profile(profile: &IrProfile) -> Result<Arc<Self>, RuntimeError> {
        Self::from_profile_with_roots(profile, webpki_root_store())
    }

    pub fn from_profile_with_roots(
        profile: &IrProfile,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::compile(&profile.rules)?);
        let outbounds = Arc::new(OutboundTable::from_profile_with_roots(profile, &roots)?);
        Ok(Self::new_with_roots(rules, outbounds, roots))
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
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::mmap_cnrb(cnrb_path, verify_sha256)?);
        let outbounds = Arc::new(OutboundTable::from_all_outbounds_with_roots(
            profile, &roots,
        )?);
        Ok(Self::new_with_roots(rules, outbounds, roots))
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
        if profile.allow_lan {
            return Err(RuntimeError::Outbound(ConfigError::new(
                "profile.allow-lan",
                "allow-lan is not supported; proxy listener must be loopback",
            )));
        }
        let rules = Arc::new(RuleTable::compile(&profile.rules)?);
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
        self.swap_compiled_policy(profile, rules, outbounds)
    }

    fn swap_compiled_policy(
        &self,
        profile: &IrProfile,
        rules: Arc<RuleTable>,
        outbounds: Arc<OutboundTable>,
    ) -> Result<(), RuntimeError> {
        if let Some(bound) = *self.listener_addr.read() {
            outbounds.ensure_not_listener(bound)?;
        }
        self.telemetry.ensure_nodes(outbounds.proxy_node_names());
        {
            let mut selections = self.selections.write();
            let mut next = outbounds.default_selections();
            for (group, previous_member) in selections.iter() {
                if outbounds.validate_selection(group, previous_member).is_ok() {
                    if let Some(ir_group) = profile.find_group(group) {
                        if ir_group.selected.is_none() {
                            next.insert(group.clone(), previous_member.clone());
                        }
                    }
                }
            }
            *selections = next;
        }
        self.policy
            .store(Arc::new(CompiledPolicy { rules, outbounds }));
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
        dns_evicted.saturating_add(self.telemetry.shrink_on_memory_warning())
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
        if candidates.is_empty() {
            return Err(ProbeError::Rejected);
        }
        let dns = self.dns.read().clone();
        let mut saw_reject = false;
        for (node_name, action) in candidates {
            match action {
                RouteAction::Reject => {
                    saw_reject = true;
                }
                RouteAction::Direct => {
                    let ip = match target_addr.host {
                        TargetHost::Ip(ip) => ip,
                        TargetHost::Domain(name) => {
                            if name
                                .strip_suffix('.')
                                .unwrap_or(name)
                                .eq_ignore_ascii_case("localhost")
                            {
                                IpAddr::V4(Ipv4Addr::LOCALHOST)
                            } else if let Some(dns_handle) = dns.as_ref() {
                                dns_handle
                                    .resolve_ip_for_routing(name)
                                    .await
                                    .ok()
                                    .flatten()
                                    .ok_or(ProbeError::ConnectFailed)?
                            } else {
                                return Err(ProbeError::ConnectFailed);
                            }
                        }
                    };
                    if !ip.is_loopback() {
                        return Err(ProbeError::Rejected);
                    }
                    if let Ok(tcp) = TcpStream::connect(SocketAddr::new(ip, target_addr.port)).await {
                        return Ok((Box::new(tcp), None, Vec::new()));
                    }
                }
                _ => {
                    if let Ok((stream, _, leases)) = self
                        .dial_route_action(policy, node_name, action, target_addr, 1)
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
        let policy = self.policy.load();
        policy.outbounds.validate_selection(group, member)?;
        self.selections
            .write()
            .insert(group.to_owned(), member.to_owned());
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
        let (domain_owned, mut destination): (Option<String>, Option<IpAddr>) = match request.host {
            Host::Ip(ip) => match dns.as_ref().and_then(|d| d.lookup_fake_ip_domain(ip)) {
                Some(recovered) => (Some(recovered), None),
                None => match sniffed_domain {
                    Some(sniffed) => (Some(sniffed.to_owned()), Some(ip)),
                    None => (None, Some(ip)),
                },
            },
            Host::Domain(name) => {
                let ip = name
                    .strip_suffix('.')
                    .unwrap_or(&name)
                    .eq_ignore_ascii_case("localhost")
                    .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));
                (Some(name), ip)
            }
        };
        let domain = domain_owned.as_deref();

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

        let candidates = {
            let selections = self.selections.read();
            policy.outbounds.resolve_candidates_hashed(
                target,
                &selections,
                &self.telemetry,
                hash_key,
            )
        };
        if candidates.is_empty() {
            self.telemetry.record_rejected();
            return Err(Reply::NotAllowed);
        }

        let rule_label = {
            let kind_name = serde_json::to_value(rule_kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{rule_kind:?}"));
            format!("{kind_name}[{rule_idx}]")
        };

        let mut last_failure = Reply::NotAllowed;
        for (node_name, action) in candidates {
            match action {
                RouteAction::Reject => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let resolved_ip = match (destination, domain, dns.as_ref()) {
                        (Some(ip), _, _) => ip,
                        (None, Some(name), Some(dns_handle)) => {
                            match dns_handle.resolve_ip_for_routing(name).await {
                                Ok(Some(ip)) => ip,
                                Ok(None) | Err(_) => {
                                    self.telemetry.record_rejected();
                                    return Err(Reply::HostUnreachable);
                                }
                            }
                        }
                        (None, _, _) => {
                            self.telemetry.record_rejected();
                            return Err(Reply::HostUnreachable);
                        }
                    };
                    if !resolved_ip.is_loopback() {
                        self.telemetry.record_rejected();
                        return Err(Reply::NotAllowed);
                    }
                    match TcpStream::connect(SocketAddr::new(resolved_ip, request.port)).await {
                        Ok(stream) => {
                            let local = stream.local_addr().ok();
                            let chains = if target == "DIRECT" {
                                vec!["DIRECT".to_string()]
                            } else {
                                vec!["DIRECT".to_string(), target.to_owned()]
                            };
                            guard.set_route_metadata(
                                "tcp",
                                src_port,
                                Some(resolved_ip),
                                request.port,
                                domain.unwrap_or(""),
                                rule_label,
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
                    .dial_route_action(&policy, node_name, action, target_addr, 1)
                    .await
                {
                    Ok((stream, local, leases)) => {
                        guard.attach_leases(leases);
                        let chains = if target == node_name {
                            vec![node_name.to_owned()]
                        } else {
                            vec![node_name.to_owned(), target.to_owned()]
                        };
                        guard.set_route_metadata(
                            "tcp",
                            src_port,
                            destination,
                            request.port,
                            domain.unwrap_or(""),
                            rule_label,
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
        hop_num: usize,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<(BoxStream, Option<SocketAddr>, Vec<NodeLease>), DialFailure>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if hop_num > MAX_CHAIN_HOPS {
                return Err(DialFailure {
                    reply: Reply::GeneralFailure,
                    kind: FailureKind::ProtocolError,
                });
            }
            let Some(endpoint) = action.upstream_endpoint() else {
                return Err(DialFailure {
                    reply: Reply::NotAllowed,
                    kind: FailureKind::PermissionDenied,
                });
            };

            let started = Instant::now();
            let (transport, local_addr, mut leases) = self
                .open_endpoint_transport(policy, node_name, endpoint, hop_num)
                .await?;

            let handshake_res = match action {
                RouteAction::Direct | RouteAction::Reject => unreachable!(),
                RouteAction::Socks5(u) => u.connect_over_stream(transport, target).await,
                RouteAction::Http(u) => u.connect_over_stream(transport, target).await,
                RouteAction::Trojan(u) => u.connect_over_stream(transport, target).await,
                RouteAction::Shadowsocks(u) => u.connect_over_stream(transport, target).await,
                RouteAction::Vless(u) => u.connect_over_stream(transport, target).await,
            };

            match handshake_res {
                Ok(stream) => {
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

    async fn open_endpoint_transport(
        &self,
        policy: &CompiledPolicy,
        node_name: &str,
        endpoint: &UpstreamEndpoint,
        hop_num: usize,
    ) -> Result<(BoxStream, Option<SocketAddr>, Vec<NodeLease>), DialFailure> {
        match endpoint {
            UpstreamEndpoint::Direct(addr) => match TcpStream::connect(*addr).await {
                Ok(tcp) => {
                    let local = tcp.local_addr().ok();
                    Ok((Box::new(tcp) as BoxStream, local, Vec::new()))
                }
                Err(err) => {
                    let reply = map_connect_error(err);
                    let kind = FailureKind::from_reply(reply, false);
                    self.telemetry.record_node_failure(node_name, kind);
                    Err(DialFailure { reply, kind })
                }
            },
            UpstreamEndpoint::Detour { via, host, port } => {
                let detour_candidates = {
                    let selections = self.selections.read();
                    policy
                        .outbounds
                        .resolve_candidates(via, &selections, &self.telemetry)
                };
                if detour_candidates.is_empty() {
                    let kind = FailureKind::PermissionDenied;
                    self.telemetry.record_node_failure(node_name, kind);
                    return Err(DialFailure {
                        reply: Reply::NotAllowed,
                        kind,
                    });
                }
                let hop_target = TargetAddr {
                    host: host.as_target_host(),
                    port: *port,
                };
                let mut last_err = DialFailure {
                    reply: Reply::NotAllowed,
                    kind: FailureKind::PermissionDenied,
                };
                for (detour_name, detour_action) in detour_candidates {
                    if matches!(detour_action, RouteAction::Direct | RouteAction::Reject) {
                        last_err = DialFailure {
                            reply: Reply::NotAllowed,
                            kind: FailureKind::PermissionDenied,
                        };
                        continue;
                    }
                    match self
                        .dial_route_action(
                            policy,
                            detour_name,
                            detour_action,
                            hop_target,
                            hop_num + 1,
                        )
                        .await
                    {
                        Ok(res) => return Ok(res),
                        Err(df) => last_err = df,
                    }
                }
                self.telemetry.record_node_failure(node_name, last_err.kind);
                Err(last_err)
            }
        }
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
        let ip = match (destination, target.host, dns) {
            (Some(ip), _, _) => Some(ip),
            (None, TargetHost::Domain(name), Some(dns)) => {
                dns.resolve_ip_for_routing(name).await.ok().flatten()
            }
            _ => None,
        };
        match ip {
            Some(ip) if ip.is_loopback() => Ok(SocketAddr::new(ip, target.port)),
            invalid => {
                self.telemetry.record_rejected();
                Err(if invalid.is_some() {
                    Reply::NotAllowed
                } else {
                    Reply::HostUnreachable
                })
            }
        }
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
                RouteAction::Reject => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let remote = self
                        .udp_direct_endpoint(destination, target_addr, dns.as_ref())
                        .await?;
                    last_failure = match timeout(attempt_timeout, connect_udp(remote)).await {
                        Ok(Ok(socket)) => {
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
                    return Ok(UdpFlow {
                        transport: UdpFlowTransport::Shadowsocks {
                            upstream: upstream.clone(),
                            host,
                            port,
                        },
                        node: Some(node.to_owned()),
                        _leases: Vec::new(),
                    });
                }
                _ => {}
            }
            let started = Instant::now();
            let opened = async {
                let (transport, leases) = match action {
                    RouteAction::Socks5(upstream) => {
                        let session = upstream.open_udp(target_addr).await?;
                        (UdpFlowTransport::Socks5(session), Vec::new())
                    }
                    RouteAction::Trojan(upstream) => {
                        let (stream, _, leases) = self
                            .open_endpoint_transport(&policy, node, upstream.upstream_endpoint(), 1)
                            .await?;
                        let session = upstream.open_udp_over_stream(stream, target_addr).await?;
                        (UdpFlowTransport::Trojan(session), leases)
                    }
                    _ => unreachable!("handled above"),
                };
                Ok((transport, leases))
            };
            match timeout(attempt_timeout, opened).await {
                Ok(Ok((transport, mut leases))) => {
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
                    self.telemetry.record_node_failure(node, FailureKind::TimedOut);
                    last_failure = Reply::GeneralFailure;
                }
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
                RouteAction::Reject => {
                    self.telemetry.record_rejected();
                    return Err(Reply::NotAllowed);
                }
                RouteAction::Direct => {
                    let remote = self
                        .udp_direct_endpoint(destination, target_addr, dns.as_ref())
                        .await?;
                    let direct_res = timeout(deadline, async {
                        let sock = connect_udp(remote).await?;
                        sock.send(payload).await?;
                        let mut buf = vec![0u8; 65_535];
                        let n = sock.recv(&mut buf).await?;
                        buf.truncate(n);
                        Ok::<Vec<u8>, io::Error>(buf)
                    })
                    .await;
                    match direct_res {
                        Ok(Ok(reply_bytes)) => {
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(reply_bytes);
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
                    let started = Instant::now();
                    match timeout(deadline, u.exchange_udp(target_addr, payload)).await {
                        Ok(Ok(reply_bytes)) => {
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(reply_bytes);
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
                    match timeout(deadline, u.exchange_udp(target_addr, payload)).await {
                        Ok(Ok(reply_bytes)) => {
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(reply_bytes);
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
                            .open_endpoint_transport(&policy, node_name, u.upstream_endpoint(), 1)
                            .await?;
                        u.exchange_udp_over_stream(transport, target_addr, payload)
                            .await
                    };
                    match timeout(deadline, fut).await {
                        Ok(Ok(reply_bytes)) => {
                            let _lease = self
                                .telemetry
                                .record_node_success(node_name, started.elapsed());
                            self.telemetry
                                .add_traffic(payload.len() as u64, reply_bytes.len() as u64);
                            return Ok(reply_bytes);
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
                RouteAction::Http(_) | RouteAction::Vless(_) => {
                    last_failure = Reply::CommandNotSupported;
                }
            }
        }
        Err(last_failure)
    }
}

async fn connect_udp(remote: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(bind_udp_matching(remote)).await?;
    socket.connect(remote).await?;
    Ok(socket)
}
