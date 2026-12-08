//! Opt-in, process-isolated compatibility outbounds.

mod singbox;
mod xray;

use crate::{
    outbound::{ConfigError, DialFailure, OutboundTable, Socks5Upstream},
    protocols::{ShadowsocksUpstream, SS_MAX_UDP_PAYLOAD},
    runtime::{EngineBackend, ProxyRuntime, RuntimeError},
};
use cn_ir::model::{IrProfile, OutboundNode, OutboundSettings};
use cn_rules::{RuleCatalog, RuleTable};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use serde_json::json;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    path::Path,
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

const MAX_WORKERS: usize = 16;
const START_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const INBOUND_USER: &str = "clashnext";
const OUTBOUND_NAME: &str = "clashnext-legacy";

// Keep an encrypted IPv6 datagram inside Mihomo's smallest UDP buffer (8 KiB)
// and a single Snell AEAD record. Larger writes can become separate datagrams.
const SNELL_MAX_UDP_PAYLOAD: usize = 8192 - 16 - (1 + 16 + 2) - 16;
/// Owns the compatibility processes for the compiled policy. Call `shutdown`
/// to terminate and reap all workers before leaving the async runtime.
#[must_use]
pub struct BridgeSupervisor {
    stop: watch::Sender<bool>,
    workers: JoinSet<()>,
}

#[derive(Clone, Copy)]
enum Engine {
    Mihomo,
    SingBox,
    Xray,
}

struct PendingWorker {
    // Keep the address reserved through rule validation and until just before spawn.
    reservation: TcpListener,
    ss_reservation: Option<(TcpListener, UdpSocket)>,
    state_dir: Option<tempfile::TempDir>,
    config: Zeroizing<Vec<u8>>,
    ingress: Socks5Upstream,
    alive: watch::Sender<()>,
}

impl BridgeSupervisor {
    /// Starts one Mihomo worker for each compiled SSR, Snell, or Mieru outbound. With a CNRB,
    /// all declared outbounds are compiled since any may be selected by a rule.
    pub async fn start_mihomo(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        all_outbounds: bool,
        roots: RootCertStore,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start_mihomo_with_catalog(profile, executable, cnrb_path, None, all_outbounds, roots)
            .await
    }

    pub async fn start_mihomo_with_catalog(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
        roots: RootCertStore,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start(
            profile,
            executable,
            cnrb_path,
            catalog,
            all_outbounds,
            roots,
            Engine::Mihomo,
            None,
        )
        .await
    }

    /// Starts one Sing-box worker per routed Sing-box-capable outbound.
    pub async fn start_singbox(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        all_outbounds: bool,
        roots: RootCertStore,
        custom_ca_der: Option<&[u8]>,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start_singbox_with_catalog(
            profile,
            executable,
            cnrb_path,
            None,
            all_outbounds,
            roots,
            custom_ca_der,
        )
        .await
    }

    pub async fn start_singbox_with_catalog(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
        roots: RootCertStore,
        custom_ca_der: Option<&[u8]>,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start(
            profile,
            executable,
            cnrb_path,
            catalog,
            all_outbounds,
            roots,
            Engine::SingBox,
            custom_ca_der,
        )
        .await
    }

    /// Starts one Xray v25.10.15 worker per routed VLESS node. Xray validates TLS
    /// with system roots. Native outbounds retain their ordinary WebPKI roots.
    pub async fn start_xray(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        all_outbounds: bool,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start_xray_with_catalog(profile, executable, cnrb_path, None, all_outbounds).await
    }

    pub async fn start_xray_with_catalog(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        Self::start(
            profile,
            executable,
            cnrb_path,
            catalog,
            all_outbounds,
            cn_dns::resolver::webpki_root_store(),
            Engine::Xray,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_engine(
        backend: EngineBackend,
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
        roots: RootCertStore,
        custom_ca_der: Option<&[u8]>,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        let engine = match backend {
            EngineBackend::RustNative => {
                return Err(bridge_error("rust-native does not use an external worker").into())
            }
            EngineBackend::Mihomo => Engine::Mihomo,
            EngineBackend::SingBox => Engine::SingBox,
            EngineBackend::Xray => Engine::Xray,
        };
        Self::start(
            profile,
            executable,
            cnrb_path,
            catalog,
            all_outbounds,
            roots,
            engine,
            custom_ca_der,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
        roots: RootCertStore,
        engine: Engine,
        custom_ca_der: Option<&[u8]>,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        if profile.allow_lan {
            return Err(
                ConfigError::new("profile.allow-lan", "proxy listener must be loopback").into(),
            );
        }
        let executable = executable
            .canonicalize()
            .map_err(|_| bridge_error("cannot resolve bridge executable"))?;
        if !executable.is_file() {
            return Err(bridge_error("bridge executable must be a file").into());
        }
        let rules = match cnrb_path {
            Some(path) => RuleTable::mmap_cnrb(path, true)?,
            None => match catalog {
                Some(cat) => RuleTable::compile_profile(profile, cat)?,
                None => {
                    let default_cat = RuleCatalog::from_profile(profile, None, None, None)?;
                    RuleTable::compile_profile(profile, &default_cat)?
                }
            },
        };
        let (outbounds, pending) = prepare_workers(
            profile,
            &roots,
            all_outbounds || cnrb_path.is_some(),
            engine,
            custom_ca_der,
        )?;
        if pending.is_empty() {
            match engine {
                Engine::Mihomo => {
                    return Err(bridge_error("profile has no routed Mihomo bridge nodes").into())
                }
                Engine::SingBox => {
                    return Err(bridge_error("profile has no routed Sing-box bridge nodes").into())
                }
                Engine::Xray => {}
            }
        }

        let (stop, _) = watch::channel(false);
        let mut supervisor = Self {
            stop,
            workers: JoinSet::new(),
        };
        for worker in pending {
            if let Err(error) = supervisor.start_worker(engine, &executable, worker).await {
                supervisor.shutdown().await;
                return Err(error.into());
            }
        }
        let bootstrap = Arc::new(crate::bootstrap::BootstrapDns::from_dns_config(
            &profile.dns,
            &roots,
        ));
        let runtime = ProxyRuntime::new_with_roots(Arc::new(rules), Arc::new(outbounds), roots);
        runtime.set_bootstrap_dns(bootstrap);
        runtime.set_routing_mode(profile.mode);
        runtime.set_engine_backend(match engine {
            Engine::Mihomo => EngineBackend::Mihomo,
            Engine::SingBox => EngineBackend::SingBox,
            Engine::Xray => EngineBackend::Xray,
        });
        runtime.lock_supervised_outbounds();
        Ok((runtime, supervisor))
    }

    async fn start_worker(
        &mut self,
        engine: Engine,
        executable: &Path,
        worker: PendingWorker,
    ) -> io::Result<()> {
        let PendingWorker {
            reservation,
            ss_reservation,
            state_dir,
            config,
            ingress,
            alive,
        } = worker;
        let address = reservation.local_addr()?;
        let ss_address = ss_reservation
            .as_ref()
            .map(|(tcp, _)| tcp.local_addr())
            .transpose()?;
        // Clear engine-specific environment overrides before supplying the isolated config.
        let mut command = Command::new(executable);
        command.env_clear();
        #[cfg(windows)]
        {
            // Keep a console break sent to cn's group from also stopping its workers.
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
            if let Some(root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
        }
        let mut reservation = Some(reservation);
        let mut ss_reservation = ss_reservation;
        let state = match engine {
            Engine::Mihomo => {
                let state = tempfile::Builder::new()
                    .prefix("cn-mihomo-")
                    .tempdir()
                    .map_err(|_| bridge_error("cannot create Mihomo state directory"))?;
                command
                    .arg("-d")
                    .arg(state.path())
                    .args(["-f", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null());
                Some(state)
            }
            Engine::SingBox => {
                let dir =
                    state_dir.ok_or_else(|| bridge_error("missing Sing-box state directory"))?;
                let config_path = dir.path().join("config.json");
                singbox::write_private_file(&config_path, &config)
                    .map_err(|_| bridge_error("cannot write Sing-box configuration"))?;
                command
                    .arg("run")
                    .arg("-D")
                    .arg(dir.path())
                    .arg("-c")
                    .arg(&config_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null());
                // Sing-box reads config.json immediately on startup; release port reservations
                // right before spawn and verify ownership via the authenticated SOCKS5 probe.
                drop(reservation.take());
                drop(ss_reservation.take());
                Some(dir)
            }
            Engine::Xray => {
                command
                    .args(["run", "-format", "json", "-c", "stdin:"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped());
                None
            }
        };
        command.stderr(Stdio::null()).kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| bridge_error("cannot start bridge executable"))?;
        let ready = timeout(START_TIMEOUT, async {
            if !matches!(engine, Engine::SingBox) {
                if matches!(engine, Engine::Xray) {
                    xray::check_banner(&mut child).await?;
                }
                let mut stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| bridge_error("cannot open bridge configuration pipe"))?;
                stdin
                    .write_all(&config)
                    .await
                    .map_err(|_| bridge_error("cannot deliver bridge configuration"))?;
                // Both workers read the entire configuration through EOF. Hold the
                // reservations until the last possible moment before they bind.
                drop(reservation.take());
                drop(ss_reservation.take());
                drop(stdin);
                if matches!(engine, Engine::Xray) {
                    xray::wait_for_bind(&mut child).await?;
                }
            }
            wait_for_ingress(&mut child, address, &ingress, ss_address).await
        })
        .await;
        let error = match ready {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(bridge_error("bridge ingress startup timed out")),
        };
        if let Some(error) = error {
            let _ = child.kill().await;
            return Err(error);
        }
        if let Some(mut stdout) = child.stdout.take() {
            // Discard private Xray warnings without filling its pipe or exposing
            // destinations in cn output. Shutdown also joins this reader.
            let mut stop = self.stop.subscribe();
            self.workers.spawn(async move {
                let mut sink = tokio::io::sink();
                tokio::select! {
                    _ = tokio::io::copy(&mut stdout, &mut sink) => (),
                    _ = stop.changed() => (),
                }
            });
        }
        let mut stop = self.stop.subscribe();
        self.workers.spawn(async move {
            tokio::select! {
                _ = child.wait() => { drop(alive); }
                _ = stop.changed() => {
                    drop(alive);
                    let _ = child.kill().await;
                }
            }
            drop(state);
        });
        Ok(())
    }

    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        while self.workers.join_next().await.is_some() {}
    }
}

fn prepare_workers(
    profile: &IrProfile,
    roots: &RootCertStore,
    all_outbounds: bool,
    engine: Engine,
    custom_ca_der: Option<&[u8]>,
) -> Result<(OutboundTable, Vec<PendingWorker>), ConfigError> {
    let mut pending = Vec::new();
    let table = OutboundTable::with_bridge_routes(profile, roots, all_outbounds, |node| {
        let selected = match engine {
            Engine::Mihomo => matches!(
                node.settings,
                OutboundSettings::ShadowsocksR { .. }
                    | OutboundSettings::Snell { .. }
                    | OutboundSettings::Mieru { .. }
            ),
            Engine::SingBox => singbox::is_selected(node),
            Engine::Xray => matches!(node.settings, OutboundSettings::Vless { .. }),
        };
        if !selected {
            return Ok(None);
        }
        if pending.len() == MAX_WORKERS {
            return Err(ConfigError::new(
                "proxies",
                "at most 16 bridge nodes are supported",
            ));
        }
        let worker = match engine {
            Engine::Mihomo => PendingWorker::new(node)?,
            Engine::SingBox => singbox::prepare(profile, node, custom_ca_der)?,
            Engine::Xray => xray::prepare(node)?,
        };
        let ingress = worker.ingress.clone();
        pending.push(worker);
        Ok(Some(ingress))
    })?;
    Ok((table, pending))
}

impl PendingWorker {
    fn new(node: &OutboundNode) -> Result<Self, ConfigError> {
        let path = format!("proxies[{}]", node.name);
        let outbound = mihomo_outbound(node, &path)?;
        let udp_limit = node.udp.then_some(match node.settings {
            OutboundSettings::Snell { .. } => SNELL_MAX_UDP_PAYLOAD,
            _ => SS_MAX_UDP_PAYLOAD,
        });
        let quic = matches!(node.settings, OutboundSettings::Snell { quic: true, .. });
        let mut worker =
            Self::reserve(outbound, if quic { None } else { udp_limit }).map_err(|e| {
                let reason = match e.kind() {
                    io::ErrorKind::AddrInUse => "Mihomo ingress port in use",
                    io::ErrorKind::PermissionDenied => "Mihomo ingress bind denied",
                    _ => "cannot prepare Mihomo ingress",
                };
                ConfigError::new(&path, reason)
            })?;
        if let OutboundSettings::Snell {
            quic: true, psk, ..
        } = &node.settings
        {
            let ip = node
                .server
                .parse()
                .map_err(|_| ConfigError::new(path, "invalid Snell server IP"))?;
            worker.ingress.snell_quic = Some(Arc::new(crate::snell::quic::Upstream::new(
                SocketAddr::new(ip, node.port),
                psk,
                worker.alive.subscribe(),
            )));
        }
        Ok(worker)
    }

    fn reserve(outbound: serde_json::Value, udp_limit: Option<usize>) -> io::Result<Self> {
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = reservation.local_addr()?;
        let password = random_password()?;
        let (alive, active) = watch::channel(());
        let mut listeners = vec![json!({
            "type": "socks", "name": "clashnext-in", "listen": "127.0.0.1",
            "port": addr.port().to_string(), "udp": false,
            "users": [{ "username": INBOUND_USER, "password": &password }],
        })];
        let (ss_reservation, bridge_udp) = if let Some(limit) = udp_limit {
            let sockets = reserve_ss_ingress()?;
            let ss_addr = sockets.0.local_addr()?;
            let ss_password = Zeroizing::new(random_password()?);
            listeners.push(json!({
                "type": "shadowsocks", "name": "clashnext-udp", "listen": "127.0.0.1",
                "port": ss_addr.port().to_string(), "udp": true,
                "cipher": "aes-128-gcm", "password": ss_password.as_str(),
            }));
            let udp = ShadowsocksUpstream::bridge_udp(ss_addr, ss_password.as_bytes(), limit);
            (Some(sockets), Some(Arc::new(udp)))
        } else {
            (None, None)
        };
        // A single fixed MATCH target keeps unrelated profile and routing data out
        // of the child. A failed compatibility dial cannot use Mihomo's DIRECT.
        let config = json!({
            "allow-lan": false,
            "listeners": listeners,
            "mode": "rule",
            "log-level": "silent",
            "geo-auto-update": false,
            "find-process-mode": "off",
            "dns": { "enable": false },
            "profile": { "store-selected": false, "store-fake-ip": false },
            "proxies": [outbound],
            "rules": [format!("MATCH,{OUTBOUND_NAME}")],
        });
        let config = serde_json::to_vec(&config)
            .map_err(|_| bridge_error("cannot encode Mihomo configuration"))?;
        Ok(Self {
            reservation,
            ss_reservation,
            state_dir: None,
            config: Zeroizing::new(config),
            ingress: Socks5Upstream::bridged(
                addr,
                INBOUND_USER.into(),
                password,
                active,
                bridge_udp,
            ),
            alive,
        })
    }
}

fn random_password() -> io::Result<String> {
    let mut secret = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *secret)
        .map_err(|_| bridge_error("cannot generate bridge ingress credentials"))?;
    Ok(hex::encode(&*secret))
}

fn reserve_ss_ingress() -> io::Result<(TcpListener, UdpSocket)> {
    let mut last_error = None;
    for _ in 0..64 {
        // Ask the OS for the first port. After a collision, sample the dynamic
        // range independently: adjacent UDP ports may all be excluded for TCP.
        let port = if last_error.is_none() {
            0
        } else {
            let mut bytes = [0; 2];
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| bridge_error("cannot choose ingress port"))?;
            49152 + (u16::from_ne_bytes(bytes) % 16384)
        };
        let bind_pair = || -> io::Result<_> {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?;
            let tcp = TcpListener::bind(udp.local_addr()?)?;
            Ok((tcp, udp))
        };
        match bind_pair() {
            Err(e)
                if e.kind() == io::ErrorKind::AddrInUse
                    || (cfg!(windows) && e.raw_os_error() == Some(10013)) =>
            {
                last_error = Some(e)
            }
            result => return result,
        }
    }
    Err(last_error.unwrap_or_else(|| bridge_error("cannot reserve Mihomo Shadowsocks ingress")))
}

pub(crate) async fn while_worker_alive<T>(
    alive: &watch::Receiver<()>,
    operation: impl std::future::Future<Output = Result<T, DialFailure>>,
) -> Result<T, DialFailure> {
    // The supervisor never sends a value. Closure signals exit or shutdown.
    if alive.has_changed().is_err() {
        return Err(DialFailure::general());
    }
    let mut alive = alive.clone();
    tokio::select! {
        biased;
        _ = alive.changed() => Err(DialFailure::general()),
        result = operation => result,
    }
}

fn mihomo_mieru(node: &OutboundNode, path: &str) -> Result<serde_json::Value, ConfigError> {
    let OutboundSettings::Mieru {
        username,
        password,
        port_range,
        transport,
        multiplexing,
        handshake_mode,
    } = &node.settings
    else {
        return Err(ConfigError::new(path, "expected Mieru settings"));
    };
    cn_ir::clash::validate_mieru(node, path)
        .map_err(|_| ConfigError::new(path, "invalid Mieru settings"))?;
    let ip: IpAddr = node
        .server
        .parse()
        .map_err(|_| ConfigError::new(path, "Mieru requires a numeric server address"))?;
    if ip.is_unspecified()
        || node.tls.is_some()
        || node.dialer_proxy.is_some()
        || node.tfo
        || node.mptcp
        || node.interface_name.is_some()
        || node.routing_mark.is_some()
    {
        return Err(ConfigError::new(
            path,
            "invalid Mieru endpoint or socket overrides",
        ));
    }
    let mut outbound = json!({
        "name": OUTBOUND_NAME, "type": "mieru", "server": ip.to_string(),
        "username": username, "password": password, "transport": transport, "udp": node.udp,
    });
    if port_range.is_empty() {
        outbound["port"] = json!(node.port);
    } else {
        outbound["port-range"] = json!(port_range);
    }
    if let Some(mode) = multiplexing {
        outbound["multiplexing"] = json!(mode);
    }
    if let Some(mode) = handshake_mode {
        outbound["handshake-mode"] = json!(mode);
    }
    Ok(outbound)
}

fn validate_ssr_modes(
    cipher: &str,
    protocol: &str,
    obfs: &str,
    path: &str,
) -> Result<String, ConfigError> {
    // The v1.19.15 SSR adapter accepts legacy stream methods and none/dummy.
    // Its Shadowsocks AEAD methods are only valid for the separate UDP ingress.
    let cipher = cipher.to_ascii_lowercase();
    if !matches!(
        cipher.as_str(),
        "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "rc4-md5"
            | "chacha20"
            | "chacha20-ietf"
            | "xchacha20"
            | "none"
            | "dummy"
    ) {
        return Err(ConfigError::new(path, "unsupported Mihomo SSR cipher"));
    }
    if !matches!(
        protocol,
        "origin"
            | "auth_sha1_v4"
            | "auth_aes128_md5"
            | "auth_aes128_sha1"
            | "auth_chain_a"
            | "auth_chain_b"
    ) {
        return Err(ConfigError::new(path, "unsupported Mihomo SSR protocol"));
    }
    if !matches!(
        obfs,
        "plain"
            | "http_simple"
            | "http_post"
            | "random_head"
            | "tls1.2_ticket_auth"
            | "tls1.2_ticket_fastauth"
    ) {
        return Err(ConfigError::new(path, "unsupported Mihomo SSR obfs"));
    }
    Ok(cipher)
}

fn mihomo_outbound(node: &OutboundNode, path: &str) -> Result<serde_json::Value, ConfigError> {
    if matches!(node.settings, OutboundSettings::Mieru { .. }) {
        return mihomo_mieru(node, path);
    }
    let ip: IpAddr = node
        .server
        .parse()
        .map_err(|_| ConfigError::new(path, "Mihomo bridge requires a numeric server address"))?;
    if ip.is_unspecified() || node.port == 0 {
        return Err(ConfigError::new(path, "invalid Mihomo bridge endpoint"));
    }
    if node.tls.is_some()
        || node.dialer_proxy.is_some()
        || node.tfo
        || node.mptcp
        || node.interface_name.is_some()
        || node.routing_mark.is_some()
    {
        return Err(ConfigError::new(
            path,
            "Mihomo bridge does not support TLS, detour or socket overrides",
        ));
    }
    match &node.settings {
        OutboundSettings::ShadowsocksR {
            cipher,
            password,
            protocol,
            protocol_param,
            obfs,
            obfs_param,
        } => {
            if [cipher, password, protocol, obfs]
                .iter()
                .any(|s| s.is_empty())
            {
                return Err(ConfigError::new(path, "invalid Mihomo SSR settings"));
            }
            let cipher = validate_ssr_modes(cipher, protocol, obfs, path)?;
            Ok(json!({
                "name": OUTBOUND_NAME, "type": "ssr", "server": ip.to_string(), "port": node.port,
                "cipher": cipher, "password": password, "protocol": protocol, "protocol-param": protocol_param,
                "obfs": obfs, "obfs-param": obfs_param, "udp": node.udp,
            }))
        }
        OutboundSettings::Snell {
            psk,
            version,
            obfs,
            obfs_host,
            reuse,
            quic,
        } => {
            if *quic && (*version != 5 || !node.udp) {
                return Err(ConfigError::new(
                    path,
                    "QUIC relay requires version 5 and udp: true",
                ));
            }
            if psk.trim().is_empty() {
                return Err(ConfigError::new(path, "Snell PSK must not be blank"));
            }
            if !(1..=5).contains(version) {
                return Err(ConfigError::new(
                    path,
                    "Mihomo bridge supports Snell versions 1 through 5",
                ));
            }
            if *reuse && *version < 4 {
                return Err(ConfigError::new(
                    path,
                    "explicit Snell reuse requires version 4 or 5",
                ));
            }
            if node.udp && *version < 3 {
                return Err(ConfigError::new(
                    path,
                    "Snell UDP requires version 3 or later",
                ));
            }
            let mut outbound = json!({
                "name": OUTBOUND_NAME, "type": "snell", "server": ip.to_string(), "port": node.port,
                "psk": psk, "version": version, "udp": node.udp && !*quic,
            });
            if *reuse {
                outbound["reuse"] = json!(true);
            }
            match obfs.as_deref() {
                None if obfs_host.is_none() => (),
                Some(mode @ ("http" | "tls")) => {
                    let mut opts = json!({"mode": mode});
                    if let Some(host) = obfs_host {
                        if rustls::pki_types::ServerName::try_from(host.as_str()).is_err() {
                            return Err(ConfigError::new(path, "invalid Snell obfuscation host"));
                        }
                        opts["host"] = json!(host);
                    }
                    outbound["obfs-opts"] = opts;
                }
                _ => {
                    return Err(ConfigError::new(
                        path,
                        "unsupported Snell obfuscation settings",
                    ))
                }
            }
            Ok(outbound)
        }
        _ => Err(ConfigError::new(path, "unsupported Mihomo bridge protocol")),
    }
}

async fn wait_for_ingress(
    child: &mut Child,
    address: SocketAddr,
    ingress: &Socks5Upstream,
    ss_address: Option<SocketAddr>,
) -> io::Result<()> {
    loop {
        if child.try_wait()?.is_some() {
            return Err(bridge_error("worker exited before SOCKS5 readiness"));
        }
        let probe = async {
            ingress.probe_bridge(address).await?;
            // Pinned Mihomo binds UDP before TCP on a Shadowsocks listener.
            if let Some(ss_address) = ss_address {
                tokio::net::TcpStream::connect(ss_address)
                    .await
                    .map_err(|_| DialFailure::general())?;
            }
            Ok::<(), DialFailure>(())
        };
        if matches!(timeout(PROBE_TIMEOUT, probe).await, Ok(Ok(()))) {
            return if child.try_wait()?.is_none() {
                Ok(())
            } else {
                Err(bridge_error("worker exited during SOCKS5 readiness"))
            };
        }
        sleep(Duration::from_millis(25)).await;
    }
}

fn bridge_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversize_snell_datagrams_fail_before_send() {
        let worker = PendingWorker::new(&snell(3, true, None, None)).unwrap();
        let (ss, _) = worker.ingress.udp_ingress().unwrap();
        let ss_addr = ss.direct_endpoint().unwrap();
        let remote: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        let payload = vec![0; SNELL_MAX_UDP_PAYLOAD + 1];
        let target = crate::outbound::TargetAddr {
            host: crate::outbound::TargetHost::Ip(remote.ip()),
            port: remote.port(),
        };
        assert!(timeout(
            Duration::from_secs(1),
            ss.exchange_udp_verified(ss_addr, None, target, &payload)
        )
        .await
        .unwrap()
        .is_err());
        assert!(ss
            .open_udp_session(ss_addr, None, remote)
            .await
            .unwrap()
            .send(&payload)
            .await
            .is_err());
    }

    const TEST_PSK: &str = "test-only-snell-psk";

    fn snell(version: u8, udp: bool, mode: Option<&str>, host: Option<&str>) -> OutboundNode {
        OutboundNode {
            name: "edge".into(),
            server: "192.0.2.1".into(),
            port: 8000,
            udp,
            settings: OutboundSettings::Snell {
                psk: TEST_PSK.into(),
                reuse: false,
                quic: false,
                version,
                obfs: mode.map(str::to_owned),
                obfs_host: host.map(str::to_owned),
            },
            ..OutboundNode::direct()
        }
    }

    #[test]
    fn quic_mode_keeps_tcp_worker_without_ordinary_udp_ingress() {
        let mut node = snell(5, true, None, None);
        if let OutboundSettings::Snell { quic, .. } = &mut node.settings {
            *quic = true;
        }
        let worker = PendingWorker::new(&node).unwrap();
        let config: serde_json::Value = serde_json::from_slice(&worker.config).unwrap();
        assert_eq!(config["listeners"].as_array().unwrap().len(), 1);
        assert_eq!(config["proxies"][0]["udp"], false);
        assert_eq!(config["proxies"][0]["version"], 5);
        assert!(worker.ingress.snell_quic.is_some());
        assert!(worker.ingress.udp_ingress().is_none());
        assert!(worker.ingress.supports_udp());
        node.udp = false;
        assert!(PendingWorker::new(&node).is_err());
    }

    #[test]
    fn snell_encodes_versions_and_only_explicit_obfs_options() {
        for (version, mode, host) in [
            (1, None, None),
            (2, Some("tls"), None),
            (3, Some("http"), Some("cover.example")),
            (4, None, None),
            (5, None, None),
        ] {
            let node = snell(version, false, mode, host);
            let proxy = mihomo_outbound(&node, "proxies[0]").unwrap();
            assert_eq!(proxy["type"], "snell");
            assert_eq!(proxy["version"], version);
            assert_eq!(proxy["udp"], false);
            assert!(proxy["psk"].as_str() == Some(TEST_PSK));
            assert_eq!(proxy.get("obfs-opts").is_some(), mode.is_some());
            assert_eq!(proxy["obfs-opts"]["mode"].as_str(), mode);
            assert_eq!(proxy["obfs-opts"]["host"].as_str(), host);
        }
    }

    #[test]
    fn invalid_snell_ir_is_rejected_before_reserving_ingress() {
        let reject = |node: OutboundNode| {
            let Err(error) = PendingWorker::new(&node) else {
                panic!("accepted invalid node")
            };
            assert!(!format!("{error:?}").contains(TEST_PSK));
        };
        for version in [0, 6, 255] {
            reject(snell(version, false, None, None));
        }
        for version in [1, 2] {
            reject(snell(version, true, None, None));
        }
        reject(snell(3, false, Some("unknown"), None));
        reject(snell(3, false, None, Some("orphan.example")));
        reject(snell(3, false, Some("http"), Some("bad\r\nhost")));
        let base = snell(3, false, None, None);
        let mut blank = base.clone();
        if let OutboundSettings::Snell { psk, .. } = &mut blank.settings {
            psk.clear();
        }
        reject(blank);
        for node in [
            OutboundNode {
                server: "domain.example".into(),
                ..base.clone()
            },
            OutboundNode {
                server: "::".into(),
                ..base.clone()
            },
            OutboundNode {
                port: 0,
                ..base.clone()
            },
            OutboundNode {
                tls: Some(Default::default()),
                ..base.clone()
            },
            OutboundNode {
                tfo: true,
                ..base.clone()
            },
            OutboundNode {
                mptcp: true,
                ..base.clone()
            },
            OutboundNode {
                routing_mark: Some(1),
                ..base.clone()
            },
            OutboundNode {
                interface_name: Some("lo".into()),
                ..base.clone()
            },
            OutboundNode {
                dialer_proxy: Some("other".into()),
                ..base
            },
        ] {
            reject(node);
        }
    }

    #[test]
    fn workers_follow_groups_and_external_rule_policy() {
        let mut profile = cn_ir::clash::import_clash_yaml(
            "proxies: [{name: edge, type: snell, server: 192.0.2.1, port: 8000, psk: test}]\nproxy-groups: [{name: Group, type: select, proxies: [edge]}]\nrules: ['MATCH,Group']",
        ).unwrap();
        let unused = OutboundNode {
            name: "unused".into(),
            ..snell(6, false, None, None)
        };
        profile.nodes.push(unused);
        let roots = RootCertStore::empty();
        assert!(OutboundTable::from_profile_with_roots(&profile, &roots).is_ok());
        assert!(OutboundTable::from_all_outbounds_with_roots(&profile, &roots).is_err());
        let (table, pending) =
            prepare_workers(&profile, &roots, false, Engine::Mihomo, None).unwrap();
        assert_eq!(pending.len(), 1);
        assert!(table.proxy_node_names().any(|name| name == "edge"));
        assert!(!pending[0].ingress.supports_udp());
        assert!(prepare_workers(&profile, &roots, true, Engine::Mihomo, None).is_err());
    }

    #[test]
    fn udp_opt_in_keeps_socks_tcp_only_and_uses_separate_credentials() {
        let profile = cn_ir::clash::import_clash_yaml(
            "proxies: [{name: test, type: ssr, server: 127.0.0.1, port: 8000, cipher: aes-128-cfb, password: secret, protocol: auth_aes128_sha1, obfs: http_simple}]\nrules: ['MATCH,test']",
        ).unwrap();
        let ssr = profile.find_node("test").unwrap().clone();
        for (mut node, udp) in [
            (ssr.clone(), false),
            (ssr, true),
            (snell(3, false, None, None), false),
            (snell(3, true, None, None), true),
        ] {
            node.udp = udp;
            let worker = PendingWorker::new(&node).unwrap();
            let config: serde_json::Value = serde_json::from_slice(&worker.config).unwrap();
            let listeners = config["listeners"].as_array().unwrap();
            assert_eq!(listeners.len(), if udp { 2 } else { 1 });
            assert_eq!(config["proxies"][0]["udp"], udp);
            assert_eq!(config["rules"], json!([format!("MATCH,{OUTBOUND_NAME}")]));
            assert_eq!(listeners[0]["type"], "socks");
            assert_eq!(listeners[0]["udp"], false);
            assert_eq!(listeners[0]["listen"], "127.0.0.1");
            let socks_password = listeners[0]["users"][0]["password"].as_str().unwrap();
            assert!(!format!("{:?}", worker.ingress).contains(socks_password));
            assert!(!format!("{:?}", worker.ingress).contains(TEST_PSK));
            assert_eq!(worker.ingress.supports_udp(), udp);
            if udp {
                assert_eq!(listeners[1]["type"], "shadowsocks");
                assert_eq!(listeners[1]["listen"], "127.0.0.1");
                assert_eq!(listeners[1]["udp"], true);
                assert_eq!(listeners[1]["cipher"], "aes-128-gcm");
                assert_ne!(listeners[0]["port"], listeners[1]["port"]);
                let ss_password = listeners[1]["password"].as_str().unwrap();
                assert!(ss_password.len() == 64 && ss_password != socks_password);
                assert!(!format!("{:?}", worker.ingress).contains(ss_password));
            }
        }
    }

    #[test]
    fn validates_ssr_settings_before_reserving_or_starting_a_worker() {
        for (cipher, protocol, obfs, expected) in [
            (
                "AES-192-CTR",
                "auth_chain_b",
                "tls1.2_ticket_fastauth",
                None,
            ),
            (
                "aes-128-gcm",
                "origin",
                "plain",
                Some("unsupported Mihomo SSR cipher"),
            ),
            (
                "table",
                "origin",
                "plain",
                Some("unsupported Mihomo SSR cipher"),
            ),
            (
                "none",
                "auth_chain_c",
                "plain",
                Some("unsupported Mihomo SSR protocol"),
            ),
            (
                "rc4-md5",
                "origin",
                "http",
                Some("unsupported Mihomo SSR obfs"),
            ),
        ] {
            let yaml = format!("proxies: [{{name: test, type: ssr, server: 127.0.0.1, port: 8000, cipher: {cipher}, password: fixture, protocol: {protocol}, protocol-param: '42:peer', obfs: {obfs}, obfs-param: localhost}}]\nrules: ['MATCH,test']");
            let profile = cn_ir::clash::import_clash_yaml(&yaml).unwrap();
            let result = mihomo_outbound(profile.find_node("test").unwrap(), "proxies[test]");
            if let Some(reason) = expected {
                let error = result.unwrap_err();
                assert_eq!(
                    (error.path.as_str(), error.reason),
                    ("proxies[test]", reason)
                );
            } else {
                let outbound = result.unwrap();
                assert_eq!(outbound["cipher"], "aes-192-ctr");
                assert_eq!(outbound["protocol"], protocol);
                assert_eq!(outbound["protocol-param"], "42:peer");
                assert_eq!(outbound["obfs"], obfs);
                assert_eq!(outbound["obfs-param"], "localhost");
            }
        }
    }

    #[tokio::test]
    async fn exited_worker_rejects_before_polling_ingress_io() {
        let (worker, alive) = watch::channel(());
        drop(worker);
        let result =
            while_worker_alive::<()>(&alive, async { panic!("polled dead ingress") }).await;
        assert_eq!(result, Err(DialFailure::general()));
    }
}
