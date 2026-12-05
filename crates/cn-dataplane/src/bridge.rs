//! Opt-in, process-isolated compatibility outbounds.

use crate::{
    outbound::{ConfigError, OutboundTable, Socks5Upstream},
    runtime::{ProxyRuntime, RuntimeError},
};
use cn_ir::model::{IrProfile, OutboundNode, OutboundSettings};
use cn_rules::RuleTable;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use serde_json::json;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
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

/// Owns the compatibility processes for the compiled policy. Call `shutdown`
/// to terminate and reap all workers before leaving the async runtime.
#[must_use]
pub struct BridgeSupervisor {
    stop: watch::Sender<bool>,
    workers: JoinSet<()>,
}

struct PendingWorker {
    // Keep the address reserved through rule validation and until just before spawn.
    reservation: TcpListener,
    config: Zeroizing<Vec<u8>>,
    ingress: Socks5Upstream,
    alive: watch::Sender<()>,
}

impl BridgeSupervisor {
    /// Starts one Mihomo worker for each compiled SSR outbound. With a CNRB,
    /// all declared outbounds are compiled since any may be selected by a rule.
    pub async fn start_mihomo(
        profile: &IrProfile,
        executable: &Path,
        cnrb_path: Option<&Path>,
        roots: RootCertStore,
    ) -> Result<(Arc<ProxyRuntime>, Self), RuntimeError> {
        if profile.allow_lan {
            return Err(
                ConfigError::new("profile.allow-lan", "proxy listener must be loopback").into(),
            );
        }
        let executable = executable
            .canonicalize()
            .map_err(|_| bridge_error("cannot resolve Mihomo executable"))?;
        if !executable.is_file() {
            return Err(bridge_error("Mihomo executable must be a file").into());
        }
        let rules = match cnrb_path {
            Some(path) => RuleTable::mmap_cnrb(path, true)?,
            None => RuleTable::compile(&profile.rules)?,
        };
        let mut routes = HashMap::new();
        let mut pending = Vec::new();
        for node in &profile.nodes {
            if !matches!(node.settings, OutboundSettings::ShadowsocksR { .. }) {
                continue;
            }
            if pending.len() == MAX_WORKERS {
                return Err(bridge_error("at most 16 Mihomo bridge nodes are supported").into());
            }
            let worker = PendingWorker::new(node)?;
            routes.insert(node.name.clone(), worker.ingress.clone());
            pending.push((node.name.as_str(), worker));
        }
        let outbounds =
            OutboundTable::with_bridge_routes(profile, &roots, cnrb_path.is_some(), routes)?;
        pending.retain(|(name, _)| {
            outbounds
                .proxy_node_names()
                .any(|compiled| compiled == *name)
        });
        if pending.is_empty() {
            return Err(bridge_error("profile has no routed Mihomo bridge nodes").into());
        }

        let (stop, _) = watch::channel(false);
        let mut supervisor = Self {
            stop,
            workers: JoinSet::new(),
        };
        for (_, worker) in pending {
            if let Err(error) = supervisor.start_worker(&executable, worker).await {
                supervisor.shutdown().await;
                return Err(error.into());
            }
        }
        Ok((
            ProxyRuntime::new_with_roots(Arc::new(rules), Arc::new(outbounds), roots),
            supervisor,
        ))
    }

    async fn start_worker(&mut self, executable: &Path, worker: PendingWorker) -> io::Result<()> {
        let PendingWorker {
            reservation,
            config,
            ingress,
            alive,
        } = worker;
        let address = reservation.local_addr()?;
        let state = tempfile::Builder::new()
            .prefix("cn-mihomo-")
            .tempdir()
            .map_err(|_| bridge_error("cannot create Mihomo state directory"))?;
        // Mihomo accepts JSON as YAML and reads `-f -` until stdin EOF.
        // Inherited CLASH_* variables can override the input or enable listeners.
        let mut command = Command::new(executable);
        command.env_clear();
        #[cfg(windows)]
        {
            // Keep a console break sent to cn's group from also stopping Mihomo.
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
            if let Some(root) = std::env::var_os("SystemRoot") {
                command.env("SystemRoot", root);
            }
        }
        command
            .arg("-d")
            .arg(state.path())
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        drop(reservation);
        let mut child = command
            .spawn()
            .map_err(|_| bridge_error("cannot start Mihomo"))?;
        let ready = timeout(START_TIMEOUT, async {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| bridge_error("cannot open Mihomo configuration pipe"))?;
            stdin
                .write_all(&config)
                .await
                .map_err(|_| bridge_error("cannot deliver Mihomo configuration"))?;
            drop(stdin);
            wait_for_ingress(&mut child, address, &ingress).await
        })
        .await;
        let error = match ready {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(bridge_error("Mihomo SOCKS5 startup timed out")),
        };
        if let Some(error) = error {
            let _ = child.kill().await;
            return Err(error);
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

impl PendingWorker {
    fn new(node: &OutboundNode) -> Result<Self, RuntimeError> {
        let path = format!("proxies[{}]", node.name);
        let outbound = mihomo_ssr(node, &path)?;
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = reservation.local_addr()?;
        let mut secret = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *secret)
            .map_err(|_| bridge_error("cannot generate Mihomo SOCKS5 credentials"))?;
        let password = hex::encode(&*secret);
        let (alive, active) = watch::channel(());
        // A single fixed MATCH target keeps unrelated profile and routing data out
        // of the child. A failed compatibility dial cannot use Mihomo's DIRECT.
        let config = json!({
            "allow-lan": false,
            "listeners": [{
                "type": "socks", "name": "clashnext-in", "listen": "127.0.0.1",
                "port": addr.port().to_string(), "udp": false,
                "users": [{ "username": INBOUND_USER, "password": &password }],
            }],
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
            config: Zeroizing::new(config),
            ingress: Socks5Upstream::bridged(addr, INBOUND_USER.into(), password, active),
            alive,
        })
    }
}

fn mihomo_ssr(node: &OutboundNode, path: &str) -> Result<serde_json::Value, ConfigError> {
    let OutboundSettings::ShadowsocksR {
        cipher,
        password,
        protocol,
        protocol_param,
        obfs,
        obfs_param,
    } = &node.settings
    else {
        return Err(ConfigError::new(path, "unsupported Mihomo bridge protocol"));
    };
    let ip: IpAddr = node
        .server
        .parse()
        .map_err(|_| ConfigError::new(path, "Mihomo SSR requires a numeric server address"))?;
    if ip.is_unspecified()
        || node.port == 0
        || [cipher, password, protocol, obfs]
            .iter()
            .any(|s| s.is_empty())
    {
        return Err(ConfigError::new(
            path,
            "invalid Mihomo SSR endpoint or settings",
        ));
    }
    if node.udp
        || node.tls.is_some()
        || node.dialer_proxy.is_some()
        || node.tfo
        || node.mptcp
        || node.interface_name.is_some()
        || node.routing_mark.is_some()
    {
        return Err(ConfigError::new(
            path,
            "Mihomo SSR bridge requires TCP without TLS, detour or socket overrides",
        ));
    }
    Ok(json!({
        "name": OUTBOUND_NAME, "type": "ssr", "server": ip.to_string(), "port": node.port,
        "cipher": cipher, "password": password, "protocol": protocol, "protocol-param": protocol_param,
        "obfs": obfs, "obfs-param": obfs_param, "udp": false,
    }))
}

async fn wait_for_ingress(
    child: &mut Child,
    address: SocketAddr,
    ingress: &Socks5Upstream,
) -> io::Result<()> {
    loop {
        if child.try_wait()?.is_some() {
            return Err(bridge_error("Mihomo exited before SOCKS5 readiness"));
        }
        if matches!(
            timeout(PROBE_TIMEOUT, ingress.probe_bridge(address)).await,
            Ok(Ok(()))
        ) {
            return if child.try_wait()?.is_none() {
                Ok(())
            } else {
                Err(bridge_error("Mihomo exited during SOCKS5 readiness"))
            };
        }
        sleep(Duration::from_millis(25)).await;
    }
}

fn bridge_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}
