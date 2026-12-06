//! Opt-in, process-isolated compatibility outbounds.

use crate::{
    outbound::{ConfigError, DialFailure, OutboundTable, Socks5Upstream},
    protocols::ShadowsocksUpstream,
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
    ss_reservation: Option<(TcpListener, UdpSocket)>,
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
            ss_reservation,
            config,
            ingress,
            alive,
        } = worker;
        let address = reservation.local_addr()?;
        let ss_address = ss_reservation
            .as_ref()
            .map(|(tcp, _)| tcp.local_addr())
            .transpose()?;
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
        drop(ss_reservation);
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
            wait_for_ingress(&mut child, address, &ingress, ss_address).await
        })
        .await;
        let error = match ready {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(bridge_error("Mihomo ingress startup timed out")),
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
        let password = random_password()?;
        let (alive, active) = watch::channel(());
        let mut listeners = vec![json!({
            "type": "socks", "name": "clashnext-in", "listen": "127.0.0.1",
            "port": addr.port().to_string(), "udp": false,
            "users": [{ "username": INBOUND_USER, "password": &password }],
        })];
        let (ss_reservation, bridge_udp) = if node.udp {
            let sockets = reserve_ss_ingress()?;
            let ss_addr = sockets.0.local_addr()?;
            let ss_password = Zeroizing::new(random_password()?);
            listeners.push(json!({
                "type": "shadowsocks", "name": "clashnext-udp", "listen": "127.0.0.1",
                "port": ss_addr.port().to_string(), "udp": true,
                "cipher": "aes-128-gcm", "password": ss_password.as_str(),
            }));
            let udp = ShadowsocksUpstream::bridge_udp(ss_addr, ss_password.as_bytes());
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
        .map_err(|_| bridge_error("cannot generate Mihomo ingress credentials"))?;
    Ok(hex::encode(&*secret))
}

fn reserve_ss_ingress() -> io::Result<(TcpListener, UdpSocket)> {
    for _ in 0..16 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
    Err(bridge_error("cannot reserve Mihomo Shadowsocks ingress"))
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
    if node.tls.is_some()
        || node.dialer_proxy.is_some()
        || node.tfo
        || node.mptcp
        || node.interface_name.is_some()
        || node.routing_mark.is_some()
    {
        return Err(ConfigError::new(
            path,
            "Mihomo SSR bridge does not support TLS, detour or socket overrides",
        ));
    }
    Ok(json!({
        "name": OUTBOUND_NAME, "type": "ssr", "server": ip.to_string(), "port": node.port,
        "cipher": cipher, "password": password, "protocol": protocol, "protocol-param": protocol_param,
        "obfs": obfs, "obfs-param": obfs_param, "udp": node.udp,
    }))
}

async fn wait_for_ingress(
    child: &mut Child,
    address: SocketAddr,
    ingress: &Socks5Upstream,
    ss_address: Option<SocketAddr>,
) -> io::Result<()> {
    loop {
        if child.try_wait()?.is_some() {
            return Err(bridge_error("Mihomo exited before SOCKS5 readiness"));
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
                Err(bridge_error("Mihomo exited during SOCKS5 readiness"))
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

    #[test]
    fn udp_opt_in_keeps_socks_tcp_only_and_uses_separate_credentials() {
        let profile = cn_ir::clash::import_clash_yaml(
            "proxies: [{name: test, type: ssr, server: 127.0.0.1, port: 8000, cipher: aes-128-cfb, password: secret, protocol: auth_aes128_sha1, obfs: http_simple}]\nrules: ['MATCH,test']",
        ).unwrap();
        let mut node = profile.find_node("test").unwrap().clone();
        for udp in [false, true] {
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

    #[tokio::test]
    async fn exited_worker_rejects_before_polling_ingress_io() {
        let (worker, alive) = watch::channel(());
        drop(worker);
        let result =
            while_worker_alive::<()>(&alive, async { panic!("polled dead ingress") }).await;
        assert_eq!(result, Err(DialFailure::general()));
    }
}
