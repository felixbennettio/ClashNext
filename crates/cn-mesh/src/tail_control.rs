//! TS2021 control metadata for a userspace peer table. Consumers must enforce
//! the tailnet packet filter separately before forwarding any packets.
#[cfg(any(test, feature = "direct_edition"))]
mod map;
#[cfg(test)]
mod tests;

use ipnet::IpNet;
#[cfg(feature = "direct_edition")]
use serde::Serialize;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "direct_edition")]
use std::{fmt::Write, path::Path, process::Stdio};
#[cfg(any(test, feature = "direct_edition"))]
use std::{sync::Arc, time::Duration};
#[cfg(feature = "direct_edition")]
use tokio::{io::AsyncWriteExt, process::Command};
#[cfg(any(test, feature = "direct_edition"))]
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::watch,
    time::timeout,
};
#[cfg(feature = "direct_edition")]
use zeroize::Zeroizing;

#[derive(Clone, PartialEq)]
pub struct ControlSnapshot {
    pub local_name: String,
    pub local_addresses: Vec<IpAddr>,
    pub peers: Vec<ControlPeer>,
    pub dns_config: Value,
    /// Combined control-provided filter rules. An empty list denies all.
    pub packet_filter: Vec<Value>,
}

#[derive(Clone, PartialEq)]
pub struct ControlPeer {
    pub stable_id: String,
    pub name: String,
    pub public_key: [u8; 32],
    pub endpoints: Vec<SocketAddr>,
    pub addresses: Vec<IpAddr>,
    pub primary_routes: Vec<IpNet>,
    pub exit_routes: Vec<IpNet>,
}

/// Secrets have no Debug/Display implementation on this configuration. Keep
/// machine identity separate from the native WG node private key.
#[cfg(feature = "direct_edition")]
pub struct ControlConfig {
    pub control_url: String,
    pub machine_private: Zeroizing<[u8; 32]>,
    pub node_public: [u8; 32],
    pub auth_key: Zeroizing<String>,
    pub hostname: String,
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ControlError {
    Configuration,
    Helper,
    LinkLost,
    InvalidMap,
    Expired,
}

#[cfg(feature = "direct_edition")]
impl ControlConfig {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        #[derive(Serialize)]
        struct Request<'a> {
            control_url: &'a str,
            machine_private: &'a str,
            node_public: String,
            auth_key: &'a str,
            hostname: &'a str,
            endpoints: &'a [SocketAddr],
        }
        if self.node_public == [0; 32]
            || *self.machine_private == [0; 32]
            || self.endpoints.len() > 32
            || self.auth_key.len() > 4096
            || self.control_url.len() > 2048
            || self.hostname.len() > 253
        {
            return Err(ControlError::Configuration);
        }
        let mut machine = Zeroizing::new(String::with_capacity(72));
        machine.push_str("privkey:");
        for b in self.machine_private.iter() {
            write!(&mut *machine, "{b:02x}").expect("string writer");
        }
        serde_json::to_vec(&Request {
            control_url: &self.control_url,
            machine_private: &machine,
            node_public: format!("nodekey:{}", hex::encode(self.node_public)),
            auth_key: &self.auth_key,
            hostname: &self.hostname,
            endpoints: &self.endpoints,
        })
        .map(Zeroizing::new)
        .map_err(|_| ControlError::Configuration)
    }
}

#[cfg(feature = "direct_edition")]
pub type ControlUpdates = watch::Receiver<Option<Arc<ControlSnapshot>>>;

/// Starts one fresh registration and streaming session. `helper` must be the
/// absolute path of a trusted local tail-control binary. No executable search.
/// Dropping all receivers stops the child. A closed channel requires a fresh
/// session, including a full map. Discard all cached routes and peer keys.
#[cfg(feature = "direct_edition")]
pub fn connect(helper: &Path, config: ControlConfig) -> Result<ControlUpdates, ControlError> {
    if !helper.is_absolute() {
        return Err(ControlError::Configuration);
    }
    let bytes = config.encode()?;
    let key = config.node_public;
    let mut child = Command::new(helper)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| ControlError::Helper)?;
    let mut stdin = child.stdin.take().ok_or(ControlError::Helper)?;
    let stdout = child.stdout.take().ok_or(ControlError::Helper)?;
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let session = async {
            stdin
                .write_all(&bytes)
                .await
                .map_err(|_| ControlError::Helper)?;
            drop(bytes);
            drop(stdin);
            pump(stdout, key, &tx).await
        };
        tokio::select! { _ = tx.closed() => {}, _ = session => {} }
        tx.send_replace(None);
        let _ = child.kill().await;
    });
    Ok(rx)
}

#[cfg(any(test, feature = "direct_edition"))]
async fn frame(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, ControlError> {
    let n = r.read_u32_le().await.map_err(|_| ControlError::LinkLost)? as usize;
    if !(1..=4 * 1024 * 1024).contains(&n) {
        return Err(ControlError::InvalidMap);
    }
    let mut data = vec![0; n];
    r.read_exact(&mut data)
        .await
        .map_err(|_| ControlError::LinkLost)?;
    Ok(data)
}

#[cfg(any(test, feature = "direct_edition"))]
async fn pump(
    mut r: impl AsyncRead + Unpin,
    key: [u8; 32],
    tx: &watch::Sender<Option<Arc<ControlSnapshot>>>,
) -> Result<(), ControlError> {
    struct Withdraw<'a>(&'a watch::Sender<Option<Arc<ControlSnapshot>>>);
    impl Drop for Withdraw<'_> {
        fn drop(&mut self) {
            self.0.send_replace(None);
        }
    }
    let _withdraw = Withdraw(tx);
    let mut map = map::Map::default();
    loop {
        let lifetime = map.lifetime()?;
        let data = timeout(lifetime.min(Duration::from_secs(125)), frame(&mut r))
            .await
            .map_err(|_| ControlError::LinkLost)??;
        if let Some(snapshot) = map.apply(&data, key)? {
            tx.send_replace(Some(Arc::new(snapshot)));
        }
    }
}
