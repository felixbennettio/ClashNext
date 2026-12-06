use super::{ControlError, ControlPeer, ControlSnapshot};
use chrono::{DateTime, Datelike, Utc};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    time::Duration,
};
use ControlError::InvalidMap;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "ID")]
    id: u64,
    #[serde(rename = "StableID")]
    stable_id: String,
    name: String,
    key: String,
    addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs")]
    allowed: Option<Vec<IpNet>>,
    primary_routes: Option<Vec<IpNet>>,
    endpoints: Option<Vec<SocketAddr>>,
    #[serde(default)]
    expired: bool,
    key_expiry: Option<DateTime<Utc>>,
    online: Option<bool>,
    #[serde(default)]
    machine_authorized: bool,
    #[serde(default, rename = "UnsignedPeerAPIOnly")]
    unsigned: bool,
    #[serde(default)]
    is_jailed: bool,
    self_node_v4_masq_addr_for_this_peer: Option<String>,
    self_node_v6_masq_addr_for_this_peer: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Patch {
    #[serde(rename = "NodeID")]
    id: u64,
    key: Option<String>,
    endpoints: Option<Vec<SocketAddr>>,
    key_expiry: Option<DateTime<Utc>>,
    online: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Response {
    #[serde(default)]
    keep_alive: bool,
    node: Option<Node>,
    peers: Option<Vec<Node>>,
    peers_changed: Option<Vec<Node>>,
    peers_removed: Option<Vec<u64>>,
    peers_changed_patch: Option<Vec<Patch>>,
    online_change: Option<BTreeMap<u64, bool>>,
    #[serde(rename = "DNSConfig")]
    dns: Option<Value>,
    packet_filter: Option<Vec<Value>>,
    packet_filters: Option<BTreeMap<String, Option<Vec<Value>>>>,
    #[serde(rename = "TKAInfo")]
    tka: Option<Value>,
}

fn public_key(s: &str) -> Result<[u8; 32], ControlError> {
    let mut key = [0; 32];
    hex::decode_to_slice(s.strip_prefix("nodekey:").ok_or(InvalidMap)?, &mut key)
        .map_err(|_| InvalidMap)?;
    if key == [0; 32] {
        return Err(InvalidMap);
    }
    Ok(key)
}

impl Node {
    fn expiry(&self) -> Option<DateTime<Utc>> {
        self.key_expiry.filter(|t| t.year() != 1)
    }
    fn eligible(&self, now: DateTime<Utc>) -> bool {
        self.machine_authorized
            && self.online != Some(false)
            && !self.expired
            && !self.unsigned
            && !self.is_jailed
            && self.expiry().map_or(true, |t| t > now)
            && self.self_node_v4_masq_addr_for_this_peer.is_none()
            && self.self_node_v6_masq_addr_for_this_peer.is_none()
    }
    fn validate(&self) -> Result<(), ControlError> {
        if self.id == 0
            || self.stable_id.is_empty()
            || self.stable_id.len() > 128
            || self.name.is_empty()
            || self.name.len() > 254
            || self.addresses.is_empty()
            || self.addresses.len() > 32
            || self.addresses.iter().any(|a| match a {
                IpNet::V4(n) => n.prefix_len() != 32,
                IpNet::V6(n) => n.prefix_len() != 128,
            })
            || self.endpoints.as_deref().unwrap_or_default().len() > 64
            || self.allowed.as_deref().unwrap_or_default().len() > 256
            || self.primary_routes.as_deref().unwrap_or_default().len() > 256
        {
            return Err(InvalidMap);
        }
        public_key(&self.key)?;
        Ok(())
    }
    fn peer(&self) -> Result<ControlPeer, ControlError> {
        // Starting at capability 112, nil AllowedIPs means Addresses.
        let allowed = self.allowed.as_deref().unwrap_or(&self.addresses);
        Ok(ControlPeer {
            stable_id: self.stable_id.clone(),
            name: self.name.clone(),
            public_key: public_key(&self.key)?,
            addresses: self
                .addresses
                .iter()
                .filter(|a| allowed.contains(a))
                .map(IpNet::addr)
                .collect(),
            endpoints: self
                .endpoints
                .clone()
                .unwrap_or_default()
                .into_iter()
                .filter(|e| {
                    e.port() != 0
                        && !e.ip().is_unspecified()
                        && !e.ip().is_multicast()
                        && !e.ip().is_loopback()
                })
                .collect(),
            primary_routes: self
                .primary_routes
                .iter()
                .flatten()
                .filter(|r| {
                    r.prefix_len() > 0 && allowed.contains(r) && !self.addresses.contains(r)
                })
                .copied()
                .collect(),
            exit_routes: allowed
                .iter()
                .filter(|r| r.prefix_len() == 0 && r.addr().is_unspecified())
                .copied()
                .collect(),
        })
    }
}

#[derive(Default)]
pub(super) struct Map {
    local: Option<Node>,
    nodes: BTreeMap<u64, Node>,
    dns: Value,
    filters: BTreeMap<String, Vec<Value>>,
    next_expiry: Option<DateTime<Utc>>,
}

impl Map {
    pub(super) fn lifetime(&self) -> Result<Duration, ControlError> {
        match self.next_expiry {
            Some(t) => (t - Utc::now()).to_std().map_err(|_| ControlError::Expired),
            None => Ok(Duration::MAX),
        }
    }
    // State belongs exclusively to this stream. Any error discards it wholesale.
    pub(super) fn apply(
        &mut self,
        data: &[u8],
        expected: [u8; 32],
    ) -> Result<Option<ControlSnapshot>, ControlError> {
        let r: Response = serde_json::from_slice(data).map_err(|_| InvalidMap)?;
        if r.keep_alive {
            return Ok(None);
        }
        if r.tka.is_some() {
            return Err(InvalidMap);
        }
        if let Some(local) = r.node {
            local.validate()?;
            if public_key(&local.key)? != expected {
                return Err(InvalidMap);
            }
            self.local = Some(local)
        }
        let local = self.local.as_ref().ok_or(InvalidMap)?;
        let now = Utc::now();
        if !local.eligible(now) {
            return Err(ControlError::Expired);
        }
        if r.peers.as_ref().is_some_and(|p| !p.is_empty())
            && (r.peers_changed.as_ref().is_some_and(|p| !p.is_empty())
                || r.peers_removed.as_ref().is_some_and(|p| !p.is_empty()))
        {
            return Err(InvalidMap);
        }
        if let Some(full) = r.peers {
            self.nodes.clear();
            for n in full {
                n.validate()?;
                if self.nodes.insert(n.id, n).is_some() {
                    return Err(InvalidMap);
                }
            }
        }
        for id in r.peers_removed.into_iter().flatten() {
            self.nodes.remove(&id);
        }
        for n in r.peers_changed.into_iter().flatten() {
            n.validate()?;
            self.nodes.insert(n.id, n);
        }
        if self.nodes.len() > 2048 {
            return Err(InvalidMap);
        }
        for (id, online) in r.online_change.into_iter().flatten() {
            if let Some(node) = self.nodes.get_mut(&id) {
                node.online = Some(online);
            }
        }
        for p in r.peers_changed_patch.into_iter().flatten() {
            if let Some(n) = self.nodes.get_mut(&p.id) {
                if let Some(online) = p.online {
                    n.online = Some(online);
                }
                if let Some(k) = p.key {
                    n.key = k
                }
                if let Some(e) = p.endpoints {
                    n.endpoints = Some(e)
                }
                if let Some(t) = p.key_expiry {
                    n.key_expiry = Some(t)
                }
                n.validate()?;
            }
        }
        if let Some(dns) = r.dns {
            if !dns.is_object() {
                return Err(InvalidMap);
            }
            self.dns = dns;
        }
        if let Some(filter) = r.packet_filter {
            self.filters.insert("base".into(), filter);
        }
        if let Some(mut updates) = r.packet_filters {
            if let Some(clear) = updates.remove("*") {
                if clear.is_some() {
                    return Err(InvalidMap);
                }
                self.filters.clear();
            }
            for (name, rules) in updates {
                if let Some(rules) = rules {
                    self.filters.insert(name, rules);
                } else {
                    self.filters.remove(&name);
                }
            }
        }
        if self.filters.len() > 64
            || serde_json::to_vec(&self.filters)
                .map_err(|_| InvalidMap)?
                .len()
                > 4 * 1024 * 1024
        {
            return Err(InvalidMap);
        }
        let mut ids = HashSet::from([local.stable_id.as_str()]);
        let mut keys = HashSet::from([expected]);
        let mut peers = Vec::new();
        self.next_expiry = local.expiry();
        for n in self.nodes.values().filter(|n| n.eligible(now)) {
            let peer = n.peer()?;
            if n.id == local.id
                || !ids.insert(n.stable_id.as_str())
                || !keys.insert(peer.public_key)
            {
                return Err(InvalidMap);
            }
            if let Some(t) = n.expiry() {
                self.next_expiry = Some(self.next_expiry.map_or(t, |e| e.min(t)));
            }
            peers.push(peer);
        }
        Ok(Some(ControlSnapshot {
            local_name: local.name.clone(),
            local_addresses: local.addresses.iter().map(IpNet::addr).collect(),
            peers,
            dns_config: self.dns.clone(),
            packet_filter: self.filters.values().flatten().cloned().collect(),
        }))
    }
}
