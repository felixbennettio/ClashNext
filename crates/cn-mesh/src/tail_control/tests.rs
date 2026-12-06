use super::*;
use serde_json::json;
use tokio::io::AsyncWriteExt;

fn node(id: u8) -> Value {
    json!({"ID":id,"StableID":format!("node-{id}"),"Key":format!("nodekey:{}",hex::encode([id;32])),"Name":format!("n{id}.test."),"MachineAuthorized":true,"Addresses":[format!("100.64.0.{id}/32")]})
}

#[test]
fn maps_replace_patch_and_withdraw_routes_dns_and_filters() {
    let mut peer = node(2);
    peer["AllowedIPs"] = json!([
        "100.64.0.2/32",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "0.0.0.0/0"
    ]);
    peer["PrimaryRoutes"] = json!(["192.0.2.0/24", "203.0.113.0/24"]);
    peer["Hostinfo"] = json!({"RoutableIPs":["::/0","203.0.113.0/24"]});
    let mut map = map::Map::default();
    let mut apply = |v: Value| {
        map.apply(&serde_json::to_vec(&v).unwrap(), [1; 32])
            .unwrap()
            .unwrap()
    };
    let full = apply(
        json!({"Node":node(1),"Peers":[peer],"DNSConfig":{"Proxied":true},"PacketFilter":[{"SrcIPs":["*"]}]}),
    );
    assert_eq!(
        full.peers[0].primary_routes,
        vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        full.peers[0].exit_routes,
        vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]
    );
    let delta = apply(
        json!({"PeersChangedPatch":[{"NodeID":2,"Endpoints":["192.0.2.9:1234"],"Key":format!("nodekey:{}",hex::encode([3;32]))}],"PacketFilters":{"*":null}}),
    );
    assert_eq!(delta.peers[0].public_key, [3; 32]);
    assert_eq!(
        delta.peers[0].endpoints[0],
        "192.0.2.9:1234".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(delta.dns_config, full.dns_config);
    assert!(delta.packet_filter.is_empty());
    let changed = apply(json!({"PeersChanged":[node(2)],"DNSConfig":{"Proxied":false}}));
    assert!(changed.peers[0].primary_routes.is_empty() && changed.peers[0].exit_routes.is_empty());
    assert_eq!(changed.dns_config["Proxied"], false);
    assert_eq!(
        changed.peers[0].addresses[0],
        "100.64.0.2".parse::<IpAddr>().unwrap()
    );
    assert!(apply(json!({"PeersRemoved":[2]})).peers.is_empty());
}

#[tokio::test]
async fn truncated_frame_withdraws_published_snapshot() {
    let (mut send, read) = tokio::io::duplex(4096);
    let (tx, mut rx) = watch::channel(None);
    let task = tokio::spawn(async move { pump(read, [1; 32], &tx).await });
    let full = serde_json::to_vec(&json!({"Node":node(1),"Peers":[node(2)]})).unwrap();
    send.write_u32_le(full.len() as u32).await.unwrap();
    send.write_all(&full).await.unwrap();
    rx.changed().await.unwrap();
    assert_eq!(rx.borrow().as_ref().unwrap().peers.len(), 1);
    send.write_u32_le(8).await.unwrap();
    send.write_all(b"{").await.unwrap();
    drop(send);
    assert_eq!(task.await.unwrap(), Err(ControlError::LinkLost));
    assert!(rx.borrow().is_none());
}

#[test]
fn rejects_wrong_identity_and_tailnet_lock_and_skips_expired_nodes() {
    let mut map = map::Map::default();
    let mut peer = node(2);
    peer["KeyExpiry"] = json!("2001-01-01T00:00:00Z");
    let full = serde_json::to_vec(&json!({"Node":node(1),"Peers":[peer]})).unwrap();
    assert!(map.apply(&full, [2; 32]).is_err());
    assert!(map.apply(&full, [1; 32]).unwrap().unwrap().peers.is_empty());
    assert!(map
        .apply(br#"{"TKAInfo":{"Head":"fixture"}}"#, [1; 32])
        .is_err());
}
