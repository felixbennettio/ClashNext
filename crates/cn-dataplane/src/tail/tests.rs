use super::*;
use cn_ir::clash::import_clash_yaml;
use cn_mesh::tail_control::ControlPeer;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::timeout,
};

fn profile(udp: bool) -> IrProfile {
    import_clash_yaml(&format!("proxies:\n  - {{name: mesh, type: tailscale, auth-key: fixture, accept-routes: true, udp: {udp}}}\nproxy-groups:\n  - {{name: group, type: fallback, proxies: [mesh, DIRECT]}}\nrules: ['MATCH,group']")).unwrap()
}
fn snapshot() -> ControlSnapshot {
    ControlSnapshot {
        local_name: "client.test.ts.net.".into(),
        local_addresses: vec!["100.64.0.1".parse().unwrap()],
        dns_config: json!({"Proxied":true}),
        packet_filter: vec![
            json!({"SrcIPs":["100.64.0.1"],"DstPorts":[{"IP":"*","Ports":{"First":8000,"Last":8000}}]}),
        ],
        peers: vec![ControlPeer {
            stable_id: "peer-id".into(),
            name: "peer.test.ts.net.".into(),
            public_key: PublicKey::from(&StaticSecret::from([42; 32])).to_bytes(),
            addresses: vec!["100.64.0.2".parse().unwrap()],
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            primary_routes: vec!["10.77.0.1/32".parse().unwrap()],
            exit_routes: vec!["0.0.0.0/0".parse().unwrap()],
        }],
    }
}
fn ip(s: &str) -> TargetAddr<'_> {
    TargetAddr {
        host: TargetHost::Ip(s.parse().unwrap()),
        port: 8000,
    }
}
fn fixture(
    udp: bool,
) -> (
    Arc<Tail>,
    ControlConfig,
    watch::Sender<Option<Arc<ControlSnapshot>>>,
) {
    let p = profile(udp);
    let (tail, config, feed) = Tail::prepare(p.find_node("mesh").unwrap(), "ts.net").unwrap();
    let (tx, rx) = watch::channel(Some(Arc::new(snapshot())));
    assert!(feed.set(rx).is_ok());
    (Arc::new(tail), config, tx)
}
#[test]
fn local_address_protocol_routes_and_unsupported_filters_fail_closed() {
    let (tail, cfg, tx) = fixture(false);
    assert_eq!(
        cfg.node_public,
        PublicKey::from(&StaticSecret::from(*tail.key)).to_bytes()
    );
    assert_ne!(*tail.key, *cfg.machine_private);
    let name = TargetAddr {
        host: TargetHost::Domain("Peer.Test.TS.Net."),
        port: 8000,
    };
    assert_eq!(
        tail.authorize(name, 6).unwrap().1.ip(),
        "100.64.0.2".parse::<IpAddr>().unwrap()
    );
    for dst in ["100.64.0.99", "198.51.100.3", "127.0.0.1", "100.64.0.1"] {
        assert!(tail.authorize(ip(dst), 6).is_err());
    }
    assert!(tail.authorize(name, 17).is_err());
    assert!(tail
        .authorize(TargetAddr { port: 8001, ..name }, 6)
        .is_err());
    for rule in [
        json!({"SrcIPs":["100.64.0.9"]}),
        json!({"SrcIPs":["*"],"SrcBits":[0]}),
        json!({"SrcIPs":["*"],"IPProto":[17]}),
        json!({"SrcIPs":["*"],"UnknownRestriction":true}),
    ] {
        let mut s = snapshot();
        let mut rule = rule;
        rule["DstPorts"] = s.packet_filter[0]["DstPorts"].clone();
        s.packet_filter = vec![rule];
        tx.send_replace(Some(Arc::new(s)));
        assert!(tail.authorize(name, 6).is_err());
    }
    let mut s = snapshot();
    s.peers[0].endpoints.clear();
    tx.send_replace(Some(Arc::new(s)));
    assert!(tail.authorize(name, 6).is_err());
    let mut s = snapshot();
    s.local_addresses.clear();
    tx.send_replace(Some(Arc::new(s)));
    assert!(tail.authorize(name, 6).is_err());
}

#[tokio::test]
async fn magic_dns_and_proxy_use_one_replaced_snapshot_without_fallback() {
    let (tail, _, tx) = fixture(true);
    let mut p = profile(true);
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ns = blackhole.local_addr().unwrap().to_string();
    p.dns.proxy_nameservers = vec![ns.clone()];
    p.dns.direct_nameservers = vec![ns.clone()];
    p.dns.magic_nameserver = Some(ns);
    let table =
        OutboundTable::compile_profile(&p, false, |_| Ok(RouteAction::Tail(tail.clone()))).unwrap();
    let rt = ProxyRuntime::new(
        Arc::new(RuleTable::compile(&p.rules).unwrap()),
        Arc::new(table),
    );
    let dns = cn_dns::configured::SharedDns::from_config(&p.dns).unwrap();
    rt.attach_dns(Some(dns.clone()));
    let q=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04peer\x04test\x02ts\x03net\x00\x00\x01\x00\x01";
    let answer = dns.resolve_packet(q, None).await.unwrap();
    assert_eq!(&answer[6..8], &[0, 1]);
    assert_eq!(&answer[answer.len() - 4..], &[100, 64, 0, 2]);
    assert_eq!(
        dns.resolve_ip_for_routing("peer.test.ts.net")
            .await
            .unwrap(),
        Some("100.64.0.2".parse().unwrap())
    );
    let mut s = snapshot();
    s.peers.clear();
    tx.send_replace(Some(Arc::new(s)));
    let answer = dns.resolve_packet(q, None).await.unwrap();
    assert_eq!(answer[3] & 15, 3);
    assert_eq!(
        dns.resolve_ip_for_routing("peer.test.ts.net")
            .await
            .unwrap(),
        None
    );
    drop(tx);
    // Even an explicit DIRECT member must never receive a failed tailnet dial.
    let sentinel = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut guard = rt.telemetry().enter_session();
    let local_request = crate::Request {
        host: crate::Host::Ip(sentinel.local_addr().unwrap().ip()),
        port: sentinel.local_addr().unwrap().port(),
    };
    assert!(rt
        .connect_request(local_request, 3333, &mut guard)
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(30), sentinel.accept())
        .await
        .is_err());
    let request = || crate::Request {
        host: crate::Host::Domain("peer.test.ts.net".into()),
        port: 8000,
    };
    assert!(rt
        .open_udp_flow(request(), 3333, Duration::from_secs(1))
        .await
        .is_err());
    let mut guard = rt.telemetry().enter_session();
    assert!(rt
        .connect_request(request(), 3333, &mut guard)
        .await
        .is_err());
    let mut buf = [0; 64];
    assert_eq!(
        blackhole.try_recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn encrypted_tcp_udp_close_on_filter_replacement_or_control_loss() {
    for close in [false, true] {
        timeout(Duration::from_secs(8), async {
            let (tail, cfg, tx) = fixture(true);
            let (peer, target) = tail.authorize(ip("10.77.0.1"), 6).unwrap();
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_addr = server.local_addr().unwrap();
            let socket = crate::runtime::connect_udp(server_addr, None)
                .await
                .unwrap();
            let wg = cn_mesh::Peer::new(
                StaticSecret::from([42; 32]),
                PublicKey::from(cfg.node_public),
                None,
                2,
                vec!["100.64.0.1/32".parse().unwrap()],
                1280,
            )
            .unwrap();
            let echo = tokio::spawn(crate::wg_outbound::tests::mock_peer(server, wg));
            // Inject only the loopback outer socket. The key, local address, routes,
            // generation, ACL grant and TCP/IP stack come from the production selection path.
            let mut tcp = peer
                .connect_tcp(target, async move {
                    Ok((OuterSocket::direct(socket), server_addr.ip()))
                })
                .await
                .unwrap();
            let probe = b"live TCP probe";
            tcp.write_all(probe).await.unwrap();
            let mut response = [0; 14];
            tcp.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, probe);
            let (udp_peer, remote) = tail.authorize(ip("10.77.0.1"), 17).unwrap();
            let udp = udp_peer
                .connect_udp(remote, async {
                    panic!("expected the shared loopback actor")
                })
                .await
                .unwrap();
            udp.send(b"through controlled WG").await.unwrap();
            let mut buf = [0; 64];
            let n = udp.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"through controlled WG");
            if close {
                drop(tx);
            } else {
                let mut s = snapshot();
                s.packet_filter.clear();
                tx.send_replace(Some(Arc::new(s)));
                assert!(tail.authorize(ip("10.77.0.1"), 6).is_err());
            }
            assert_eq!(tcp.read(&mut buf).await.unwrap(), 0);
            assert!(tcp.write_all(b"revoked").await.is_err());
            assert!(udp.recv(&mut buf).await.is_err());
            assert!(udp.send(b"revoked").await.is_err());
            echo.abort();
        })
        .await
        .expect("controlled flow did not establish or close");
    }
}
