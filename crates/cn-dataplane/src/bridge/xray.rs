//! Xray v25.10.15 raw TCP VLESS worker configuration.

use super::{bridge_error, random_password, PendingWorker, INBOUND_USER};
use crate::outbound::{ConfigError, Socks5Upstream};
use cn_ir::model::{OutboundNode, OutboundSettings, TransportOpts, VlessPacketEncoding};
use rustls::pki_types::DnsName;
use serde_json::{json, Value};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, TcpListener},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Child,
    sync::watch,
};
use uuid::Uuid;
use zeroize::Zeroizing;

// Upstream main/run.go prints core.VersionStatement before reading stdin. Check
// this same process under the startup deadline before disclosing credentials.
// The caller supplies the trusted binary. Its banner establishes compatibility.
pub(super) async fn check_banner(child: &mut Child) -> io::Result<()> {
    const PREFIX: &[u8] = b"Xray 25.10.15 (";
    let mut prefix = [0; PREFIX.len()];
    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| bridge_error("missing Xray version pipe"))?;
    stdout
        .read_exact(&mut prefix)
        .await
        .map_err(|_| bridge_error("missing Xray version banner"))?;
    if prefix.as_slice() != PREFIX {
        return Err(bridge_error("Xray v25.10.15 is required"));
    }
    Ok(())
}

// Xray emits this private startup event after all features (including inbound
// listeners) start successfully. Require it before sending the SOCKS password
// in case another process won the ephemeral-port handoff.
pub(super) async fn wait_for_bind(child: &mut Child) -> io::Result<()> {
    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| bridge_error("missing Xray startup pipe"))?;
    let mut lines = BufReader::new(stdout.take(8192)).lines();
    while let Some(line) = lines.next_line().await? {
        if line.ends_with("Xray 25.10.15 started") {
            return Ok(());
        }
    }
    Err(bridge_error(
        "Xray exited or exceeded startup output limit before binding",
    ))
}

pub(super) fn prepare(node: &OutboundNode) -> Result<PendingWorker, ConfigError> {
    let path = format!("proxies[{}]", node.name);
    let outbound = outbound(node, &path)?;
    let ingress_error = |_| ConfigError::new(&path, "cannot prepare Xray ingress");
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(ingress_error)?;
    let address = reservation.local_addr().map_err(ingress_error)?;
    let password = random_password().map_err(ingress_error)?;
    // The first (and only) outbound is Xray's default. No profile rules, DNS
    // policy, sibling credentials, or direct fallback belong in the worker.
    let config = json!({
        "log": {"access": "none", "loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": address.port(), "protocol": "socks",
            "settings": {"auth": "password", "accounts": [{"user": INBOUND_USER, "pass": &password}], "udp": false}}],
        "outbounds": [outbound],
    });
    let config = serde_json::to_vec(&config)
        .map_err(|_| ConfigError::new(&path, "cannot encode Xray configuration"))?;
    let (alive, active) = watch::channel(());
    Ok(PendingWorker {
        reservation,
        ss_reservation: None,
        state_dir: None,
        config: Zeroizing::new(config),
        ingress: Socks5Upstream::bridged(address, INBOUND_USER.into(), password, active, None),
        alive,
    })
}

fn outbound(node: &OutboundNode, path: &str) -> Result<Value, ConfigError> {
    let invalid = |field: &str, reason| ConfigError::new(format!("{path}.{field}"), reason);
    let OutboundSettings::Vless {
        uuid,
        flow,
        packet_encoding,
        transport,
    } = &node.settings
    else {
        return Err(invalid("type", "Xray bridge requires VLESS"));
    };
    if node.udp {
        return Err(invalid("udp", "Xray VLESS requires udp: false"));
    }
    if !matches!(transport, TransportOpts::Tcp) {
        return Err(invalid("network", "Xray VLESS requires raw TCP"));
    }
    if flow.as_deref().is_some_and(|flow| !flow.is_empty()) {
        return Err(invalid("flow", "Xray VLESS flow is unsupported"));
    }
    if *packet_encoding != VlessPacketEncoding::Xudp {
        return Err(invalid(
            "packet-encoding",
            "Xray VLESS does not support custom packet encoding",
        ));
    }
    if node.tfo
        || node.mptcp
        || node.dialer_proxy.is_some()
        || node.interface_name.is_some()
        || node.routing_mark.is_some()
    {
        return Err(ConfigError::new(
            path,
            "Xray VLESS does not support dialer-proxy, TFO, MPTCP, interface-name or routing-mark",
        ));
    }
    let id = Uuid::parse_str(uuid).map_err(|_| invalid("uuid", "invalid VLESS UUID"))?;
    let ip = node.server.parse::<IpAddr>().ok();
    if node.port == 0
        || ip.is_some_and(|ip| ip.is_unspecified())
        || (ip.is_none() && DnsName::try_from(node.server.as_str()).is_err())
    {
        return Err(ConfigError::new(path, "invalid Xray VLESS endpoint"));
    }
    let stream = match &node.tls {
        Some(tls) if tls.enabled => {
            if tls.skip_cert_verify
                || tls.reality.is_some()
                || tls.utls_fingerprint.is_some()
                || tls.ech_config.is_some()
                || !tls.alpn.is_empty()
            {
                return Err(invalid(
                    "tls",
                    "Xray VLESS requires verified TLS without REALITY, uTLS, ECH or ALPN overrides",
                ));
            }
            let sni = tls.sni.as_deref().unwrap_or(&node.server);
            // Xray treats the reserved serverName "fromMitm" as a directive.
            if sni.eq_ignore_ascii_case("fromMitm")
                || sni.parse::<IpAddr>().is_ok()
                || DnsName::try_from(sni).is_err()
            {
                return Err(invalid(
                    "sni",
                    "Xray VLESS requires a DNS name for verified SNI",
                ));
            }
            json!({"network": "raw", "security": "tls", "tlsSettings": {"serverName": sni, "allowInsecure": false}})
        }
        Some(tls) if *tls != Default::default() => {
            return Err(invalid("tls", "TLS parameters supplied with TLS disabled"))
        }
        _ => {
            if !ip.is_some_and(|ip| ip.is_loopback()) {
                return Err(invalid(
                    "server",
                    "plaintext Xray VLESS requires a numeric loopback server",
                ));
            }
            json!({"network": "raw", "security": "none"})
        }
    };
    Ok(json!({"protocol": "vless", "streamSettings": stream,
        "settings": {"address": node.server, "port": node.port, "id": id.to_string(), "encryption": "none"}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::model::TlsOpts;

    fn node() -> OutboundNode {
        OutboundNode {
            name: "edge".into(),
            server: "::1".into(),
            port: 443,
            udp: false,
            settings: OutboundSettings::Vless {
                uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                flow: None,
                packet_encoding: Default::default(),
                transport: TransportOpts::Tcp,
            },
            ..OutboundNode::direct()
        }
    }

    #[test]
    fn tcp_only_worker_has_one_private_ingress_and_no_alternate_outbound() {
        let config = || {
            let worker = prepare(&node()).unwrap();
            assert!(!worker.ingress.supports_udp());
            let config: Value = serde_json::from_slice(&worker.config).unwrap();
            assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
            let inbound = &config["inbounds"][0];
            assert_eq!(inbound["protocol"], "socks");
            assert_eq!(
                inbound["port"],
                worker.reservation.local_addr().unwrap().port()
            );
            assert_eq!(inbound["listen"], "127.0.0.1");
            assert_eq!(inbound["settings"]["auth"], "password");
            assert_eq!(inbound["settings"]["udp"], false);
            assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
            let outbound = &config["outbounds"][0];
            assert_eq!(outbound["protocol"], "vless");
            assert_eq!(outbound["settings"]["address"], "::1");
            assert_eq!(outbound["settings"]["encryption"], "none");
            assert_eq!(
                outbound["streamSettings"],
                json!({"network": "raw", "security": "none"})
            );
            let password = inbound["settings"]["accounts"][0]["pass"].as_str().unwrap();
            assert_eq!(password.len(), 64);
            password.to_owned()
        };
        assert_ne!(config(), config());
    }

    #[test]
    fn plaintext_is_loopback_only_and_tls_checks_server_identity() {
        let mut edge = node();
        for server in ["localhost", "proxy.example", "192.0.2.1", "::"] {
            edge.server = server.into();
            assert!(outbound(&edge, "edge").is_err());
        }
        edge.server = "192.0.2.1".into();
        edge.tls = Some(TlsOpts {
            enabled: true,
            ..Default::default()
        });
        assert!(outbound(&edge, "edge").is_err());
        edge.tls.as_mut().unwrap().sni = Some("edge.example".into());
        let stream = &outbound(&edge, "edge").unwrap()["streamSettings"];
        assert_eq!(
            stream,
            &json!({"network":"raw", "security":"tls", "tlsSettings":{"serverName":"edge.example", "allowInsecure":false}})
        );
        edge.tls.as_mut().unwrap().sni = Some("fromMitm".into());
        assert!(outbound(&edge, "edge").is_err());
        edge.server = "edge.example".into();
        edge.tls.as_mut().unwrap().sni = None;
        assert!(outbound(&edge, "edge").is_ok());
        edge.tls.as_mut().unwrap().skip_cert_verify = true;
        assert!(outbound(&edge, "edge").is_err());
    }

    #[test]
    fn selected_node_cannot_drop_routing_or_transport_options() {
        for edge in [
            OutboundNode {
                dialer_proxy: Some("upstream".into()),
                ..node()
            },
            OutboundNode {
                routing_mark: Some(0),
                ..node()
            },
            OutboundNode {
                interface_name: Some("lo".into()),
                ..node()
            },
            OutboundNode {
                tfo: true,
                ..node()
            },
            OutboundNode {
                mptcp: true,
                ..node()
            },
        ] {
            assert!(outbound(&edge, "edge").is_err());
        }
        let mut edge = node();
        let OutboundSettings::Vless { transport, .. } = &mut edge.settings else {
            unreachable!()
        };
        *transport = TransportOpts::Grpc {
            service_name: "test".into(),
        };
        assert!(outbound(&edge, "edge").is_err());
    }

    #[test]
    fn bridge_policy_only_overrides_selected_vless() {
        let profile = cn_ir::clash::import_clash_yaml(r#"
proxies:
  - {name: edge, type: vless, server: 127.0.0.1, port: 443, udp: false, uuid: '00112233-4455-6677-8899-aabbccddeeff'}
  - {name: unused, type: vless, server: 192.0.2.2, port: 443, udp: true, uuid: '00112233-4455-6677-8899-aabbccddeeff'}
  - {name: native, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups: [{name: Group, type: select, proxies: [native, edge]}]
rules: ['MATCH,Group']
"#).unwrap();
        let roots = rustls::RootCertStore::empty();
        let prepare = |all| {
            super::super::prepare_workers(&profile, &roots, all, super::super::Engine::Xray, None)
        };
        let (table, workers) = prepare(false).unwrap();
        assert_eq!(workers.len(), 1);
        assert!(table.proxy_node_names().any(|name| name == "native"));
        assert!(prepare(true).is_err());
    }
}
