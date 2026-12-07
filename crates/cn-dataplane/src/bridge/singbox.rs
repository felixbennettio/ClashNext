//! Sing-box isolated worker configuration and outbound translation.

use super::{random_password, reserve_ss_ingress, PendingWorker, INBOUND_USER, OUTBOUND_NAME};
use crate::{
    outbound::{ConfigError, Socks5Upstream},
    protocols::{ShadowsocksUpstream, SS_MAX_UDP_PAYLOAD},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cn_ir::model::{
    default_hop_interval, IrProfile, OutboundNode, OutboundSettings, TlsOpts, TransportOpts,
    VlessPacketEncoding, SHADOWTLS_PLUGIN,
};
use rustls::pki_types::{CertificateDer, DnsName, ServerName};
use serde_json::{json, Map, Value};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::Path,
    sync::Arc,
};
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

const SHADOWTLS_TAG: &str = "clashnext-shadowtls";

pub(super) fn is_selected(node: &OutboundNode) -> bool {
    matches!(
        node.settings,
        OutboundSettings::Vless { .. }
            | OutboundSettings::Vmess { .. }
            | OutboundSettings::Trojan { .. }
            | OutboundSettings::Shadowsocks { .. }
            | OutboundSettings::Hysteria2 { .. }
            | OutboundSettings::Tuic { version: 5, .. }
            | OutboundSettings::AnyTls { .. }
            | OutboundSettings::NaiveProxy { .. }
            | OutboundSettings::Socks { version: 5, .. }
            | OutboundSettings::Http { .. }
    )
}

pub(super) fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
    }
}

fn der_to_pem(der: &[u8]) -> String {
    let encoded = BASE64.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

pub(super) fn prepare(
    profile: &IrProfile,
    node: &OutboundNode,
    custom_ca_der: Option<&[u8]>,
) -> Result<PendingWorker, ConfigError> {
    let path = format!("proxies[{}]", node.name);
    if let Some(der) = custom_ca_der {
        if der.is_empty() || CertificateDer::from(der).as_ref().is_empty() {
            return Err(ConfigError::new(&path, "invalid custom TLS CA certificate"));
        }
    }
    let (mut outbounds, supports_udp, needs_ca_file) =
        build_outbounds(profile, node, &path, custom_ca_der.is_some())?;

    let ingress_err = |_| ConfigError::new(&path, "cannot prepare Sing-box ingress");
    let state_dir = tempfile::Builder::new()
        .prefix("cn-singbox-")
        .tempdir()
        .map_err(|_| ConfigError::new(&path, "cannot create Sing-box state directory"))?;

    if let (Some(der), true) = (custom_ca_der, needs_ca_file) {
        let ca_path = state_dir.path().join("ca.pem");
        let pem = der_to_pem(der);
        write_private_file(&ca_path, pem.as_bytes())
            .map_err(|_| ConfigError::new(&path, "cannot write Sing-box TLS CA file"))?;
        let ca_str = ca_path.to_string_lossy().into_owned();
        for outbound in &mut outbounds {
            if let Some(tls_obj) = outbound.get_mut("tls").and_then(Value::as_object_mut) {
                if !tls_obj.contains_key("reality") {
                    tls_obj.insert("certificate_path".into(), Value::String(ca_str.clone()));
                }
            }
        }
    }

    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(ingress_err)?;
    let addr = reservation.local_addr().map_err(ingress_err)?;
    let password = random_password().map_err(ingress_err)?;
    let (alive, active) = watch::channel(());

    let mut inbounds = Vec::with_capacity(2);
    let (ss_reservation, bridge_udp) = if supports_udp {
        let sockets = reserve_ss_ingress().map_err(ingress_err)?;
        let ss_addr = sockets.0.local_addr().map_err(ingress_err)?;
        let ss_password = Zeroizing::new(random_password().map_err(ingress_err)?);
        inbounds.push(json!({
            "type": "shadowsocks",
            "tag": "clashnext-udp",
            "listen": "127.0.0.1",
            "listen_port": ss_addr.port(),
            "method": "aes-128-gcm",
            "password": ss_password.as_str(),
        }));
        let udp =
            ShadowsocksUpstream::bridge_udp(ss_addr, ss_password.as_bytes(), SS_MAX_UDP_PAYLOAD);
        (Some(sockets), Some(Arc::new(udp)))
    } else {
        (None, None)
    };

    inbounds.push(json!({
        "type": "socks",
        "tag": "clashnext-in",
        "listen": "127.0.0.1",
        "listen_port": addr.port(),
        "users": [{ "username": INBOUND_USER, "password": &password }],
    }));

    let config = json!({
        "log": { "disabled": true },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": { "final": OUTBOUND_NAME },
    });
    let config = serde_json::to_vec(&config)
        .map_err(|_| ConfigError::new(&path, "cannot encode Sing-box configuration"))?;

    Ok(PendingWorker {
        reservation,
        ss_reservation,
        state_dir: Some(state_dir),
        config: Zeroizing::new(config),
        ingress: Socks5Upstream::bridged(addr, INBOUND_USER.into(), password, active, bridge_udp),
        alive,
    })
}

fn validate_endpoint(node: &OutboundNode, path: &str) -> Result<(), ConfigError> {
    let ip = node.server.parse::<IpAddr>().ok();
    if node.port == 0
        || ip.is_some_and(|addr| addr.is_unspecified() || addr.is_multicast())
        || (ip.is_none() && DnsName::try_from(node.server.as_str()).is_err())
    {
        return Err(ConfigError::new(path, "invalid Sing-box outbound endpoint"));
    }
    if node.tfo || node.mptcp || node.interface_name.is_some() || node.routing_mark.is_some() {
        return Err(ConfigError::new(
            path,
            "Sing-box bridge does not support TFO, MPTCP, interface-name or routing-mark",
        ));
    }
    Ok(())
}

fn build_tls_object(
    node_server: &str,
    tls: Option<&TlsOpts>,
    mandatory: bool,
    allow_reality: bool,
    override_sni: Option<&str>,
    path: &str,
) -> Result<(Option<Value>, bool), ConfigError> {
    let invalid = |field: &str, reason| ConfigError::new(format!("{path}.{field}"), reason);
    let Some(tls) = tls else {
        if mandatory {
            return Err(invalid("tls", "TLS is required for this Sing-box outbound"));
        }
        return Ok((None, false));
    };
    if !tls.enabled {
        if mandatory {
            return Err(invalid(
                "tls",
                "TLS cannot be disabled for this Sing-box outbound",
            ));
        }
        if *tls != TlsOpts::default() {
            return Err(invalid("tls", "TLS parameters supplied with TLS disabled"));
        }
        return Ok((None, false));
    }
    if tls.skip_cert_verify {
        return Err(invalid("skip-cert-verify", "skip-cert-verify is forbidden"));
    }
    if tls.ech_config.is_some() {
        return Err(invalid(
            "tls.ech",
            "ECH is not supported on Sing-box bridge",
        ));
    }
    let mut tm = Map::new();
    tm.insert("enabled".into(), Value::Bool(true));

    let sni = override_sni.or(tls.sni.as_deref()).unwrap_or(node_server);
    if ServerName::try_from(sni).is_err() {
        return Err(invalid("sni", "invalid TLS server name"));
    }
    tm.insert("server_name".into(), Value::String(sni.to_owned()));

    if !tls.alpn.is_empty() {
        tm.insert("alpn".into(), json!(tls.alpn));
    }
    if let Some(fp) = &tls.utls_fingerprint {
        tm.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    let mut uses_ca = true;
    if let Some(reality) = &tls.reality {
        if !allow_reality {
            return Err(invalid("tls.reality", "REALITY is only supported on VLESS"));
        }
        if reality.public_key.trim().is_empty() || reality.spider_x.is_some() {
            return Err(invalid("tls.reality", "invalid Sing-box REALITY options"));
        }
        uses_ca = false;
        tm.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": reality.public_key,
                "short_id": reality.short_id,
            }),
        );
    }
    Ok((Some(Value::Object(tm)), uses_ca))
}

fn build_transport(
    transport: &TransportOpts,
    tls_enabled: bool,
    path: &str,
) -> Result<Option<Value>, ConfigError> {
    match transport {
        TransportOpts::Tcp => Ok(None),
        TransportOpts::Ws {
            path: ws_path,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("ws"));
            m.insert("path".into(), json!(ws_path));
            if !headers.is_empty() {
                m.insert("headers".into(), json!(headers));
            }
            if *max_early_data != 0 {
                m.insert("max_early_data".into(), json!(max_early_data));
            }
            if let Some(name) = early_data_header_name {
                m.insert("early_data_header_name".into(), json!(name));
            }
            Ok(Some(Value::Object(m)))
        }
        TransportOpts::H2 {
            path: h2_path,
            hosts,
            method,
            headers,
        } => {
            if !tls_enabled {
                return Err(ConfigError::new(
                    format!("{path}.tls"),
                    "HTTP/2 transport requires TLS",
                ));
            }
            let mut m = Map::new();
            m.insert("type".into(), json!("http"));
            m.insert("path".into(), json!(h2_path));
            m.insert("host".into(), json!(hosts));
            if let Some(method) = method {
                m.insert("method".into(), json!(method));
            }
            if !headers.is_empty() {
                m.insert("headers".into(), json!(headers));
            }
            Ok(Some(Value::Object(m)))
        }
        TransportOpts::Grpc { service_name } => Ok(Some(json!({
            "type": "grpc",
            "service_name": service_name,
        }))),
        TransportOpts::GrpcPath { path: grpc_path } => {
            let service_name = grpc_path
                .strip_prefix('/')
                .and_then(|p| p.strip_suffix("/Tun"))
                .filter(|name| {
                    !name.is_empty()
                        && name.len() <= 255
                        && name.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~')
                        })
                })
                .ok_or_else(|| {
                    ConfigError::new(
                        format!("{path}.grpc-opts"),
                        "unsupported Sing-box gRPC service path",
                    )
                })?;
            Ok(Some(json!({
                "type": "grpc",
                "service_name": service_name,
            })))
        }
        TransportOpts::HttpUpgrade {
            path: hup_path,
            host,
            headers,
        } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("httpupgrade"));
            m.insert("path".into(), json!(hup_path));
            if let Some(h) = host {
                m.insert("host".into(), json!(h));
            }
            if !headers.is_empty() {
                m.insert("headers".into(), json!(headers));
            }
            Ok(Some(Value::Object(m)))
        }
        TransportOpts::Xhttp { .. } => Err(ConfigError::new(
            format!("{path}.network"),
            "Sing-box does not support XHTTP transport",
        )),
    }
}

fn validate_ss_cipher(cipher: &str, path: &str) -> Result<String, ConfigError> {
    let lower = cipher.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
    ) {
        return Err(ConfigError::new(
            format!("{path}.cipher"),
            "unsupported Sing-box Shadowsocks cipher",
        ));
    }
    Ok(lower)
}

fn build_shadowtls_carrier_from_node(
    carrier: &OutboundNode,
    path: &str,
) -> Result<(Value, bool), ConfigError> {
    validate_endpoint(carrier, path)?;
    if carrier.dialer_proxy.is_some() || carrier.udp {
        return Err(ConfigError::new(
            path,
            "ShadowTLS carrier requires direct TCP",
        ));
    }
    let OutboundSettings::ShadowTls {
        version,
        password,
        handshake_sni,
    } = &carrier.settings
    else {
        return Err(ConfigError::new(path, "expected ShadowTLS carrier"));
    };
    if !(1..=3).contains(version) || (*version >= 2 && password.is_empty()) {
        return Err(ConfigError::new(
            path,
            "invalid ShadowTLS version or password",
        ));
    }
    if DnsName::try_from(handshake_sni.as_str()).is_err() {
        return Err(ConfigError::new(path, "invalid ShadowTLS handshake SNI"));
    }
    let (tls_val, uses_ca) = build_tls_object(
        &carrier.server,
        carrier.tls.as_ref(),
        true,
        false,
        Some(handshake_sni),
        path,
    )?;
    let mut m = Map::new();
    m.insert("type".into(), json!("shadowtls"));
    m.insert("tag".into(), json!(SHADOWTLS_TAG));
    m.insert("server".into(), json!(carrier.server));
    m.insert("server_port".into(), json!(carrier.port));
    m.insert("version".into(), json!(version));
    if !password.is_empty() {
        m.insert("password".into(), json!(password));
    }
    if let Some(tls) = tls_val {
        m.insert("tls".into(), tls);
    }
    Ok((Value::Object(m), uses_ca))
}

fn build_outbounds(
    profile: &IrProfile,
    node: &OutboundNode,
    path: &str,
    has_custom_ca: bool,
) -> Result<(Vec<Value>, bool, bool), ConfigError> {
    validate_endpoint(node, path)?;

    // Allow dialer-proxy ONLY when Shadowsocks detours through a ShadowTLS carrier node.
    if let Some(via) = &node.dialer_proxy {
        if let OutboundSettings::Shadowsocks {
            cipher,
            password,
            plugin: None,
            plugin_opts,
        } = &node.settings
        {
            if !plugin_opts.is_empty() || node.udp || node.tls.is_some() {
                return Err(ConfigError::new(
                    path,
                    "invalid Shadowsocks + ShadowTLS detour options",
                ));
            }
            let Some(carrier) = profile.find_node(via) else {
                return Err(ConfigError::new(
                    format!("{path}.dialer-proxy"),
                    "unknown detour node",
                ));
            };
            if matches!(carrier.settings, OutboundSettings::ShadowTls { .. }) {
                let method = validate_ss_cipher(cipher, path)?;
                if password.is_empty() {
                    return Err(ConfigError::new(
                        format!("{path}.password"),
                        "Shadowsocks password must not be empty",
                    ));
                }
                let carrier_path = format!("proxies[{}]", carrier.name);
                let (carrier_out, uses_ca) =
                    build_shadowtls_carrier_from_node(carrier, &carrier_path)?;
                let ss_out = json!({
                    "type": "shadowsocks",
                    "tag": OUTBOUND_NAME,
                    "detour": SHADOWTLS_TAG,
                    "server": node.server,
                    "server_port": node.port,
                    "method": method,
                    "password": password,
                    "network": "tcp",
                });
                return Ok((vec![ss_out, carrier_out], false, has_custom_ca && uses_ca));
            }
        }
        return Err(ConfigError::new(
            format!("{path}.dialer-proxy"),
            "Sing-box bridge does not support general dialer-proxy chains",
        ));
    }

    let mut base = Map::new();
    base.insert("tag".into(), json!(OUTBOUND_NAME));
    base.insert("server".into(), json!(node.server));
    base.insert("server_port".into(), json!(node.port));

    let tls_enabled = node.tls.as_ref().is_some_and(|t| t.enabled);
    let (kind, mandatory_tls, allow_tls, allow_reality, supports_udp, has_network_field) =
        match &node.settings {
            OutboundSettings::Vless {
                uuid,
                flow,
                packet_encoding,
                transport,
            } => {
                let id = Uuid::parse_str(uuid)
                    .map_err(|_| ConfigError::new(format!("{path}.uuid"), "invalid VLESS UUID"))?;
                base.insert("uuid".into(), json!(id.to_string()));
                match flow.as_deref() {
                    None | Some("") => {}
                    Some("xtls-rprx-vision") => {
                        if !tls_enabled || !matches!(transport, TransportOpts::Tcp) {
                            return Err(ConfigError::new(
                                format!("{path}.flow"),
                                "VLESS Vision requires TLS and TCP",
                            ));
                        }
                        base.insert("flow".into(), json!("xtls-rprx-vision"));
                    }
                    Some(_) => {
                        return Err(ConfigError::new(
                            format!("{path}.flow"),
                            "unsupported VLESS flow",
                        ))
                    }
                }
                let pe = match packet_encoding {
                    VlessPacketEncoding::Fixed => "",
                    VlessPacketEncoding::Xudp => "xudp",
                    VlessPacketEncoding::PacketAddr => "packetaddr",
                };
                base.insert("packet_encoding".into(), json!(pe));
                if let Some(tr) = build_transport(transport, tls_enabled, path)? {
                    base.insert("transport".into(), tr);
                }
                ("vless", false, true, true, node.udp, true)
            }
            OutboundSettings::Vmess {
                uuid,
                alter_id,
                cipher,
                transport,
            } => {
                let id = Uuid::parse_str(uuid)
                    .map_err(|_| ConfigError::new(format!("{path}.uuid"), "invalid VMess UUID"))?;
                if !matches!(
                    cipher.as_str(),
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
                ) {
                    return Err(ConfigError::new(
                        format!("{path}.cipher"),
                        "unsupported VMess cipher",
                    ));
                }
                base.insert("uuid".into(), json!(id.to_string()));
                if *alter_id != 0 {
                    base.insert("alter_id".into(), json!(alter_id));
                }
                base.insert("security".into(), json!(cipher));
                if let Some(tr) = build_transport(transport, tls_enabled, path)? {
                    base.insert("transport".into(), tr);
                }
                ("vmess", false, true, false, node.udp, true)
            }
            OutboundSettings::Trojan {
                password,
                transport,
            } => {
                if password.is_empty() {
                    return Err(ConfigError::new(
                        format!("{path}.password"),
                        "Trojan password must not be empty",
                    ));
                }
                base.insert("password".into(), json!(password));
                if let Some(tr) = build_transport(transport, tls_enabled, path)? {
                    base.insert("transport".into(), tr);
                }
                ("trojan", true, true, false, node.udp, true)
            }
            OutboundSettings::Shadowsocks {
                cipher,
                password,
                plugin,
                plugin_opts,
            } => {
                let method = validate_ss_cipher(cipher, path)?;
                if password.is_empty() {
                    return Err(ConfigError::new(
                        format!("{path}.password"),
                        "Shadowsocks password must not be empty",
                    ));
                }
                if let Some(pl) = plugin.as_deref() {
                    if pl != SHADOWTLS_PLUGIN {
                        return Err(ConfigError::new(
                            format!("{path}.plugin"),
                            "external Shadowsocks plugins are not supported on Sing-box bridge",
                        ));
                    }
                    if node.udp || node.tls.is_some() {
                        return Err(ConfigError::new(
                            path,
                            "Shadowsocks shadow-tls plugin requires TCP without outer TLS",
                        ));
                    }
                    let version: u8 = plugin_opts
                        .get("version")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(2);
                    let host = plugin_opts.get("host").map(String::as_str).unwrap_or("");
                    let stls_pass = plugin_opts.get("password").cloned().unwrap_or_default();
                    if !(1..=3).contains(&version)
                        || (version >= 2 && stls_pass.is_empty())
                        || DnsName::try_from(host).is_err()
                    {
                        return Err(ConfigError::new(
                            format!("{path}.plugin-opts"),
                            "invalid shadow-tls plugin options",
                        ));
                    }
                    let ss_out = json!({
                        "type": "shadowsocks",
                        "tag": OUTBOUND_NAME,
                        "detour": SHADOWTLS_TAG,
                        "server": node.server,
                        "server_port": node.port,
                        "method": method,
                        "password": password,
                        "network": "tcp",
                    });
                    let mut stls = Map::new();
                    stls.insert("type".into(), json!("shadowtls"));
                    stls.insert("tag".into(), json!(SHADOWTLS_TAG));
                    stls.insert("server".into(), json!(node.server));
                    stls.insert("server_port".into(), json!(node.port));
                    stls.insert("version".into(), json!(version));
                    if !stls_pass.is_empty() {
                        stls.insert("password".into(), json!(stls_pass));
                    }
                    stls.insert("tls".into(), json!({"enabled": true, "server_name": host}));
                    return Ok((vec![ss_out, Value::Object(stls)], false, has_custom_ca));
                }
                if !plugin_opts.is_empty() {
                    return Err(ConfigError::new(
                        format!("{path}.plugin-opts"),
                        "plugin-opts require a plugin",
                    ));
                }
                base.insert("method".into(), json!(method));
                base.insert("password".into(), json!(password));
                ("shadowsocks", false, false, false, node.udp, true)
            }
            OutboundSettings::Hysteria2 {
                password,
                obfs_salamander,
                up_mbps,
                down_mbps,
                port_hopping,
                hop_interval_secs,
            } => {
                if password.is_empty() {
                    return Err(ConfigError::new(
                        format!("{path}.password"),
                        "Hysteria2 password must not be empty",
                    ));
                }
                base.insert("password".into(), json!(password));
                if let Some(obfs_pw) = obfs_salamander {
                    base.insert(
                        "obfs".into(),
                        json!({"type": "salamander", "password": obfs_pw}),
                    );
                }
                if let Some(up) = up_mbps {
                    base.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) = down_mbps {
                    base.insert("down_mbps".into(), json!(down));
                }
                if let Some(ports) = port_hopping {
                    let list: Vec<String> = ports
                        .split(',')
                        .map(|r| r.trim().replace('-', ":"))
                        .collect();
                    base.insert("server_ports".into(), json!(list));
                }
                if *hop_interval_secs != default_hop_interval() {
                    base.insert(
                        "hop_interval".into(),
                        json!(format!("{hop_interval_secs}s")),
                    );
                }
                ("hysteria2", true, true, false, node.udp, true)
            }
            OutboundSettings::Tuic {
                version: 5,
                uuid,
                password,
                token,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
            } => {
                if token.is_some() {
                    return Err(ConfigError::new(
                        format!("{path}.token"),
                        "TUIC v5 uses uuid and password, not token",
                    ));
                }
                let raw_uuid = uuid.as_deref().ok_or_else(|| {
                    ConfigError::new(format!("{path}.uuid"), "missing TUIC v5 UUID")
                })?;
                let id = Uuid::parse_str(raw_uuid)
                    .map_err(|_| ConfigError::new(format!("{path}.uuid"), "invalid TUIC UUID"))?;
                base.insert("uuid".into(), json!(id.to_string()));
                base.insert(
                    "password".into(),
                    json!(password.as_deref().unwrap_or_default()),
                );
                base.insert("congestion_control".into(), json!(congestion_control));
                base.insert("udp_relay_mode".into(), json!(udp_relay_mode));
                if *zero_rtt {
                    base.insert("zero_rtt_handshake".into(), json!(true));
                }
                ("tuic", true, true, false, node.udp, true)
            }
            OutboundSettings::AnyTls {
                password,
                padding_scheme,
                idle_session_check_interval_secs,
                idle_session_timeout_secs,
                min_idle_session,
            } => {
                if password.is_empty() || !padding_scheme.is_empty() {
                    return Err(ConfigError::new(
                        path,
                        "invalid Sing-box AnyTLS outbound options",
                    ));
                }
                base.insert("password".into(), json!(password));
                if let Some(interval) = idle_session_check_interval_secs {
                    base.insert(
                        "idle_session_check_interval".into(),
                        json!(format!("{interval}s")),
                    );
                }
                if let Some(idle) = idle_session_timeout_secs {
                    base.insert("idle_session_timeout".into(), json!(format!("{idle}s")));
                }
                if let Some(min) = min_idle_session {
                    base.insert("min_idle_session".into(), json!(min));
                }
                ("anytls", true, true, false, node.udp, false)
            }
            OutboundSettings::NaiveProxy {
                username, password, ..
            } => {
                node.validate_naive()
                    .map_err(|reason| ConfigError::new(path, reason))?;
                base.insert("username".into(), json!(username));
                base.insert("password".into(), json!(password));
                ("naive", true, true, false, false, false)
            }
            OutboundSettings::Socks {
                version: 5,
                username,
                password,
            } => {
                base.insert("version".into(), json!("5"));
                match (username, password) {
                    (None, None) => {}
                    (Some(u), Some(p))
                        if (1..=255).contains(&u.len()) && (1..=255).contains(&p.len()) =>
                    {
                        base.insert("username".into(), json!(u));
                        base.insert("password".into(), json!(p));
                    }
                    _ => {
                        return Err(ConfigError::new(
                            path,
                            "SOCKS5 requires both 1..=255 byte username and password",
                        ))
                    }
                }
                ("socks", false, false, false, node.udp, true)
            }
            OutboundSettings::Http { username, password } => {
                match (username, password) {
                    (None, None) => {}
                    (Some(u), Some(p)) if !u.is_empty() => {
                        base.insert("username".into(), json!(u));
                        base.insert("password".into(), json!(p));
                    }
                    _ => {
                        return Err(ConfigError::new(
                            path,
                            "HTTP auth requires both username and password",
                        ))
                    }
                }
                ("http", false, true, false, false, false)
            }
            _ => {
                return Err(ConfigError::new(
                    path,
                    "unsupported Sing-box bridge protocol",
                ))
            }
        };

    base.insert("type".into(), json!(kind));
    if has_network_field && !supports_udp {
        base.insert("network".into(), json!("tcp"));
    }

    if !allow_tls && node.tls.as_ref().is_some_and(|t| t.enabled) {
        return Err(ConfigError::new(
            format!("{path}.tls"),
            "protocol does not support TLS in Sing-box",
        ));
    }
    let (tls_obj, uses_ca) = build_tls_object(
        &node.server,
        node.tls.as_ref(),
        mandatory_tls,
        allow_reality,
        None,
        path,
    )?;
    if let Some(tls) = tls_obj {
        base.insert("tls".into(), tls);
    }

    Ok((
        vec![Value::Object(base)],
        supports_udp,
        has_custom_ca && uses_ca,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;

    #[test]
    fn prepares_vmess_with_custom_ca_and_dual_tcp_udp_ingress() {
        let yaml = r#"
proxies:
  - name: edge
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: de305d54-75b4-431b-adb2-eb6b9e546014
    alterId: 0
    cipher: auto
    tls: true
    servername: vmess.peer.test
    udp: true
rules:
  - MATCH,edge
"#;
        let profile = import_clash_yaml(yaml).unwrap();
        let node = profile.find_node("edge").unwrap();
        let fake_der = b"\x30\x82\x01\x0a\x02\x01\x01";
        let worker = prepare(&profile, node, Some(fake_der)).unwrap();
        assert!(worker.ingress.supports_udp());
        assert!(worker.ss_reservation.is_some());

        let doc: Value = serde_json::from_slice(&worker.config).unwrap();
        assert_eq!(doc["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(doc["inbounds"][0]["type"], "shadowsocks");
        assert_eq!(doc["inbounds"][1]["type"], "socks");
        assert_eq!(doc["route"]["final"], OUTBOUND_NAME);
        assert_eq!(doc["outbounds"].as_array().unwrap().len(), 1);
        let out = &doc["outbounds"][0];
        assert_eq!(out["type"], "vmess");
        assert_eq!(out["tls"]["server_name"], "vmess.peer.test");
        let cert_path = out["tls"]["certificate_path"].as_str().unwrap();
        assert!(Path::new(cert_path).is_file());
        let pem = std::fs::read_to_string(cert_path).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
    }

    #[test]
    fn shadowtls_plugin_expands_into_paired_singbox_outbounds_and_rejects_insecure_tls() {
        let yaml = r#"
proxies:
  - name: stls-ss
    type: ss
    server: 127.0.0.1
    port: 8443
    cipher: 2022-blake3-aes-128-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    plugin: shadow-tls
    plugin-opts:
      host: cover.example
      password: stls-secret
      version: 3
rules:
  - MATCH,stls-ss
"#;
        let profile = import_clash_yaml(yaml).unwrap();
        let worker = prepare(
            &profile,
            profile.find_node("stls-ss").unwrap(),
            Some(b"der"),
        )
        .unwrap();
        assert!(!worker.ingress.supports_udp());
        let doc: Value = serde_json::from_slice(&worker.config).unwrap();
        let outs = doc["outbounds"].as_array().unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0]["type"], "shadowsocks");
        assert_eq!(outs[0]["detour"], SHADOWTLS_TAG);
        assert_eq!(outs[1]["type"], "shadowtls");
        assert_eq!(outs[1]["version"], 3);
        assert!(outs[1]["tls"]["certificate_path"].is_string());

        // skip-cert-verify must be rejected
        let bad = import_clash_yaml(
            "proxies: [{name: bad, type: trojan, server: 127.0.0.1, port: 443, password: sec, sni: a.example, skip-cert-verify: true}]\nrules: ['MATCH,bad']",
        )
        .unwrap();
        assert!(prepare(&bad, bad.find_node("bad").unwrap(), None).is_err());
    }
}
