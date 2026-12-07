use super::*;

#[test]
fn imports_nodes_nested_groups_and_ordered_rules() {
    let p = import_clash_yaml(
        r#"
mixed-port: 7891
proxies:
  - name: edge
    type: vless
    server: edge.example
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    udp: true
    tls: true
    servername: tls.example
    network: ws
    ws-opts: { path: /proxy, headers: { Host: ws.example } }
proxy-groups:
  - { name: Main, type: select, proxies: [Auto, DIRECT] }
  - { name: Auto, type: url-test, proxies: [edge], interval: 60, tolerance: 25 }
rules:
  - DOMAIN-SUFFIX,example.org,Main
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - MATCH,REJECT
"#,
    )
    .unwrap();
    assert_eq!(p.mixed_port, 7891);
    assert_eq!(p.nodes.len(), 4);
    let n = p.find_node("edge").unwrap();
    assert!(n.udp);
    assert_eq!(n.tls.as_ref().unwrap().sni.as_deref(), Some("tls.example"));
    assert!(
        matches!(&n.settings, OutboundSettings::Vless { transport: TransportOpts::Ws { path, headers, .. }, .. }
        if path == "/proxy" && headers.get("Host").map(String::as_str) == Some("ws.example"))
    );
    assert_eq!(p.groups[0].proxies, ["Auto", "DIRECT"]);
    assert_eq!(p.groups[1].kind, GroupKind::UrlTest);
    assert_eq!(p.groups[1].interval_secs, 60);
    assert_eq!(p.groups[1].tolerance_ms, 25);
    assert_eq!(
        p.rules
            .iter()
            .map(RuleSpec::to_clash_line)
            .collect::<Vec<_>>(),
        [
            "DOMAIN-SUFFIX,example.org,Main",
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
            "MATCH,REJECT"
        ]
    );
}

#[test]
fn absent_rules_use_profile_defaults_but_empty_rules_stay_empty() {
    assert_eq!(import_clash_yaml("{}").unwrap(), IrProfile::default());
    assert!(import_clash_yaml("rules: []").unwrap().rules.is_empty());
}

#[test]
fn maps_protocol_specific_options() {
    let p = import_clash_yaml(r#"
proxies:
  - {name: a, type: http, server: a.example, port: 8080, username: user}
  - {name: b, type: socks5, server: b.example, port: 1080, dialer-proxy: a}
  - {name: c, type: ss, server: c.example, port: 443, cipher: aes-128-gcm, password: test-fixture}
  - {name: d, type: trojan, server: d.example, port: 443, password: test-fixture, network: grpc, grpc-opts: {grpc-service-name: service}}
  - {name: e, type: vmess, server: e.example, port: 443, uuid: 00000000-0000-4000-8000-000000000002, alterId: 4}
  - {name: f, type: ssr, server: f.example, port: 443, cipher: aes-128-cfb, password: test-fixture, protocol: origin, obfs: plain}
"#).unwrap();
    assert_eq!(p.find_node("b").unwrap().dialer_proxy.as_deref(), Some("a"));
    assert!(
        matches!(&p.find_node("c").unwrap().settings, OutboundSettings::Shadowsocks { cipher, .. } if cipher == "aes-128-gcm")
    );
    let trojan = p.find_node("d").unwrap();
    assert!(trojan.tls.as_ref().unwrap().enabled);
    assert!(
        matches!(&trojan.settings, OutboundSettings::Trojan { transport: TransportOpts::Grpc { service_name }, .. } if service_name == "service")
    );
    assert!(matches!(
        &p.find_node("e").unwrap().settings,
        OutboundSettings::Vmess { alter_id: 4, .. }
    ));
    let ssr = &p.find_node("f").unwrap().settings;
    let encoded = serde_json::to_value(ssr).unwrap();
    assert_eq!(encoded["ssr_protocol"], "origin");
    assert_eq!(
        &serde_json::from_value::<OutboundSettings>(encoded).unwrap(),
        ssr
    );
}

#[test]
fn rejects_cycles_at_the_reference_closing_the_loop() {
    for (yaml, path) in [
        ("proxy-groups: [{name: A, type: select, proxies: [DIRECT, A]}]", "proxy-groups[0].proxies[1]"),
        ("proxies: [{name: A, type: http, server: a.example, port: 80, dialer-proxy: A}]", "proxies[0].dialer-proxy"),
        ("proxy-groups: [{name: A, type: select, proxies: [B]}, {name: B, type: select, proxies: [A]}]", "proxy-groups[1].proxies[0]"),
        ("proxies: [{name: A, type: http, server: a.example, port: 80, dialer-proxy: B}]\nproxy-groups: [{name: B, type: select, proxies: [DIRECT, A]}]", "proxy-groups[0].proxies[1]"),
    ] {
        let err = import_clash_yaml(yaml).unwrap_err();
        assert_eq!(err.path, path);
        assert_eq!(err.reason, "cyclic outbound reference");
    }
}

#[test]
fn rejects_a_cycle_introduced_by_an_override() {
    let yaml = "proxies: [{name: edge, type: http, server: host.example, port: 80, dialer-proxy: Main}]\nproxy-groups: [{name: Main, type: select, proxies: [DIRECT]}]";
    let patch = r#"{"proxy-groups":[{"name":"Main","type":"select","proxies":["edge"]}]}"#;
    assert!(import_clash_yaml(yaml).is_ok());
    let err = crate::overrides::import_clash_with_overrides(yaml, None, Some(patch)).unwrap_err();
    assert_eq!(err.path, "proxy-groups[0].proxies[0]");
    assert_eq!(err.reason, "cyclic outbound reference");
}

#[test]
fn accepts_deep_forward_references_and_shared_destinations() {
    use std::fmt::Write;
    let mut yaml = String::from("proxy-groups:\n");
    for i in 0..4096 {
        writeln!(
            yaml,
            "  - {{name: G{i}, type: select, proxies: [G{}, DIRECT]}}",
            i + 1
        )
        .unwrap();
    }
    yaml.push_str("  - {name: G4096, type: select, proxies: [DIRECT]}");
    assert_eq!(import_clash_yaml(&yaml).unwrap().groups.len(), 4097);
}

#[test]
fn rejects_invalid_ports_references_and_unsupported_semantics() {
    for (yaml, path) in [
        ("proxies: [{name: a, type: http, server: a.example, port: 65536}]", "proxies[0].port"),
        ("proxies: [{name: a, type: http, server: a.example, port: 0}]", "proxies[0].port"),
        ("proxies: [{name: DIRECT, type: http, server: a.example, port: 1}]", "proxies[0].name"),
        ("proxies: [{name: a, type: future, password: private-fixture}]", "proxies[0].type"),
        ("proxy-groups: [{name: A, type: select, proxies: [B]}]", "proxy-groups[0].proxies[0]"),
        ("proxies: [{name: a, type: http, server: a.example, port: 80, dialer-proxy: b}]", "proxies[0].dialer-proxy"),
        ("rules: ['DOMAIN,example.org,Missing']", "rules[0]"),
        ("rules: ['MATCH,example.org,DIRECT']", "rules[0]"),
        ("rules: ['DOMAIN,,DIRECT']", "rules[0]"),
        ("rules: ['IP-CIDR,192.0.2.0/24,DIRECT,other']", "rules[0]"),
        ("proxies: [{name: a, type: http, server: a.example, port: 80, unsupported: private-fixture}]", "proxies[0]"),
        ("proxy-providers: {}", "profile"),
    ] {
        let err = import_clash_yaml(yaml).unwrap_err();
        assert_eq!(err.path, path);
        assert!(!err.to_string().contains("private-fixture"));
    }
}

const SHADOWTLS_CLASH: &str = "\
proxies:
  - name: stls-edge
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: ss-fixture-password
    plugin: shadow-tls
    dialer-proxy: DIRECT
";

#[test]
fn shadowtls_plugin_round_trips_numeric_version_and_tcp_only() {
    use crate::export::export_clash_yaml;

    for (cipher, version_yaml, version, tier) in [
        ("aes-128-gcm", "2", 2, EngineTier::RustNative),
        ("aes-128-gcm", "3", 3, EngineTier::RustNative),
        ("2022-blake3-aes-128-gcm", "'3'", 3, EngineTier::RustNative),
    ] {
        let base = SHADOWTLS_CLASH.replace("aes-128-gcm", cipher);
        let profile = import_clash_yaml(&format!(
            "{base}    plugin-opts: {{host: example.org, password: tls-fixture-password, version: {version_yaml}}}\n"
        ))
        .unwrap();
        let node = profile.find_node("stls-edge").unwrap();
        assert!(!node.udp);
        assert!(node.tls.is_none());
        assert_eq!(node.dialer_proxy.as_deref(), Some("DIRECT"));
        assert_eq!(node.engine_tier(), tier);
        assert_eq!(
            node.settings,
            OutboundSettings::Shadowsocks {
                cipher: cipher.into(),
                password: "ss-fixture-password".into(),
                plugin: Some("shadow-tls".into()),
                plugin_opts: BTreeMap::from([
                    ("host".into(), "example.org".into()),
                    ("password".into(), "tls-fixture-password".into()),
                    ("version".into(), version.to_string()),
                ]),
            }
        );

        let yaml = export_clash_yaml(&profile).unwrap();
        let doc: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(
            doc["proxies"][0]["plugin-opts"]["version"].as_u64(),
            Some(version)
        );
        assert_eq!(doc["proxies"][0]["udp"].as_bool(), Some(false));
        assert_eq!(import_clash_yaml(&yaml).unwrap(), profile);
    }
}

#[test]
fn shadowtls_plugin_rejects_unverified_options_and_cross_format_export() {
    use crate::{export::export_clash_yaml, singbox::export_singbox_json};

    let opts = "host: example.org, password: tls-fixture-password, version: 3";
    let valid = format!("{SHADOWTLS_CLASH}    plugin-opts: {{{opts}}}\n");
    for (yaml, path) in [
        (format!("{valid}    udp: true\n"), "proxies[0].udp"),
        (
            valid.replace("version: 3", "version: 3, ss-fixture-password: true"),
            "proxies[0].plugin-opts",
        ),
        (
            valid.replace(", version: 3", ""),
            "proxies[0].plugin-opts.version",
        ),
        (
            valid.replace("version: 3", "version: 3.5"),
            "proxies[0].plugin-opts.version",
        ),
    ] {
        let err = import_clash_yaml(&yaml).unwrap_err();
        assert_eq!(err.path, path);
        assert!(!err.to_string().contains("fixture-password"));
    }

    let mut profile = import_clash_yaml(&valid).unwrap();
    let err = export_singbox_json(&profile).unwrap_err();
    assert_eq!(err.path, "nodes[3].plugin");
    assert!(!err.to_string().contains("fixture-password"));

    profile.nodes[3].udp = true;
    assert_eq!(profile.nodes[3].engine_tier(), EngineTier::BridgeProvider);
    assert_eq!(
        export_clash_yaml(&profile).unwrap_err().path,
        "proxies[0].udp"
    );
    profile.nodes[3].udp = false;
    let OutboundSettings::Shadowsocks { plugin_opts, .. } = &mut profile.nodes[3].settings else {
        panic!("expected Shadowsocks settings");
    };
    plugin_opts.insert("tls-fixture-password".into(), "true".into());
    let err = export_clash_yaml(&profile).unwrap_err();
    assert_eq!(err.path, "proxies[0].plugin-opts");
    assert!(!err.to_string().contains("fixture-password"));
}

#[test]
fn other_shadowsocks_plugin_versions_keep_string_representation() {
    let yaml = format!(
        "{}    plugin-opts: {{version: '3'}}\n",
        SHADOWTLS_CLASH.replace("plugin: shadow-tls", "plugin: v2ray-plugin")
    );
    let profile = import_clash_yaml(&yaml).unwrap();
    let out = crate::export::export_clash_yaml(&profile).unwrap();
    let doc: Value = serde_yaml::from_str(&out).unwrap();
    assert_eq!(
        doc["proxies"][0]["plugin-opts"]["version"].as_str(),
        Some("3")
    );
}

#[test]
fn http2_transport_round_trips_and_rejects_unrepresentable_profiles() {
    use crate::{
        export::export_clash_yaml,
        singbox::{export_singbox_json, import_singbox_json},
    };

    let yaml = "proxies:
  - {name: edge, type: vless, server: 127.0.0.1, port: 443,
     uuid: a2597bca-ffff-4aab-ae86-2a0b93d50caf, tls: true, network: h2,
     h2-opts: {host: [one.test, two.test], path: /endpoint}}
rules: ['MATCH,edge']";
    let clash = import_clash_yaml(yaml).unwrap();
    let sing = import_singbox_json(&export_singbox_json(&clash).unwrap()).unwrap();
    let again = import_clash_yaml(&export_clash_yaml(&sing).unwrap()).unwrap();
    assert_eq!(
        clash.find_node("edge").unwrap().settings,
        again.find_node("edge").unwrap().settings
    );

    let mut json = serde_json::json!({
        "outbounds": [{"type": "vless", "tag": "edge", "server": "127.0.0.1",
            "server_port": 443, "uuid": "a2597bca-ffff-4aab-ae86-2a0b93d50caf",
            "tls": {"enabled": true}, "transport": {"type": "http", "method": "POST",
                "headers": {"x-one": "one", "x-many": ["one", "two"]}}}],
        "route": {"final": "edge"}
    });
    let sing = import_singbox_json(&json.to_string()).unwrap();
    let again = import_singbox_json(&export_singbox_json(&sing).unwrap()).unwrap();
    assert_eq!(
        sing.find_node("edge").unwrap().settings,
        again.find_node("edge").unwrap().settings
    );
    assert!(export_clash_yaml(&sing).is_err());
    json["outbounds"][0]["tls"]["enabled"] = false.into();
    assert!(import_singbox_json(&json.to_string()).is_err());
}

#[test]
fn xhttp_clash_keeps_host_path_and_mode() {
    let yaml = "proxies:
  - {name: edge, type: vless, server: 127.0.0.1, port: 443,
     uuid: 19d7b1e7-9441-44fa-a2bb-c917027b8d9b, tls: true, network: xhttp,
     xhttp-opts: {host: cdn.test, path: '/route?source=ci', mode: stream-one}}
rules: ['MATCH,edge']";
    for mode in ["stream-one", "stream-up", "packet-up", "auto"] {
        let profile = import_clash_yaml(&yaml.replace("stream-one", mode)).unwrap();
        let exported = crate::export::export_clash_yaml(&profile).unwrap();
        let restored = import_clash_yaml(&exported).unwrap();
        assert_eq!(
            profile.find_node("edge").unwrap().settings,
            restored.find_node("edge").unwrap().settings
        );
        assert!(crate::singbox::export_singbox_json(&profile).is_err());
    }
}

#[test]
fn xhttp_clash_preserves_download_overrides() {
    let yaml = r#"proxies:
  - name: edge
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 19d7b1e7-9441-44fa-a2bb-c917027b8d9b
    tls: true
    network: xhttp
    xhttp-opts:
      mode: auto
      path: /up
      download-settings:
        server: down.test
        port: 8443
        tls: true
        servername: tls.test
        skip-cert-verify: false
        alpn: [h2]
        host: cdn.test
        path: /down?source=ci
        headers: {x-peer: fixture}
        reality-opts: {public-key: placeholder, short-id: ab}
rules: ['MATCH,edge']"#;
    let profile = import_clash_yaml(yaml).unwrap();
    let exported = crate::export::export_clash_yaml(&profile).unwrap();
    let restored = import_clash_yaml(&exported).unwrap();
    let settings = &profile.find_node("edge").unwrap().settings;
    assert_eq!(&restored.find_node("edge").unwrap().settings, settings);
    let OutboundSettings::Vless {
        transport:
            TransportOpts::Xhttp {
                download: Some(download),
                ..
            },
        ..
    } = settings
    else {
        panic!("expected XHTTP download settings");
    };
    assert_eq!(download.server.as_deref(), Some("down.test"));
    assert_eq!(download.port, Some(8443));
    assert_eq!(download.headers["x-peer"], "fixture");
    assert_eq!(download.reality.as_ref().unwrap().short_id, "ab");
    assert!(crate::singbox::export_singbox_json(&profile).is_err());
    let error = import_clash_yaml(&yaml.replace("mode: auto", "mode: stream-one")).unwrap_err();
    assert!(error.path.ends_with(".xhttp-opts.download-settings"));
}

#[test]
fn vless_packet_encoding_preserves_format_defaults() {
    let yaml = "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: a2597bca-ffff-4aab-ae86-2a0b93d50caf, udp: true}\nrules: ['MATCH,edge']";
    for (suffix, expected) in [("", "xudp"), (", packet-addr: true", "packetaddr")] {
        let profile =
            import_clash_yaml(&yaml.replace("udp: true", &format!("udp: true{suffix}"))).unwrap();
        let json = crate::singbox::export_singbox_json(&profile).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let edge = value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["tag"] == "edge")
            .unwrap();
        assert_eq!(edge["packet_encoding"], expected);
        let restored = crate::singbox::import_singbox_json(&json).unwrap();
        assert_eq!(
            restored.find_node("edge").unwrap().settings,
            profile.find_node("edge").unwrap().settings
        );
    }
    let json = r#"{"outbounds":[{"type":"vless","tag":"edge","server":"127.0.0.1","server_port":443,"uuid":"a2597bca-ffff-4aab-ae86-2a0b93d50caf","packet_encoding":""}],"route":{"final":"edge"}}"#;
    let fixed = crate::singbox::import_singbox_json(json).unwrap();
    let exported = crate::singbox::export_singbox_json(&fixed).unwrap();
    let restored = crate::singbox::import_singbox_json(&exported).unwrap();
    assert_eq!(
        restored.find_node("edge").unwrap().settings,
        fixed.find_node("edge").unwrap().settings
    );
    assert!(crate::export::export_clash_yaml(&fixed)
        .unwrap_err()
        .path
        .ends_with(".packet-encoding"));
}

#[test]
fn grpc_preserves_singbox_empty_service_default() {
    use crate::{
        export::export_clash_yaml,
        singbox::{export_singbox_json, import_singbox_json},
    };

    for transport in [
        serde_json::json!({"type": "grpc"}),
        serde_json::json!({"type": "grpc", "service_name": ""}),
    ] {
        let input = serde_json::json!({
            "outbounds": [{"type": "vless", "tag": "edge", "server": "127.0.0.1",
                "server_port": 443, "uuid": "a2597bca-ffff-4aab-ae86-2a0b93d50caf",
                "tls": {"enabled": true}, "transport": transport}],
            "route": {"final": "edge"}
        });
        let profile = import_singbox_json(&input.to_string()).unwrap();
        let edge = profile.find_node("edge").unwrap();
        assert!(matches!(
            &edge.settings,
            OutboundSettings::Vless { transport: TransportOpts::Grpc { service_name }, .. }
                if service_name.is_empty()
        ));
        let restored = import_singbox_json(&export_singbox_json(&profile).unwrap()).unwrap();
        assert_eq!(restored.find_node("edge").unwrap().settings, edge.settings);
        let clash = import_clash_yaml(&export_clash_yaml(&profile).unwrap()).unwrap();
        assert!(matches!(
            &clash.find_node("edge").unwrap().settings,
            OutboundSettings::Vless { transport: TransportOpts::GrpcPath { path }, .. }
                if path == "//Tun"
        ));
        let restored = import_singbox_json(&export_singbox_json(&clash).unwrap()).unwrap();
        assert_eq!(restored.find_node("edge").unwrap().settings, edge.settings);
    }
}

#[test]
fn grpc_preserves_clash_custom_path() {
    use crate::{export::export_clash_yaml, singbox::export_singbox_json};

    let source = "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: a2597bca-ffff-4aab-ae86-2a0b93d50caf, tls: true, network: grpc, grpc-opts: {grpc-service-name: '/v1/peer%2Fname/Connect'}}\nrules: ['MATCH,edge']\n";
    let profile = import_clash_yaml(source).unwrap();
    let edge = profile.find_node("edge").unwrap();
    assert!(matches!(
        &edge.settings,
        OutboundSettings::Vless { transport: TransportOpts::GrpcPath { path }, .. }
            if path == "/v1/peer%2Fname/Connect"
    ));
    let restored = import_clash_yaml(&export_clash_yaml(&profile).unwrap()).unwrap();
    assert_eq!(restored.find_node("edge").unwrap().settings, edge.settings);
    let error = export_singbox_json(&profile).unwrap_err();
    assert!(error.path.ends_with(".transport.service_name"));

    let equivalent =
        import_clash_yaml(&source.replace("/v1/peer%2Fname/Connect", "/peer/Tun")).unwrap();
    let restored =
        crate::singbox::import_singbox_json(&export_singbox_json(&equivalent).unwrap()).unwrap();
    assert!(matches!(
        &restored.find_node("edge").unwrap().settings,
        OutboundSettings::Vless { transport: TransportOpts::Grpc { service_name }, .. }
            if service_name == "peer"
    ));
}

#[test]
fn masque_round_trips_settings_defaults_and_tls_sni() {
    use crate::{export::export_clash_yaml, singbox::export_singbox_json};

    let profile = import_clash_yaml(
        r#"
proxies:
  - name: masque-explicit
    type: masque
    server: '2001:db8::1'
    port: 8443
    endpoint-url: https://masque.example/.well-known/masque/ip/
    connect-ip: true
    auth-token: masque-fixture-token
    udp: false
    tls: true
    servername: tls.example
  - name: masque-defaults
    type: masque
    server: 192.0.2.1
    port: 443
    endpoint-url: https://masque.example/.well-known/masque/udp/{target_host}/{target_port}/
"#,
    )
    .unwrap();

    let defaults = profile.find_node("masque-defaults").unwrap();
    assert_eq!(defaults.server, "192.0.2.1");
    assert_eq!(defaults.port, 443);
    assert!(defaults.udp);
    assert!(defaults.tls.as_ref().is_some_and(|tls| tls.enabled));
    assert!(matches!(
        &defaults.settings,
        OutboundSettings::Masque { endpoint_url, connect_ip: false, auth_token: None }
            if endpoint_url == "https://masque.example/.well-known/masque/udp/{target_host}/{target_port}/"
    ));

    let explicit = profile.find_node("masque-explicit").unwrap();
    assert_eq!(explicit.server, "2001:db8::1");
    assert_eq!(explicit.port, 8443);
    assert!(!explicit.udp);
    let tls = explicit.tls.as_ref().unwrap();
    assert!(tls.enabled);
    assert_eq!(tls.sni.as_deref(), Some("tls.example"));
    assert!(matches!(
        &explicit.settings,
        OutboundSettings::Masque { endpoint_url, connect_ip: true, auth_token: Some(token) }
            if endpoint_url == "https://masque.example/.well-known/masque/ip/"
                && token == "masque-fixture-token"
    ));

    let exported = export_clash_yaml(&profile).unwrap();
    assert!(exported.contains("type: masque"));
    assert!(exported.contains("endpoint-url:"));
    assert!(exported.contains("connect-ip: true"));
    assert!(exported.contains("auth-token:"));
    assert!(exported.contains("udp: false"));
    assert!(exported.contains("sni: tls.example"));
    let restored = import_clash_yaml(&exported).unwrap();
    assert_eq!(restored.find_node("masque-defaults"), Some(defaults));
    assert_eq!(restored.find_node("masque-explicit"), Some(explicit));

    let error = export_singbox_json(&profile).unwrap_err();
    assert_eq!(error.path, "nodes[3].type");
    assert!(!error.to_string().contains("masque-fixture-token"));
}

#[test]
fn masque_field_errors_redact_values() {
    let base = "proxies:\n  - name: edge\n    type: masque\n    server: 192.0.2.1\n    port: 443\n";
    for (options, field) in [
        ("    auth-token: private-fixture\n", "endpoint-url"),
        (
            "    endpoint-url: ' '\n    auth-token: private-fixture\n",
            "endpoint-url",
        ),
        (
            "    endpoint-url: {value: private-fixture}\n",
            "endpoint-url",
        ),
        (
            "    endpoint-url: https://masque.example/\n    connect-ip: private-fixture\n",
            "connect-ip",
        ),
        (
            "    endpoint-url: https://masque.example/\n    auth-token: {value: private-fixture}\n",
            "auth-token",
        ),
    ] {
        let error = import_clash_yaml(&format!("{base}{options}")).unwrap_err();
        assert_eq!(error.path, format!("proxies[0].{field}"));
        assert!(!error.to_string().contains("private-fixture"));
    }

    let mut profile = import_clash_yaml(&format!(
        "{base}    endpoint-url: https://masque.example/\n    auth-token: private-fixture\n"
    ))
    .unwrap();
    let OutboundSettings::Masque { endpoint_url, .. } = &mut profile.nodes[3].settings else {
        panic!("expected MASQUE settings");
    };
    endpoint_url.clear();
    let error = crate::export::export_clash_yaml(&profile).unwrap_err();
    assert_eq!(error.path, "proxies[0].endpoint-url");
    assert!(!error.to_string().contains("private-fixture"));
}

#[test]
fn juicity_share_link_and_clash_keep_wire_options() {
    use crate::{export::export_clash_yaml, subscription::import_subscription};

    let link = "juicity://123e4567-e89b-12d3-a456-426614174000:p%40ss@192.0.2.1:443?congestion_control=cubic&sni=edge.example&allow_insecure=0&pinned_certchain_sha256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D#edge";
    let mut node = import_subscription(link).unwrap().remove(0);
    assert!(node.udp);
    assert_eq!(
        node.tls.as_ref().unwrap().sni.as_deref(),
        Some("edge.example")
    );
    assert!(
        matches!(&node.settings, OutboundSettings::Juicity { password, congestion_control, pinned_certchain_sha256: Some(pin), .. }
        if password == "p@ss" && congestion_control == "cubic" && pin.ends_with('='))
    );
    node.udp = false;
    let mut profile = import_clash_yaml("rules: ['MATCH,DIRECT']").unwrap();
    profile.nodes.push(node.clone());
    let restored = import_clash_yaml(&export_clash_yaml(&profile).unwrap()).unwrap();
    assert_eq!(restored.find_node("edge"), Some(&node));
    let error =
        import_subscription(&link.replace("allow_insecure=0", "allow_insecure=1")).unwrap_err();
    assert!(!error.to_string().contains("p%40ss"));
    assert!(import_subscription(&link.replace("allow_insecure=0", "sni=duplicate")).is_err());
}

#[test]
fn hysteria1_clash_round_trip_keeps_binary_auth_and_wire_options() {
    let input = r#"
proxies:
  - name: edge
    type: hysteria
    server: 127.0.0.1
    port: 443
    auth: AP8=
    ports: "443,8000-8010"
    hop-interval: 8
    up: 25 Mbps
    down: 50
    sni: localhost
    alpn: [hysteria]
    udp: false
rules: ["MATCH,edge"]
"#;
    let profile = import_clash_yaml(input).unwrap();
    let edge = profile.find_node("edge").unwrap();
    assert_eq!(edge.engine_tier(), EngineTier::RustNative);
    assert_eq!(
        edge.settings,
        OutboundSettings::Hysteria {
            auth_str: String::new(),
            auth_base64: Some("AP8=".into()),
            obfs: None,
            up_mbps: 25,
            down_mbps: 50,
            port_hopping: Some("443,8000-8010".into()),
            hop_interval_secs: Some(8),
        }
    );
    let exported = crate::export::export_clash_yaml(&profile).unwrap();
    let again = import_clash_yaml(&exported).unwrap();
    assert_eq!(again.find_node("edge"), Some(edge));
    let conflict = input.replace("    auth: AP8=", "    auth: AP8=\n    auth-str: test");
    assert!(import_clash_yaml(&conflict).is_err());
}

const SNELL_CLASH: &str = "proxies:\n  - name: edge\n    type: snell\n    server: example.org\n    port: 443\n    psk: '001234'\n";

#[test]
fn snell_round_trips_versions_obfs_and_opt_in_udp() {
    for (options, version, mode, host, udp) in [
        ("", 1, None, None, false),
        ("    version: 0\n", 1, None, None, false),
        (
            "    version: 1\n    obfs-opts: {mode: http}\n",
            1,
            Some("http"),
            None,
            false,
        ),
        (
            "    version: 2\n    obfs-opts: {mode: tls, host: cover.example}\n",
            2,
            Some("tls"),
            Some("cover.example"),
            false,
        ),
        ("    version: 3\n", 3, None, None, false),
        ("    version: 4\n    reuse: true\n", 4, None, None, false),
        (
            "    version: 5\n    reuse: true\n    udp: true\n    udp-mode: quic\n",
            5,
            None,
            None,
            true,
        ),
        ("    version: 3\n    udp: true\n", 3, None, None, true),
    ] {
        let profile = import_clash_yaml(&format!("{SNELL_CLASH}{options}")).unwrap();
        let node = profile.find_node("edge").unwrap();
        assert_eq!(node.udp, udp);
        assert_eq!(node.engine_tier(), EngineTier::RustNative);
        assert_eq!(
            node.settings,
            OutboundSettings::Snell {
                psk: "001234".into(),
                version,
                obfs: mode.map(String::from),
                obfs_host: host.map(String::from),
                reuse: version >= 4,
                quic: version == 5,
            }
        );
        let yaml = crate::export::export_clash_yaml(&profile).unwrap();
        let doc: Value = serde_yaml::from_str(&yaml).unwrap();
        let proxy = &doc["proxies"][0];
        assert_eq!(proxy["version"].as_u64(), Some(u64::from(version)));
        assert_eq!(proxy["psk"].as_str(), Some("001234"));
        assert_eq!(proxy["obfs-opts"]["mode"].as_str(), mode);
        assert_eq!(proxy["obfs-opts"]["host"].as_str(), host);
        assert_eq!(proxy["udp"].as_bool().unwrap_or(false), udp);
        assert_eq!(import_clash_yaml(&yaml).unwrap(), profile);
    }
}

#[test]
fn snell_import_rejects_unsupported_wire_options() {
    for (options, path) in [
        ("version: 6", "proxies[0].version"),
        (
            "version: 4\n    udp: true\n    udp-mode: quic",
            "proxies[0].udp-mode",
        ),
        ("version: 5\n    udp-mode: quic", "proxies[0].udp-mode"),
        ("udp-mode: auto", "proxies[0].udp-mode"),
        ("version: 2.5", "proxies[0].version"),
        ("udp: true", "proxies[0].udp"),
        ("version: 2\n    udp: true", "proxies[0].udp"),
        ("obfs-opts: {mode: http2}", "proxies[0].obfs-opts.mode"),
        (
            "obfs-opts: {host: cover.example}",
            "proxies[0].obfs-opts.host",
        ),
        (
            "obfs-opts: {mode: tls, host: ''}",
            "proxies[0].obfs-opts.host",
        ),
        ("obfs-opts: {mode: http, path: /x}", "proxies[0].obfs-opts"),
        ("obfs-opts: http", "proxies[0].obfs-opts"),
        ("obfs: tls", "proxies[0]"),
        ("tls: true", "proxies[0]"),
        ("network: ws", "proxies[0]"),
    ] {
        let err = import_clash_yaml(&format!("{SNELL_CLASH}    {options}\n")).unwrap_err();
        assert_eq!(err.path, path);
        assert!(!err.to_string().contains("001234"));
    }
    for invalid in [
        SNELL_CLASH.replace("    psk: '001234'\n", ""),
        SNELL_CLASH.replace("001234", " "),
    ] {
        assert_eq!(
            import_clash_yaml(&invalid).unwrap_err().path,
            "proxies[0].psk"
        );
    }
}

#[test]
fn snell_export_rejects_unrepresentable_ir() {
    let mut profile = import_clash_yaml(SNELL_CLASH).unwrap();
    for (version, udp, mode, host, path) in [
        (6, false, None, None, "proxies[0].version"),
        (1, true, None, None, "proxies[0].udp"),
        (2, true, None, None, "proxies[0].udp"),
        (3, true, Some("ws"), None, "proxies[0].obfs-opts.mode"),
        (
            3,
            false,
            None,
            Some("cover.example"),
            "proxies[0].obfs-opts.host",
        ),
    ] {
        let node = &mut profile.nodes[3];
        node.settings = OutboundSettings::Snell {
            psk: "001234".into(),
            version,
            obfs: mode.map(String::from),
            obfs_host: host.map(String::from),
            reuse: false,
            quic: false,
        };
        node.udp = udp;
        let err = crate::export::export_clash_yaml(&profile).unwrap_err();
        assert_eq!(err.path, path);
        assert!(!err.to_string().contains("001234"));
    }
}

const MIERU_BASE: &str = "proxies:\n  - name: edge\n    type: mieru\n    server: example.org\n    username: alice\n    password: ' pass:word '\n    transport: TCP\n";

#[test]
fn mieru_round_trips_port_range_options_and_udp_default() {
    for (options, port, udp) in [
        ("    port: 443\n", 443, false),
        ("    port-range: 65535-65535\n    multiplexing: MULTIPLEXING_HIGH\n    handshake-mode: HANDSHAKE_NO_WAIT\n    udp: true\n", 0, true),
    ] {
        let input = format!("{MIERU_BASE}{options}");
        let profile = import_clash_yaml(&input).unwrap();
        let edge = profile.find_node("edge").unwrap();
        assert_eq!((edge.port, edge.udp), (port, udp));
        assert!(matches!(&edge.settings, OutboundSettings::Mieru { username, password, transport, .. }
            if username == "alice" && password == " pass:word " && transport == "TCP"));
        let yaml = crate::export::export_clash_yaml(&profile).unwrap();
        let original: Value = serde_yaml::from_str(&input).unwrap();
        let exported: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(exported["proxies"][0], original["proxies"][0]);
        assert_eq!(import_clash_yaml(&yaml).unwrap().find_node("edge"), Some(edge));
    }
}

#[test]
fn mieru_rejects_invalid_clash_options_without_leaking_credentials() {
    for options in [
        "",
        "port: 0",
        "port: 65536",
        "port: 443\n    port-range: 1-2",
        "port: 0\n    port-range: 1-2",
        "port-range: ''",
        "port-range: 0-2",
        "port-range: 1-65536",
        "port-range: 2-1",
        "port-range: 1-2junk",
        "port-range: 1-2-3",
        "port: 443\n    multiplexing: high",
        "port: 443\n    handshake-mode: fast",
        "port: 443\n    tls: true",
        "port: 443\n    unknown: true",
        "port: 443\n    tfo: true",
    ] {
        let error = import_clash_yaml(&format!("{MIERU_BASE}    {options}\n")).unwrap_err();
        assert!(!error.to_string().contains("pass:word"));
    }
    let valid = format!("{MIERU_BASE}    port: 443\n");
    for (field, replacement) in [
        ("    transport: TCP\n", ""),
        ("transport: TCP", "transport: UDP"),
        ("transport: TCP", "transport: tcp"),
        ("username: alice", "username: ''"),
        ("    password: ' pass:word '\n", ""),
    ] {
        assert!(import_clash_yaml(&valid.replace(field, replacement)).is_err());
    }
}

#[test]
fn mieru_legacy_ir_defaults_and_invalid_ir_export() {
    let mut profile = import_clash_yaml(&format!("{MIERU_BASE}    port: 443\n")).unwrap();
    let index = profile
        .nodes
        .iter()
        .position(|node| node.name == "edge")
        .unwrap();
    let legacy = serde_json::json!({
        "protocol": "mieru", "username": "alice", "password": " pass:word ", "port_range": ""
    });
    let settings: OutboundSettings = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(settings, profile.nodes[index].settings);
    for (field, value) in [
        ("port_range", "1-2"),
        ("username", ""),
        ("password", " "),
        ("transport", "UDP"),
        ("multiplexing", "bad"),
        ("handshake_mode", "bad"),
    ] {
        let mut invalid = legacy.clone();
        invalid[field] = serde_json::json!(value);
        profile.nodes[index].settings = serde_json::from_value(invalid).unwrap();
        assert!(
            crate::export::export_clash_yaml(&profile).is_err(),
            "{field}"
        );
    }
    profile.nodes[index].settings = settings;
    profile.nodes[index].port = 0;
    assert!(crate::export::export_clash_yaml(&profile).is_err());
}

#[test]
fn tailnet_config_round_trip_and_redacted_invalid_origin() {
    let source = "proxies:\n  - {name: mesh, type: tailscale, hostname: laptop, auth-key: fixture-secret, control-url: 'https://mesh.example:8443', exit-node: node-id, accept-routes: true, x-clashnext-magic-dns: false, udp: true}\nrules: ['MATCH,mesh']";
    let profile = import_clash_yaml(source).unwrap();
    let node = profile.find_node("mesh").unwrap();
    assert!(node.udp && node.server.is_empty() && node.port == 0);
    let restored = import_clash_yaml(&crate::export::export_clash_yaml(&profile).unwrap()).unwrap();
    assert_eq!(restored.find_node("mesh"), Some(node));
    for bad in [
        "http://mesh.example",
        "https://secret@mesh.example",
        "https://mesh.example/?secret",
    ] {
        let err = import_clash_yaml(&source.replace("https://mesh.example:8443", bad)).unwrap_err();
        assert_eq!(err.path, "proxies[0].control-url");
        assert!(!err.to_string().contains("secret"));
    }
}

#[test]
fn silent_drop_builtin_roundtrips_without_a_synthetic_proxy() {
    use crate::{
        export::export_clash_yaml,
        singbox::{export_singbox_json, import_singbox_json},
    };
    let mut profile = import_clash_yaml("proxy-groups: [{name: Policy, type: select, proxies: [REJECT-DROP, REJECT]}]\nrules: ['DOMAIN,localhost,Policy','MATCH,REJECT-DROP']").unwrap();
    assert_eq!(
        profile.find_node("REJECT-DROP").unwrap().kind(),
        ProtocolKind::RejectDrop
    );
    let encoded = export_clash_yaml(&profile).unwrap();
    assert_eq!(import_clash_yaml(&encoded).unwrap(), profile);
    assert!(!encoded.lines().any(|l| l.starts_with("proxies:")));
    assert!(export_singbox_json(&profile).is_err());
    profile.nodes.retain(|n| n.name != "REJECT-DROP");
    profile.ensure_builtins();
    profile.ensure_builtins();
    assert_eq!(
        profile
            .nodes
            .iter()
            .filter(|n| n.name == "REJECT-DROP")
            .count(),
        1
    );
    profile.groups.clear();
    profile.rules[0].target = "REJECT-DROP".into();
    let json = export_singbox_json(&profile).unwrap();
    assert_eq!(import_singbox_json(&json).unwrap().rules, profile.rules);
}

#[test]
fn rule_providers_round_trip_and_reject_unknown_behavior_or_mrs() {
    use crate::export::export_clash_yaml;

    let yaml = r#"
proxies:
  - { name: edge, type: socks5, server: 127.0.0.1, port: 1080 }
rule-providers:
  ads:
    type: inline
    behavior: domain
    payload:
      - '+.ad.example.com'
      - 'exact.ad.example.net'
  lan_nets:
    type: file
    behavior: ipcidr
    format: text
    path: ./rules/lan.txt
  apps:
    type: http
    behavior: classical
    format: yaml
    path: ./rules/apps.yaml
    url: https://example.org/apps.yaml
    interval: 86400
rules:
  - RULE-SET,ads,REJECT
  - RULE-SET,lan_nets,DIRECT,no-resolve
  - RULE-SET,apps,edge
  - MATCH,DIRECT
"#;
    let profile = import_clash_yaml(yaml).unwrap();
    assert_eq!(profile.rule_providers.len(), 3);
    assert_eq!(
        profile.rule_providers["ads"].behavior,
        RuleSetBehavior::Domain
    );
    assert_eq!(
        profile.rule_providers["lan_nets"].behavior,
        RuleSetBehavior::Ipcidr
    );
    assert_eq!(
        profile.rule_providers["apps"].behavior,
        RuleSetBehavior::Classical
    );
    let exported = export_clash_yaml(&profile).unwrap();
    assert!(exported.contains("rule-providers:"));
    let round_tripped = import_clash_yaml(&exported).unwrap();
    assert_eq!(round_tripped, profile);

    for (bad_yaml, expected_sub) in [
        (
            "rule-providers:\n  p: { behavior: magic, path: ./a.yaml }\n",
            "unsupported rule-provider behavior",
        ),
        (
            "rule-providers:\n  p: { behavior: domain, format: mrs, path: ./a.yaml }\n",
            "binary mrs rule-provider format is unsupported",
        ),
        (
            "rule-providers:\n  p: { behavior: domain, path: ./a.mrs }\n",
            "binary mrs rule-provider format is unsupported",
        ),
        (
            "rule-providers:\n  p: { behavior: ipcidr, url: 'https://example.org/ip.mrs?v=1' }\n",
            "binary mrs rule-provider format is unsupported",
        ),
    ] {
        let err = import_clash_yaml(bad_yaml).unwrap_err();
        assert_eq!(err.reason, expected_sub, "{err}");
    }
}
