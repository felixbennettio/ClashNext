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
    assert_eq!(p.nodes.len(), 3);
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
