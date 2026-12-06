pub mod runtime_ffi;
#[cfg(target_vendor = "apple")]
mod session;
mod tun_ffi;
pub use tun_ffi::*;

use cn_ir::{
    clash::import_clash_yaml, model::IrProfile, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{Decision, Query, RuleTable};
use std::{fs, net::IpAddr, path::Path};

pub(crate) const MAX_BYTES: usize = 8 * 1024 * 1024;

pub const CN_FORMAT_CLASH: u32 = 0;
pub const CN_FORMAT_SURGE: u32 = 1;
pub const CN_FORMAT_SINGBOX: u32 = 2;

pub const CN_WHY_MATCHED: u32 = 0;
pub const CN_WHY_NEEDS_ADDRESS: u32 = 1;
pub const CN_WHY_NO_MATCH: u32 = 2;

pub(crate) fn parse_profile_by_format(format: u32, input: &str) -> Option<IrProfile> {
    match format {
        CN_FORMAT_CLASH => import_clash_yaml(input).ok(),
        CN_FORMAT_SURGE => import_surge_conf(input).ok(),
        CN_FORMAT_SINGBOX => import_singbox_json(input).ok(),
        _ => None,
    }
}

/// # Safety
/// Input must be readable for `len` bytes and each output must be a valid, disjoint writable u32.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_summary(
    bytes: *const u8,
    len: usize,
    nodes: *mut u32,
    groups: *mut u32,
    rules: *mut u32,
) -> u32 {
    unsafe { cn_profile_summary_format(CN_FORMAT_CLASH, bytes, len, nodes, groups, rules) }
}

/// # Safety
/// Input must be readable for `len` bytes and each output must be a valid, disjoint writable u32.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_summary_format(
    format: u32,
    bytes: *const u8,
    len: usize,
    nodes: *mut u32,
    groups: *mut u32,
    rules: *mut u32,
) -> u32 {
    if bytes.is_null()
        || len == 0
        || len > MAX_BYTES
        || nodes.is_null()
        || groups.is_null()
        || rules.is_null()
    {
        return 1;
    }
    let result = std::panic::catch_unwind(|| {
        let input = std::str::from_utf8(unsafe { std::slice::from_raw_parts(bytes, len) }).ok()?;
        let profile = parse_profile_by_format(format, input)?;
        let count = profile
            .nodes
            .iter()
            .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP"))
            .count();
        Some((
            count as u32,
            profile.groups.len() as u32,
            profile.rules.len() as u32,
        ))
    });
    match result {
        Ok(Some((n, g, r))) => {
            unsafe {
                nodes.write(n);
                groups.write(g);
                rules.write(r);
            }
            0
        }
        _ => 2,
    }
}

/// # Safety
/// `profile` and `out_path` must be readable for their lengths; `rule_count` may be null or a valid writable u32.
#[no_mangle]
pub unsafe extern "C" fn cn_compile_cnrb_file(
    format: u32,
    profile: *const u8,
    profile_len: usize,
    out_path: *const u8,
    out_path_len: usize,
    rule_count: *mut u32,
) -> u32 {
    if profile.is_null()
        || out_path.is_null()
        || !(1..=MAX_BYTES).contains(&profile_len)
        || !(1..=MAX_BYTES).contains(&out_path_len)
    {
        return 1;
    }
    let outcome = std::panic::catch_unwind(|| {
        let input =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(profile, profile_len) })
                .ok()?;
        let dest =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(out_path, out_path_len) })
                .ok()?;
        if dest.is_empty() {
            return None;
        }
        let ir = parse_profile_by_format(format, input)?;
        if ir.mode != cn_ir::model::RoutingMode::Rule {
            return None;
        }
        let table = RuleTable::compile(&ir.rules).ok()?;
        fs::write(Path::new(dest), table.as_cnrb_bytes()).ok()?;
        Some(table.header().rule_count)
    });
    match outcome {
        Ok(Some(count)) => {
            if !rule_count.is_null() {
                unsafe { rule_count.write(count) };
            }
            0
        }
        _ => 2,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CNWhyResult {
    pub status: u32,
    pub rule_index: u32,
    pub target: [u8; 64],
    pub target_len: usize,
}

/// # Safety
/// `cnrb_path` and `host` must be readable for their lengths; `out` must be a valid writable `CNWhyResult`.
#[no_mangle]
pub unsafe extern "C" fn cn_why_cnrb(
    cnrb_path: *const u8,
    cnrb_path_len: usize,
    host: *const u8,
    host_len: usize,
    dst_port: u16,
    is_udp: std::ffi::c_int,
    out: *mut CNWhyResult,
) -> u32 {
    if cnrb_path.is_null()
        || host.is_null()
        || out.is_null()
        || !(1..=MAX_BYTES).contains(&cnrb_path_len)
        || !(1..=255).contains(&host_len)
    {
        return 1;
    }
    let outcome = std::panic::catch_unwind(|| {
        let path_str =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(cnrb_path, cnrb_path_len) })
                .ok()?;
        let host_str =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(host, host_len) }).ok()?;
        let table = RuleTable::mmap_cnrb(Path::new(path_str), true).ok()?;
        let literal_ip = host_str.parse::<IpAddr>().ok();
        let query = Query {
            domain: literal_ip.is_none().then_some(host_str),
            destination: literal_ip,
            dst_port: (dst_port != 0).then_some(dst_port),
            network: Some(if is_udp != 0 { "udp" } else { "tcp" }),
            ..Query::default()
        };
        let mut res = CNWhyResult {
            status: CN_WHY_NO_MATCH,
            rule_index: 0,
            target: [0u8; 64],
            target_len: 0,
        };
        match table.evaluate(&query) {
            Decision::Matched { index, target, .. } => {
                let bytes = target.as_bytes();
                if bytes.len() > res.target.len() {
                    return None;
                }
                res.status = CN_WHY_MATCHED;
                res.rule_index = u32::try_from(index).unwrap_or(u32::MAX);
                res.target[..bytes.len()].copy_from_slice(bytes);
                res.target_len = bytes.len();
            }
            Decision::NeedsAddress { index } => {
                res.status = CN_WHY_NEEDS_ADDRESS;
                res.rule_index = u32::try_from(index).unwrap_or(u32::MAX);
            }
            Decision::NoMatch => {
                res.status = CN_WHY_NO_MATCH;
            }
        }
        Some(res)
    });
    match outcome {
        Ok(Some(res)) => {
            unsafe { out.write(res) };
            0
        }
        _ => 2,
    }
}

#[repr(C)]
pub struct CNSplitRoute {
    endpoint: [u8; 4],
    interface_addr: [u8; 4],
    routed_host: [u8; 4],
    port: u16,
    mtu: u16,
}

impl From<&cn_ir::wireguard::SplitPeerConfig> for CNSplitRoute {
    fn from(cfg: &cn_ir::wireguard::SplitPeerConfig) -> Self {
        Self {
            endpoint: cfg.endpoint.ip().octets(),
            interface_addr: cfg.interface.octets(),
            routed_host: cfg.route.addr().octets(),
            port: cfg.endpoint.port(),
            mtu: cfg.mtu,
        }
    }
}

/// # Safety
/// Inputs must be readable for their lengths and `out` valid for a disjoint aligned write.
#[no_mangle]
pub unsafe extern "C" fn cn_split_route(
    bytes: *const u8,
    len: usize,
    name: *const u8,
    name_len: usize,
    out: *mut CNSplitRoute,
) -> u32 {
    if bytes.is_null()
        || !(1..=MAX_BYTES).contains(&len)
        || name.is_null()
        || !(1..=MAX_BYTES).contains(&name_len)
        || out.is_null()
    {
        return 1;
    }
    let route = std::panic::catch_unwind(|| {
        let yaml = std::str::from_utf8(unsafe { std::slice::from_raw_parts(bytes, len) }).ok()?;
        let name =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(name, name_len) }).ok()?;
        let profile = import_clash_yaml(yaml).ok()?;
        let cfg = cn_ir::wireguard::SplitPeerConfig::try_from(profile.find_node(name)?).ok()?;
        Some(CNSplitRoute::from(&cfg))
    });
    if let Ok(Some(value)) = route {
        unsafe { out.write(value) };
        0
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_updates_outputs_on_success() {
        let (mut n, mut g, mut r) = (99, 99, 99);
        let data = b"rules: ['MATCH,DIRECT']";
        assert_eq!(
            unsafe { cn_profile_summary(data.as_ptr(), data.len(), &mut n, &mut g, &mut r) },
            0
        );
        assert_eq!((n, g, r), (0, 0, 1));
        for input in [b"{".as_slice(), b"\xff", b""] {
            assert_ne!(
                unsafe { cn_profile_summary(input.as_ptr(), input.len(), &mut n, &mut g, &mut r) },
                0
            );
            assert_eq!((n, g, r), (0, 0, 1));
        }

        // Sing-box JSON summary via `cn_profile_summary_format`
        let sb = br#"{"outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"socks","tag":"s1","server":"127.0.0.1","server_port":1080}],"route":{"rules":[{"domain":["a.example"],"outbound":"s1"}],"final":"DIRECT"}}"#;
        assert_eq!(
            unsafe {
                cn_profile_summary_format(
                    CN_FORMAT_SINGBOX,
                    sb.as_ptr(),
                    sb.len(),
                    &mut n,
                    &mut g,
                    &mut r,
                )
            },
            0
        );
        assert_eq!((n, g, r), (1, 0, 2));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn ffi_runtime_controller_handles_cnrb_mmap_l3_udp_and_memory_warning() {
        use crate::runtime_ffi::*;
        use cn_dataplane::packet::Datagram;
        use cn_dns::IpFamily;
        use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

        let cnrb_path = std::env::temp_dir().join(format!(
            "clashnext-ffi-test-{}.cnrb",
            std::process::id()
        ));
        let cnrb_str = cnrb_path.to_str().unwrap();

        let echo_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_port = echo_udp.local_addr().unwrap().port();
        let echo_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = echo_udp.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ffi-udp");
            echo_udp.send_to(b"ffi-ack", peer).unwrap();
        });

        let rules_yaml = b"rules:\n  - DOMAIN-SUFFIX,example.org,REJECT\n  - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n  - MATCH,REJECT\n";
        let mut compiled_count = 0u32;
        assert_eq!(
            unsafe {
                cn_compile_cnrb_file(
                    CN_FORMAT_CLASH,
                    rules_yaml.as_ptr(),
                    rules_yaml.len(),
                    cnrb_str.as_ptr(),
                    cnrb_str.len(),
                    &mut compiled_count,
                )
            },
            0
        );
        assert_eq!(compiled_count, 3);

        let mut why = CNWhyResult {
            status: 99,
            rule_index: 99,
            target: [0; 64],
            target_len: 0,
        };
        let host = b"sub.example.org";
        assert_eq!(
            unsafe {
                cn_why_cnrb(
                    cnrb_str.as_ptr(),
                    cnrb_str.len(),
                    host.as_ptr(),
                    host.len(),
                    443,
                    0,
                    &mut why,
                )
            },
            0
        );
        assert_eq!(why.status, CN_WHY_MATCHED);
        assert_eq!(why.rule_index, 0);
        assert_eq!(&why.target[..why.target_len], b"REJECT");

        let runtime_yaml = b"\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Main, type: select, proxies: [s1, DIRECT]}
rules: []
";
        let mut bound_port = 0u16;
        let mut handle = unsafe {
            cn_runtime_open(
                CN_FORMAT_CLASH,
                runtime_yaml.as_ptr(),
                runtime_yaml.len(),
                cnrb_str.as_ptr(),
                cnrb_str.len(),
                1,
                0,
                &mut bound_port,
            )
        };
        assert!(!handle.is_null());
        assert_ne!(bound_port, 0);

        // Select group member via FFI
        assert_eq!(
            unsafe {
                cn_runtime_select_group(handle, b"Main".as_ptr(), 4, b"DIRECT".as_ptr(), 6)
            },
            0
        );

        // Allocate 2 Fake-IP entries on the attached SharedDns and verify `cn_runtime_memory_warning` evicts them!
        let dns = unsafe { &*handle }.proxy_runtime.dns().unwrap();
        let _ = dns.allocate_fake_ip("one.example", IpFamily::V4).unwrap();
        let _ = dns.allocate_fake_ip("two.example", IpFamily::V6).unwrap();
        assert_eq!(dns.fake_ip_count(), 2);

        let mut evicted = 0usize;
        assert_eq!(
            unsafe { cn_runtime_memory_warning(handle, &mut evicted) },
            0
        );
        assert_eq!(evicted, 2);
        assert_eq!(dns.fake_ip_count(), 0);

        // Exchange a real L3 IPv4+UDP packet over the FFI boundary
        let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo_port);
        let src: SocketAddrV4 = "127.0.0.1:55111".parse().unwrap();
        let frame = Datagram {
            source: dst,
            destination: src,
            payload: &[],
        }
        .reply(b"ffi-udp", 1500)
        .unwrap();
        let mut out_buf = [0u8; 1500];
        let mut out_len = 0usize;
        assert_eq!(
            unsafe {
                cn_runtime_exchange_ipv4_udp(
                    handle,
                    frame.as_ptr(),
                    frame.len(),
                    1500,
                    3000,
                    out_buf.as_mut_ptr(),
                    out_buf.len(),
                    &mut out_len,
                )
            },
            0
        );
        let parsed = Datagram::parse(&out_buf[..out_len]).unwrap();
        assert_eq!(parsed.payload, b"ffi-ack");
        echo_thread.join().unwrap();

        let mut stats = CNRuntimeStats::default();
        assert_eq!(unsafe { cn_runtime_stats(handle, &mut stats) }, 0);
        assert_eq!(stats.rule_count, 3);
        assert_eq!(stats.bytes_uploaded, 7);
        assert_eq!(stats.bytes_downloaded, 7);

        // Close handle before removing mmap file (required on Windows!)
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        assert!(handle.is_null());
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        let _ = fs::remove_file(&cnrb_path);
    }
}
