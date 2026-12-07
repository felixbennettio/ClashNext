mod inspect_ffi;
pub use inspect_ffi::*;
pub mod runtime_ffi;
pub use runtime_ffi::*;
mod tun_ffi;
pub use tun_ffi::*;

use cn_ir::{
    clash::import_clash_yaml, model::IrProfile, singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{RuleCatalog, RuleTable};
use std::{fs, path::Path};

pub(crate) const MAX_BYTES: usize = cn_client::MAX_PROFILE_BYTES;

pub const CN_FORMAT_CLASH: u32 = 0;
pub const CN_FORMAT_SURGE: u32 = 1;
pub const CN_FORMAT_SINGBOX: u32 = 2;

pub const CN_MODE_RULE: u32 = 0;
pub const CN_MODE_GLOBAL: u32 = 1;
pub const CN_MODE_DIRECT: u32 = 2;

pub(crate) fn parse_profile_by_format(format: u32, input: &str) -> Option<IrProfile> {
    match format {
        CN_FORMAT_CLASH => import_clash_yaml(input).ok(),
        CN_FORMAT_SURGE => import_surge_conf(input).ok(),
        CN_FORMAT_SINGBOX => import_singbox_json(input).ok(),
        _ => None,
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
        let catalog = RuleCatalog::from_profile(&ir, None, None, None).ok()?;
        let table = RuleTable::compile_profile(&ir, &catalog).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_offline_trace_and_profile_diff_emit_redacted_contract_v2_json() {
        let old_yaml = b"\
proxies:
  - { name: s-old, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: hidden-old-password }
proxy-groups:
  - { name: Main, type: select, proxies: [s-old, DIRECT] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Main
  - MATCH,DIRECT
";
        let new_yaml = b"\
proxies:
  - { name: s-new, type: socks5, server: 127.0.0.1, port: 2080, username: u, password: hidden-new-password }
proxy-groups:
  - { name: Main, type: select, proxies: [DIRECT, s-new] }
rules:
  - DOMAIN-SUFFIX,anthropic.com,Main
  - DOMAIN-SUFFIX,github.com,REJECT
  - MATCH,DIRECT
";
        let host = b"api.anthropic.com";
        unsafe {
            assert!(cn_profile_trace_json(
                CN_FORMAT_CLASH,
                std::ptr::null(),
                1,
                host.as_ptr(),
                4,
                0,
                0
            )
            .is_null());
            assert!(cn_profile_trace_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                std::ptr::null(),
                0,
                443,
                0
            )
            .is_null());

            let trace_raw = cn_profile_trace_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                host.as_ptr(),
                host.len(),
                443,
                0,
            );
            assert!(!trace_raw.is_null());
            let trace_text = std::ffi::CStr::from_ptr(trace_raw)
                .to_str()
                .unwrap()
                .to_owned();
            cn_json_free(trace_raw);
            assert!(!trace_text.contains("hidden-old-password"));
            let trace_val: serde_json::Value = serde_json::from_str(&trace_text).unwrap();
            assert_eq!(trace_val["schema_version"], 2);
            assert_eq!(trace_val["origin"], "offline_profile");
            assert_eq!(trace_val["status"], "ok");
            assert_eq!(trace_val["rule_step"]["target"], "Main");
            assert_eq!(trace_val["outbound_chain"][0]["node"], "s-old");
            assert_eq!(trace_val["final_action"], "proxy");

            assert!(cn_profile_diff_json(
                CN_FORMAT_CLASH,
                std::ptr::null(),
                1,
                CN_FORMAT_CLASH,
                new_yaml.as_ptr(),
                new_yaml.len(),
            )
            .is_null());

            let diff_raw = cn_profile_diff_json(
                CN_FORMAT_CLASH,
                old_yaml.as_ptr(),
                old_yaml.len(),
                CN_FORMAT_CLASH,
                new_yaml.as_ptr(),
                new_yaml.len(),
            );
            assert!(!diff_raw.is_null());
            let diff_text = std::ffi::CStr::from_ptr(diff_raw)
                .to_str()
                .unwrap()
                .to_owned();
            cn_json_free(diff_raw);
            assert!(!diff_text.contains("hidden-old-password"));
            assert!(!diff_text.contains("hidden-new-password"));
            let diff_val: serde_json::Value = serde_json::from_str(&diff_text).unwrap();
            assert_eq!(diff_val["schema_version"], 2);
            assert_eq!(diff_val["origin"], "offline_profile");
            assert_eq!(diff_val["status"], "ok");
            assert_eq!(diff_val["nodes"]["added"][0]["name"], "s-new");
            assert_eq!(diff_val["nodes"]["removed"][0]["name"], "s-old");
            assert_eq!(diff_val["evaluated_targets"], 5);
            assert!(!diff_val["target_changes"].as_array().unwrap().is_empty());
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn ffi_runtime_controller_handles_cnrb_mmap_l3_udp_and_memory_warning() {
        use crate::runtime_ffi::*;
        use cn_dataplane::packet::Datagram;
        use cn_dns::IpFamily;
        use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

        let cnrb_path =
            std::env::temp_dir().join(format!("clashnext-ffi-test-{}.cnrb", std::process::id()));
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
            unsafe { cn_runtime_select_group(handle, b"Main".as_ptr(), 4, b"DIRECT".as_ptr(), 6) },
            0
        );

        // Verify FFI routing mode getter/setter and error contracts
        let mut mode_out = 99u32;
        assert_eq!(
            unsafe { cn_runtime_get_mode(std::ptr::null(), &mut mode_out) },
            1
        );
        assert_eq!(
            unsafe { cn_runtime_get_mode(handle, std::ptr::null_mut()) },
            1
        );
        assert_eq!(
            unsafe { cn_runtime_set_mode(std::ptr::null(), CN_MODE_RULE) },
            1
        );
        assert_eq!(unsafe { cn_runtime_set_mode(handle, 99) }, 1);
        assert_eq!(unsafe { cn_runtime_get_mode(handle, &mut mode_out) }, 0);
        assert_eq!(mode_out, CN_MODE_RULE);
        for next_mode in [CN_MODE_GLOBAL, CN_MODE_DIRECT, CN_MODE_RULE] {
            assert_eq!(unsafe { cn_runtime_set_mode(handle, next_mode) }, 0);
            assert_eq!(unsafe { cn_runtime_get_mode(handle, &mut mode_out) }, 0);
            assert_eq!(mode_out, next_mode);
        }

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

        // Verify Contract v2 runtime snapshot & trace JSON FFI functions
        assert!(unsafe { cn_runtime_snapshot_json(std::ptr::null()) }.is_null());
        assert!(
            unsafe { cn_runtime_trace_json(std::ptr::null(), b"a.org".as_ptr(), 5, 443) }.is_null()
        );
        assert!(unsafe { cn_runtime_trace_json(handle, b"".as_ptr(), 0, 443) }.is_null());

        let snap_raw = unsafe { cn_runtime_snapshot_json(handle) };
        assert!(!snap_raw.is_null());
        let snap_val: serde_json::Value = serde_json::from_str(
            unsafe { std::ffi::CStr::from_ptr(snap_raw) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { cn_json_free(snap_raw) };
        assert_eq!(snap_val["schema_version"], 2);
        assert_eq!(snap_val["origin"], "live_runtime");
        assert_eq!(snap_val["takeover"]["proxy_listening"], true);
        assert_eq!(snap_val["takeover"]["tun_active"], false);
        assert_eq!(snap_val["traffic"]["bytes_uploaded"], 7);
        assert_eq!(snap_val["groups"]["Main"]["now"], "DIRECT");

        let trace_host = b"sub.example.org";
        let trace_raw =
            unsafe { cn_runtime_trace_json(handle, trace_host.as_ptr(), trace_host.len(), 443) };
        assert!(!trace_raw.is_null());
        let trace_val: serde_json::Value = serde_json::from_str(
            unsafe { std::ffi::CStr::from_ptr(trace_raw) }
                .to_str()
                .unwrap(),
        )
        .unwrap();
        unsafe { cn_json_free(trace_raw) };
        assert_eq!(trace_val["schema_version"], 2);
        assert_eq!(trace_val["origin"], "live_runtime");
        assert_eq!(trace_val["rule_step"]["rule_index"], 0);
        assert_eq!(trace_val["final_action"], "reject");
        // Close handle before removing mmap file (required on Windows!)
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        assert!(handle.is_null());
        assert_eq!(unsafe { cn_runtime_close(&mut handle) }, 0);
        let _ = fs::remove_file(&cnrb_path);
    }
}
