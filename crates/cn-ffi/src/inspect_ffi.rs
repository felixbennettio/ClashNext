use super::{CN_FORMAT_CLASH, CN_FORMAT_SINGBOX, CN_FORMAT_SURGE, MAX_BYTES};
use cn_rules::{Decision, Query, RuleTable};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CString},
    path::Path,
    ptr, slice, str,
};

const DEFAULT_DIFF_SAMPLE_TARGETS: &[&str] = &[
    "api.anthropic.com",
    "github.com",
    "www.apple.com",
    "1.1.1.1",
    "192.168.1.1",
];

pub(crate) fn json_result(
    f: impl FnOnce() -> Option<Value> + std::panic::UnwindSafe,
) -> *mut c_char {
    std::panic::catch_unwind(|| CString::new(f()?.to_string()).ok().map(CString::into_raw))
        .ok()
        .flatten()
        .unwrap_or(ptr::null_mut())
}

fn format_slug(format: u32) -> &'static str {
    match format {
        CN_FORMAT_CLASH => "clash",
        CN_FORMAT_SURGE => "surge",
        CN_FORMAT_SINGBOX => "singbox",
        _ => "",
    }
}

fn query(host: &str) -> Query<'_> {
    let destination = host.parse().ok();
    Query {
        domain: destination.is_none().then_some(host),
        destination,
        ..Query::default()
    }
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_inspect_json(
    format: u32,
    profile: *const u8,
    len: usize,
    host: *const u8,
    host_len: usize,
) -> *mut c_char {
    json_result(|| {
        if (profile.is_null() && len != 0) || (host.is_null() && host_len != 0) {
            return None;
        }
        if len > MAX_BYTES {
            return Some(
                json!({"schema_version":1,"origin":"offline_profile","status":"error",
                "profile_id":null,"counts":null,"decision":null,"error":{"category":"input_too_large"}}),
            );
        }
        let bytes = if len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(profile, len) }
        };
        let format = format_slug(format);
        let q = (!host.is_null()).then(|| {
            // An explicitly empty, oversized or undecodable destination is an invalid query.
            // Pass the empty domain so inspect applies the same validation and error precedence.
            let host = if host_len > 255 {
                ""
            } else {
                str::from_utf8(unsafe { slice::from_raw_parts(host, host_len) }).unwrap_or("")
            };
            query(host)
        });
        Some(cn_client::inspect(format, bytes, q.as_ref()))
    })
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
/// Release each non-null returned pointer with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_trace_json(
    format: u32,
    profile: *const u8,
    len: usize,
    destination: *const u8,
    destination_len: usize,
    port: u16,
    is_udp: i32,
) -> *mut c_char {
    json_result(|| {
        if (profile.is_null() && len != 0) || destination.is_null() || !matches!(is_udp, 0 | 1) {
            return None;
        }
        if len > MAX_BYTES {
            return Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "profile_id": null,
                "input": null,
                "mode": null,
                "dns_step": null,
                "rule_step": null,
                "group_hops": [],
                "outbound_chain": [],
                "final_action": null,
                "error": { "category": "input_too_large" }
            }));
        }
        let bytes = if len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(profile, len) }
        };
        let host = if destination_len == 0 || destination_len > 255 {
            ""
        } else {
            str::from_utf8(unsafe { slice::from_raw_parts(destination, destination_len) })
                .unwrap_or("")
        };
        let q = Query {
            dst_port: (port != 0).then_some(port),
            network: Some(if is_udp == 1 { "udp" } else { "tcp" }),
            ..query(host)
        };
        Some(cn_client::trace_offline(format_slug(format), bytes, &q))
    })
}

/// # Safety
/// Within the documented bounds, non-null pointers must be readable for their lengths.
/// Release each non-null returned pointer with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_profile_diff_json(
    old_format: u32,
    old_ptr: *const u8,
    old_len: usize,
    new_format: u32,
    new_ptr: *const u8,
    new_len: usize,
) -> *mut c_char {
    json_result(|| {
        if (old_ptr.is_null() && old_len != 0) || (new_ptr.is_null() && new_len != 0) {
            return None;
        }
        if old_len > MAX_BYTES || new_len > MAX_BYTES {
            return Some(json!({
                "schema_version": cn_client::RUNTIME_CONTRACT_SCHEMA_VERSION,
                "origin": "offline_profile",
                "status": "error",
                "old_profile_id": null,
                "new_profile_id": null,
                "old_mode": null,
                "new_mode": null,
                "mode_changed": false,
                "nodes": null,
                "groups": null,
                "rules": null,
                "evaluated_targets": 0,
                "target_changes": [],
                "error": { "category": "input_too_large" }
            }));
        }
        let old_bytes = if old_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(old_ptr, old_len) }
        };
        let new_bytes = if new_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(new_ptr, new_len) }
        };
        let sample_targets: Vec<String> = DEFAULT_DIFF_SAMPLE_TARGETS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        Some(cn_client::diff_profiles(
            format_slug(old_format),
            old_bytes,
            format_slug(new_format),
            new_bytes,
            &sample_targets,
        ))
    })
}

/// # Safety
/// Both buffers must be readable for their in-bounds lengths. The file must remain
/// unchanged during this call, including while it is memory-mapped.
#[no_mangle]
pub unsafe extern "C" fn cn_cnrb_query_json(
    path: *const u8,
    path_len: usize,
    host: *const u8,
    host_len: usize,
    dst_port: u16,
    is_udp: i32,
) -> *mut c_char {
    json_result(|| {
        if path.is_null()
            || host.is_null()
            || !(1..=MAX_BYTES).contains(&path_len)
            || !(1..=255).contains(&host_len)
            || !matches!(is_udp, 0 | 1)
        {
            return None;
        }
        let path = str::from_utf8(unsafe { slice::from_raw_parts(path, path_len) }).ok()?;
        let host = str::from_utf8(unsafe { slice::from_raw_parts(host, host_len) }).ok()?;
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let q = Query {
            dst_port: (dst_port != 0).then_some(dst_port),
            network: Some(if is_udp == 1 { "udp" } else { "tcp" }),
            ..query(host)
        };
        let table = RuleTable::mmap_cnrb(Path::new(path), true).ok()?;
        Some(match table.evaluate(&q) {
            Decision::Matched {
                index,
                kind,
                target,
            } => json!({"status":"matched","rule_index":index,"kind":kind,"target":target}),
            Decision::NeedsAddress { index } => {
                json!({"status":"needs_address","rule_index":index})
            }
            Decision::NoMatch => json!({"status":"no_match"}),
        })
    })
}

/// # Safety
/// A non-null pointer must be the original, unmodified allocation returned by
/// one of the JSON ABI functions, and may only be released once.
#[no_mangle]
pub unsafe extern "C" fn cn_json_free(json: *mut c_char) {
    if !json.is_null() {
        drop(unsafe { CString::from_raw(json) });
    }
}
