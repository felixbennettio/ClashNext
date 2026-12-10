use crate::{
    json_result, parse_profile_by_format, CN_FORMAT_CLASH, CN_FORMAT_SINGBOX, CN_FORMAT_SURGE,
    CN_MODE_DIRECT, CN_MODE_GLOBAL, CN_MODE_RULE, MAX_BYTES,
};
use cn_dataplane::{
    runtime::ProxyRuntime,
    tun::{QueueError, UserspaceTunEngine},
};
use cn_dns::{
    configured::SharedDns,
    resolver::{tls_connector_from_roots, webpki_root_store, UpstreamEndpoint},
};
use cn_ir::model::{DnsConfig, IrProfile, RoutingMode};
use std::{
    collections::HashMap,
    ffi::{c_char, c_void},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
    sync::{Arc, Mutex, OnceLock, TryLockError},
};
use tokio::runtime::{Builder, Runtime};

const OK: i32 = 0;
const AGAIN: i32 = 1;
const INVALID: i32 = -1;
const FAILED: i32 = -2;
const MAX_SESSIONS: usize = 8;

pub type CNTunHandle = u64;
pub type CNSocketProtectFn = Option<unsafe extern "C" fn(ctx: *mut c_void, fd: i32) -> bool>;

struct TunSession {
    engine: UserspaceTunEngine,
    runtime: Arc<ProxyRuntime>,
    executor: Option<Runtime>,
}

impl Drop for TunSession {
    fn drop(&mut self) {
        if let Some(executor) = self.executor.take() {
            executor.shutdown_background();
        }
    }
}

#[derive(Default)]
struct Sessions {
    last_handle: u64,
    by_handle: HashMap<u64, Arc<TunSession>>,
}

fn sessions() -> &'static Mutex<Sessions> {
    static SESSIONS: OnceLock<Mutex<Sessions>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(Sessions::default()))
}

fn with_session(handle: u64, op: impl FnOnce(&UserspaceTunEngine) -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let session = match sessions().try_lock() {
            Ok(entries) => entries.by_handle.get(&handle).cloned(),
            Err(TryLockError::WouldBlock) => return AGAIN,
            Err(TryLockError::Poisoned(_)) => return FAILED,
        };
        match session {
            Some(session) => op(&session.engine),
            None => INVALID,
        }
    }))
    .unwrap_or(FAILED)
}

fn status(result: Result<(), QueueError>) -> i32 {
    match result {
        Ok(()) => OK,
        Err(QueueError::Again) => AGAIN,
        Err(QueueError::Invalid) => INVALID,
        Err(QueueError::Closed) => FAILED,
    }
}

fn parse_tun_profile(text: &str) -> Option<IrProfile> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        parse_profile_by_format(CN_FORMAT_SINGBOX, text)
            .or_else(|| parse_profile_by_format(CN_FORMAT_CLASH, text))
    } else if let Some(ir) = parse_profile_by_format(CN_FORMAT_CLASH, text) {
        Some(ir)
    } else if text.contains("[General]") || text.contains("[Proxy]") || text.contains("[Rule]") {
        parse_profile_by_format(CN_FORMAT_SURGE, text)
    } else {
        None
    }
}

fn first_valid_dns_upstream(raw: &[String], fallback: &str) -> String {
    if let Ok(tls) = tls_connector_from_roots(webpki_root_store()) {
        for entry in raw {
            let trimmed = entry.trim();
            if !trimmed.is_empty() && UpstreamEndpoint::parse(trimmed, &tls).is_ok() {
                return trimmed.to_owned();
            }
        }
    }
    fallback.to_owned()
}

fn build_tun_dns(cfg: &DnsConfig) -> Option<SharedDns> {
    if let Ok(dns) = SharedDns::from_config(cfg) {
        return Some(dns);
    }
    let mut sanitized = cfg.clone();
    sanitized.hosts.clear();
    let listen_ok = sanitized
        .listen
        .parse::<std::net::SocketAddr>()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false);
    if !listen_ok {
        sanitized.listen = "127.0.0.1:1053".to_owned();
    }
    sanitized.proxy_nameservers = vec![first_valid_dns_upstream(
        &cfg.proxy_nameservers,
        "https://1.1.1.1/dns-query",
    )];
    sanitized.direct_nameservers = vec![first_valid_dns_upstream(
        &cfg.direct_nameservers,
        "https://223.5.5.5/dns-query",
    )];
    if let Some(magic) = sanitized.magic_nameserver.as_deref() {
        let valid = tls_connector_from_roots(webpki_root_store())
            .ok()
            .is_some_and(|tls| UpstreamEndpoint::parse(magic.trim(), &tls).is_ok());
        if !valid {
            sanitized.magic_nameserver = None;
        }
    }
    SharedDns::from_config(&sanitized).ok()
}

/// # Safety
/// Non-null input pointers must reference the stated lengths for this call.
/// When `protect_fn` is non-null on Unix targets, `protect_fn(protect_ctx, fd)` must be
/// thread-safe (`Send + Sync`) for the lifetime of the opened TUN session.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_open_with_protect(
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
    mtu: u16,
    sniff: u8,
    protect_fn: CNSocketProtectFn,
    protect_ctx: *mut c_void,
) -> CNTunHandle {
    if profile.is_null()
        || !(1..=MAX_BYTES).contains(&profile_len)
        || cnrb_path.is_null() != (cnrb_path_len == 0)
        || cnrb_path_len > MAX_BYTES
        || !(1280..=9000).contains(&mtu)
        || sniff > 1
    {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let profile =
            str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) }).ok()?;
        let mut profile = parse_tun_profile(profile)?;
        // TUN mode terminates L3 packets in userspace and binds no proxy listener.
        profile.allow_lan = false;
        let runtime = if cnrb_path.is_null() {
            ProxyRuntime::from_profile(&profile).ok()?
        } else {
            let path = unsafe { slice::from_raw_parts(cnrb_path, cnrb_path_len) };
            let path_str = str::from_utf8(path).ok()?;
            if path_str.is_empty() {
                return None;
            }
            ProxyRuntime::from_profile_and_cnrb_mmap(&profile, Path::new(path_str), true).ok()?
        };
        if profile.dns.enable {
            if let Some(dns) = build_tun_dns(&profile.dns) {
                runtime.attach_dns(Some(dns));
            }
        }
        runtime.set_sniff_enabled(sniff == 1);
        #[cfg(unix)]
        if let Some(cb) = protect_fn {
            let ctx_addr = protect_ctx as usize;
            let protector: cn_dataplane::SocketProtector = Arc::new(move |raw_fd: u64| {
                let fd = i32::try_from(raw_fd).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket fd")
                })?;
                let ok = unsafe { cb(ctx_addr as *mut c_void, fd) };
                if ok {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "socket protect callback failed",
                    ))
                }
            });
            runtime.set_socket_protector(Some(protector));
        }
        #[cfg(not(unix))]
        let _ = (protect_fn, protect_ctx);

        let executor = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok()?;
        let engine = match UserspaceTunEngine::start(Arc::clone(&runtime), mtu, executor.handle()) {
            Ok(engine) => engine,
            Err(_) => {
                executor.shutdown_background();
                return None;
            }
        };
        let mut entries = sessions().lock().ok()?;
        if entries.by_handle.len() == MAX_SESSIONS {
            drop(engine);
            executor.shutdown_background();
            return None;
        }
        let Some(handle) = entries.last_handle.checked_add(1) else {
            drop(engine);
            executor.shutdown_background();
            return None;
        };
        entries.by_handle.insert(
            handle,
            Arc::new(TunSession {
                engine,
                runtime,
                executor: Some(executor),
            }),
        );
        entries.last_handle = handle;
        Some(handle)
    }))
    .ok()
    .flatten()
    .unwrap_or(0)
}

/// # Safety
/// Non-null input pointers must reference the stated lengths for this call.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_open(
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
    mtu: u16,
    sniff: u8,
) -> CNTunHandle {
    unsafe {
        cn_tun_open_with_protect(
            profile,
            profile_len,
            cnrb_path,
            cnrb_path_len,
            mtu,
            sniff,
            None,
            ptr::null_mut(),
        )
    }
}

/// # Safety
/// `packet` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_send_packet(handle: u64, packet: *const u8, len: usize) -> i32 {
    if packet.is_null() || !(20..=9000).contains(&len) {
        return INVALID;
    }
    with_session(handle, |engine| {
        let packet = unsafe { slice::from_raw_parts(packet, len) };
        status(engine.send_packet(packet))
    })
}

/// # Safety
/// The outputs must be writable and nonoverlapping. `out` must hold `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_recv_packet(
    handle: u64,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() || cap < 1280 {
        return INVALID;
    }
    with_session(handle, |engine| {
        let out = unsafe { slice::from_raw_parts_mut(out, cap.min(9000)) };
        match engine.recv_packet(out) {
            Ok(len) => {
                unsafe { out_len.write(len) };
                OK
            }
            Err(err) => status(Err(err)),
        }
    })
}

#[no_mangle]
pub extern "C" fn cn_tun_set_mode(handle: CNTunHandle, mode: u32) -> i32 {
    if handle == 0 {
        return INVALID;
    }
    let parsed = match mode {
        CN_MODE_RULE => RoutingMode::Rule,
        CN_MODE_GLOBAL => RoutingMode::Global,
        CN_MODE_DIRECT => RoutingMode::Direct,
        _ => return INVALID,
    };
    catch_unwind(AssertUnwindSafe(|| {
        let session = match sessions().lock() {
            Ok(entries) => entries.by_handle.get(&handle).cloned(),
            Err(_) => return FAILED,
        };
        match session {
            Some(session) => {
                session.runtime.set_routing_mode(parsed);
                OK
            }
            None => INVALID,
        }
    }))
    .unwrap_or(FAILED)
}

/// # Safety
/// `group_ptr` and `member_ptr` must be readable for their respective byte lengths.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_select_group(
    handle: CNTunHandle,
    group_ptr: *const u8,
    group_len: usize,
    member_ptr: *const u8,
    member_len: usize,
) -> i32 {
    if handle == 0
        || group_ptr.is_null()
        || member_ptr.is_null()
        || !(1..=MAX_BYTES).contains(&group_len)
        || !(1..=MAX_BYTES).contains(&member_len)
    {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(group) = str::from_utf8(unsafe { slice::from_raw_parts(group_ptr, group_len) })
        else {
            return INVALID;
        };
        let Ok(member) = str::from_utf8(unsafe { slice::from_raw_parts(member_ptr, member_len) })
        else {
            return INVALID;
        };
        let session = match sessions().lock() {
            Ok(entries) => entries.by_handle.get(&handle).cloned(),
            Err(_) => return FAILED,
        };
        let Some(session) = session else {
            return INVALID;
        };
        if session.runtime.select_group(group, member).is_ok() {
            OK
        } else {
            INVALID
        }
    }))
    .unwrap_or(FAILED)
}

/// # Safety
/// `target_ptr` must be readable for `target_len` bytes when non-null.
/// Pass `conn_id != 0` to trace an observed live connection, or `target_len > 0` (`1..=255`)
/// to trace a target against the live TUN runtime. Release non-null pointers with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_trace_json(
    handle: CNTunHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    conn_id: u64,
) -> *mut c_char {
    unsafe { cn_tun_trace_query_json(handle, target_ptr, target_len, port, 0, conn_id) }
}

/// # Safety
/// Same pointer and ownership requirements as `cn_tun_trace_json`.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_trace_query_json(
    handle: CNTunHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    udp: u8,
    conn_id: u64,
) -> *mut c_char {
    json_result(AssertUnwindSafe(|| {
        let session = sessions().lock().ok()?.by_handle.get(&handle).cloned()?;
        unsafe {
            crate::runtime_ffi::trace_query(
                &session.runtime,
                target_ptr,
                target_len,
                port,
                udp,
                conn_id,
            )
        }
    }))
}

#[no_mangle]
pub extern "C" fn cn_tun_memory_warning(handle: u64) -> i32 {
    with_session(handle, |engine| status(engine.on_memory_warning()))
}

/// # Safety
/// Returns an owned NUL-terminated Contract v2 snapshot JSON (`tun_active: true`)
/// for a live TUN handle, or NULL when `handle` is 0 or closed. Release with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_snapshot_json(handle: CNTunHandle) -> *mut c_char {
    if handle == 0 {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| {
        let session = sessions().lock().ok()?.by_handle.get(&handle).cloned()?;
        Some(session.runtime.snapshot_v2(true))
    }))
}

/// # Safety
/// `handle` must reference a writable, exclusively held handle slot.
#[no_mangle]
pub unsafe extern "C" fn cn_tun_close(handle: *mut u64) -> i32 {
    if handle.is_null() {
        return INVALID;
    }
    catch_unwind(|| {
        let id = unsafe { handle.read() };
        if id == 0 {
            return OK;
        }
        let entry = match sessions().lock() {
            Ok(mut entries) => entries.by_handle.remove(&id),
            Err(_) => return FAILED,
        };
        unsafe { handle.write(0) };
        if entry.is_some() {
            OK
        } else {
            INVALID
        }
    })
    .unwrap_or(FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    unsafe extern "C" fn record_protect(ctx: *mut c_void, fd: i32) -> bool {
        if ctx.is_null() || fd < 0 {
            return false;
        }
        let counter = unsafe { &*(ctx as *const AtomicUsize) };
        counter.fetch_add(1, Ordering::SeqCst);
        true
    }

    #[test]
    fn tun_queue_abi_leaves_outputs_unchanged_and_invalidates_closed_handles() {
        unsafe {
            let profile = b"proxies:\n  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Main, type: select, proxies: [s1, DIRECT]}\ndns:\n  nameserver: ['127.0.0.1:5353']\n  direct-nameserver: ['127.0.0.1:5353']\nrules:\n  - DOMAIN-SUFFIX,corp.example,Main\n  - MATCH,REJECT\n";
            let protect_calls = AtomicUsize::new(0);
            let mut handle = cn_tun_open_with_protect(
                profile.as_ptr(),
                profile.len(),
                ptr::null(),
                0,
                1500,
                1,
                Some(record_protect),
                (&protect_calls as *const AtomicUsize) as *mut c_void,
            );
            assert_ne!(handle, 0);

            #[cfg(unix)]
            {
                let session = sessions()
                    .lock()
                    .unwrap()
                    .by_handle
                    .get(&handle)
                    .cloned()
                    .unwrap();
                let protector = session.runtime.socket_protector().expect("protector wired");
                protector(3).unwrap();
                assert_eq!(protect_calls.load(Ordering::SeqCst), 1);
            }

            let mut data = [7; 1500];
            let mut len = 99;
            assert_eq!(
                cn_tun_recv_packet(handle, data.as_mut_ptr(), data.len(), &mut len),
                AGAIN
            );
            assert_eq!(cn_tun_send_packet(handle, data.as_ptr(), 19), INVALID);
            assert_eq!(len, 99);
            assert_eq!(data, [7; 1500]);
            assert_eq!(cn_tun_memory_warning(handle), OK);

            // Verify mode switching and group selection over TUN FFI.
            assert_eq!(cn_tun_set_mode(0, CN_MODE_RULE), INVALID);
            assert_eq!(cn_tun_set_mode(handle, 99), INVALID);
            assert_eq!(cn_tun_set_mode(handle, CN_MODE_GLOBAL), OK);
            assert_eq!(cn_tun_set_mode(handle, CN_MODE_RULE), OK);
            assert_eq!(
                cn_tun_select_group(handle, b"Main".as_ptr(), 4, b"DIRECT".as_ptr(), 6),
                OK
            );
            assert_eq!(
                cn_tun_select_group(handle, b"Missing".as_ptr(), 7, b"DIRECT".as_ptr(), 6),
                INVALID
            );

            // Verify live trace JSON over TUN FFI (both target and connection_not_found id).
            assert!(cn_tun_trace_json(0, b"a.org".as_ptr(), 5, 443, 0).is_null());
            let host = b"api.corp.example";
            let trace_ptr = cn_tun_trace_json(handle, host.as_ptr(), host.len(), 443, 0);
            assert!(!trace_ptr.is_null());
            let trace_json: serde_json::Value =
                serde_json::from_str(std::ffi::CStr::from_ptr(trace_ptr).to_str().unwrap())
                    .unwrap();
            crate::cn_json_free(trace_ptr);
            assert_eq!(trace_json["schema_version"], 2);
            assert_eq!(trace_json["origin"], "live_runtime");
            assert_eq!(trace_json["final_action"], "direct");

            let missing_conn_ptr = cn_tun_trace_json(handle, ptr::null(), 0, 0, 999_999);
            assert!(!missing_conn_ptr.is_null());
            let missing_conn_json: serde_json::Value =
                serde_json::from_str(std::ffi::CStr::from_ptr(missing_conn_ptr).to_str().unwrap())
                    .unwrap();
            crate::cn_json_free(missing_conn_ptr);
            assert_eq!(missing_conn_json["status"], "error");
            assert_eq!(
                missing_conn_json["error"]["category"],
                "connection_not_found"
            );

            assert!(cn_tun_snapshot_json(0).is_null());
            let snap_ptr = cn_tun_snapshot_json(handle);
            assert!(!snap_ptr.is_null());
            let snap_str = std::ffi::CStr::from_ptr(snap_ptr).to_str().unwrap();
            let snap_json: serde_json::Value = serde_json::from_str(snap_str).unwrap();
            crate::cn_json_free(snap_ptr);
            assert_eq!(snap_json["schema_version"], 2);
            assert_eq!(snap_json["origin"], "live_runtime");
            assert_eq!(snap_json["takeover"]["tun_active"], true);
            assert_eq!(snap_json["groups"]["Main"]["now"], "DIRECT");

            let stale = handle;
            assert_eq!(cn_tun_close(&mut handle), OK);
            assert_eq!(handle, 0);
            assert_eq!(cn_tun_close(&mut handle), OK);
            assert_eq!(cn_tun_memory_warning(stale), INVALID);
            assert_eq!(cn_tun_set_mode(stale, CN_MODE_RULE), INVALID);
            assert!(cn_tun_snapshot_json(stale).is_null());
        }
    }

    #[test]
    fn tun_open_accepts_default_dns_multiple_nameservers_and_allow_lan() {
        unsafe {
            let profiles: &[&[u8]] = &[
                // Profile omitting `dns:` (uses DnsConfig::default() with 2 nameservers)
                b"allow-lan: true\nproxies:\n  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - MATCH,s1\n",
                // Profile with multiple DNS nameservers and non-loopback dns.listen
                b"proxies:\n  - {name: s1, type: socks5, server: 127.0.0.1, port: 1080}\ndns:\n  enable: true\n  listen: '0.0.0.0:1053'\n  nameserver: ['https://dns.google/dns-query', '1.1.1.1:53']\n  direct-nameserver: ['https://doh.pub/dns-query', '223.5.5.5:53']\nrules:\n  - MATCH,s1\n",
            ];
            for profile in profiles {
                let mut handle = cn_tun_open(
                    profile.as_ptr(),
                    profile.len(),
                    ptr::null(),
                    0,
                    1500,
                    1,
                );
                assert_ne!(handle, 0, "expected TUN session to open for real-world profile");
                let snap_ptr = cn_tun_snapshot_json(handle);
                assert!(!snap_ptr.is_null());
                let snap: serde_json::Value =
                    serde_json::from_str(std::ffi::CStr::from_ptr(snap_ptr).to_str().unwrap())
                        .unwrap();
                crate::cn_json_free(snap_ptr);
                assert_eq!(snap["takeover"]["tun_active"], true);
                assert_eq!(snap["takeover"]["dns_enabled"], true);
                assert_eq!(cn_tun_close(&mut handle), OK);
            }
        }
    }
}
