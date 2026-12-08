use crate::{
    json_result, parse_profile_by_format, CN_MODE_DIRECT, CN_MODE_GLOBAL, CN_MODE_RULE, MAX_BYTES,
};
use cn_dataplane::{runtime::ProxyRuntime, udp::exchange_runtime, Limits, MixedServer};
use cn_dns::configured::SharedDns;
use cn_ir::model::RoutingMode;
use std::{
    ffi::c_char,
    net::{Ipv4Addr, SocketAddr},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
    sync::Arc,
    time::Duration,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::oneshot,
    task::JoinHandle,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CNRuntimeStats {
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub active_connections: u32,
    pub rule_count: u32,
}

pub struct CNRuntimeHandle {
    pub(crate) proxy_runtime: Arc<ProxyRuntime>,
    tokio_rt: Runtime,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<std::io::Result<()>>>,
}

unsafe fn opt_utf8_path<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a Path>, ()> {
    if ptr.is_null() || len == 0 {
        if ptr.is_null() && len == 0 {
            return Ok(None);
        }
        return Err(());
    }
    if len > MAX_BYTES {
        return Err(());
    }
    let s = str::from_utf8(unsafe { slice::from_raw_parts(ptr, len) }).map_err(|_| ())?;
    if s.is_empty() {
        return Err(());
    }
    Ok(Some(Path::new(s)))
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_open(
    format: u32,
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
    enable_dns: std::ffi::c_int,
    listen_port: u16,
    bound_port: *mut u16,
) -> *mut CNRuntimeHandle {
    if profile.is_null() || !(1..=MAX_BYTES).contains(&profile_len) {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let text = str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) }).ok()?;
        let cnrb_opt = unsafe { opt_utf8_path(cnrb_path, cnrb_path_len) }.ok()?;
        let ir = parse_profile_by_format(format, text)?;

        let proxy_runtime = match cnrb_opt {
            Some(path) => ProxyRuntime::from_profile_and_cnrb_mmap(&ir, path, true).ok()?,
            None => ProxyRuntime::from_profile(&ir).ok()?,
        };

        if enable_dns != 0 {
            let dns = SharedDns::from_config(&ir.dns).ok()?;
            proxy_runtime.attach_dns(Some(dns));
        }

        let tokio_rt = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok()?;

        let (shutdown_tx, server_task, actual_port) = if !bound_port.is_null() {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port));
            let rt_clone = Arc::clone(&proxy_runtime);
            let (tx, rx) = oneshot::channel::<()>();
            let (port, task) = tokio_rt
                .block_on(async move {
                    let server =
                        MixedServer::bind_runtime(addr, rt_clone, Limits::default()).await?;
                    let actual = server.local_addr()?.port();
                    let handle = tokio::spawn(server.serve(async move {
                        let _ = rx.await;
                    }));
                    Ok::<_, std::io::Error>((actual, handle))
                })
                .ok()?;
            (Some(tx), Some(task), Some(port))
        } else {
            (None, None, None)
        };

        if let Some(port) = actual_port {
            unsafe { bound_port.write(port) };
        }

        Some(Box::into_raw(Box::new(CNRuntimeHandle {
            proxy_runtime,
            tokio_rt,
            shutdown_tx,
            server_task,
        })))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_select_group(
    handle: *const CNRuntimeHandle,
    group: *const u8,
    group_len: usize,
    member: *const u8,
    member_len: usize,
) -> u32 {
    if handle.is_null()
        || group.is_null()
        || member.is_null()
        || !(1..=MAX_BYTES).contains(&group_len)
        || !(1..=MAX_BYTES).contains(&member_len)
    {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let Ok(g) = str::from_utf8(unsafe { slice::from_raw_parts(group, group_len) }) else {
            return 1;
        };
        let Ok(m) = str::from_utf8(unsafe { slice::from_raw_parts(member, member_len) }) else {
            return 1;
        };
        if h.proxy_runtime.select_group(g, m).is_ok() {
            0
        } else {
            2
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_reload(
    handle: *const CNRuntimeHandle,
    format: u32,
    profile: *const u8,
    profile_len: usize,
    cnrb_path: *const u8,
    cnrb_path_len: usize,
) -> u32 {
    if handle.is_null() || profile.is_null() || !(1..=MAX_BYTES).contains(&profile_len) {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let Ok(text) = str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) })
        else {
            return 1;
        };
        let Ok(cnrb_opt) = (unsafe { opt_utf8_path(cnrb_path, cnrb_path_len) }) else {
            return 1;
        };
        let Some(ir) = parse_profile_by_format(format, text) else {
            return 2;
        };
        let res = match cnrb_opt {
            Some(path) => h
                .proxy_runtime
                .reload_profile_and_cnrb_mmap(&ir, path, true),
            None => h.proxy_runtime.reload_profile(&ir),
        };
        if res.is_ok() {
            0
        } else {
            2
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_stats(
    handle: *const CNRuntimeHandle,
    out: *mut CNRuntimeStats,
) -> u32 {
    if handle.is_null() || out.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let snap = h.proxy_runtime.snapshot();
        let rules = h.proxy_runtime.rules();
        let stats = CNRuntimeStats {
            total_connections: snap.total_connections,
            rejected_connections: snap.rejected_connections,
            bytes_uploaded: snap.bytes_uploaded,
            bytes_downloaded: snap.bytes_downloaded,
            active_connections: u32::try_from(snap.active_connections).unwrap_or(u32::MAX),
            rule_count: rules.header().rule_count,
        };
        unsafe { out.write(stats) };
        0
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_get_mode(
    handle: *const CNRuntimeHandle,
    out_mode: *mut u32,
) -> u32 {
    if handle.is_null() || out_mode.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let raw = match h.proxy_runtime.routing_mode() {
            RoutingMode::Rule => CN_MODE_RULE,
            RoutingMode::Global => CN_MODE_GLOBAL,
            RoutingMode::Direct => CN_MODE_DIRECT,
        };
        unsafe { out_mode.write(raw) };
        0
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_set_mode(handle: *const CNRuntimeHandle, mode: u32) -> u32 {
    if handle.is_null() {
        return 1;
    }
    let parsed = match mode {
        CN_MODE_RULE => RoutingMode::Rule,
        CN_MODE_GLOBAL => RoutingMode::Global,
        CN_MODE_DIRECT => RoutingMode::Direct,
        _ => return 1,
    };
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        h.proxy_runtime.set_routing_mode(parsed);
        0
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_memory_warning(
    handle: *const CNRuntimeHandle,
    evicted_entries: *mut usize,
) -> u32 {
    if handle.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let evicted = h.proxy_runtime.on_memory_warning();
        if !evicted_entries.is_null() {
            unsafe { evicted_entries.write(evicted) };
        }
        0
    }))
    .unwrap_or(2)
}

/// # Safety
/// `handle` must be null or a valid live pointer returned by `cn_runtime_open`.
/// Release non-null returned strings with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_snapshot_json(handle: *const CNRuntimeHandle) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        Some(h.proxy_runtime.snapshot_v2(false))
    }))
}

/// # Safety
/// `handle` must be null or a valid live `CNRuntimeHandle`, and `target_ptr` must be
/// readable for `target_len` bytes when non-null. Release non-null results with `cn_json_free`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_trace_json(
    handle: *const CNRuntimeHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
) -> *mut c_char {
    unsafe { cn_runtime_trace_query_json(handle, target_ptr, target_len, port, 0, 0) }
}

/// # Safety
/// Same pointer and ownership requirements as `cn_runtime_trace_json`.
#[no_mangle]
pub unsafe extern "C" fn cn_runtime_trace_query_json(
    handle: *const CNRuntimeHandle,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    udp: u8,
    conn_id: u64,
) -> *mut c_char {
    if handle.is_null() {
        return ptr::null_mut();
    }
    json_result(AssertUnwindSafe(|| unsafe {
        trace_query(
            &(*handle).proxy_runtime,
            target_ptr,
            target_len,
            port,
            udp,
            conn_id,
        )
    }))
}

pub(crate) unsafe fn trace_query(
    runtime: &ProxyRuntime,
    target_ptr: *const u8,
    target_len: usize,
    port: u16,
    udp: u8,
    conn_id: u64,
) -> Option<serde_json::Value> {
    if udp > 1 || target_len > 255 || (target_ptr.is_null() && target_len != 0) {
        return None;
    }
    let target = if target_len == 0 {
        if conn_id == 0 {
            return None;
        }
        ""
    } else {
        str::from_utf8(unsafe { slice::from_raw_parts(target_ptr, target_len) }).ok()?
    };
    if target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(runtime.trace_live(
        target,
        None,
        (port != 0).then_some(port),
        Some(if udp == 1 { "udp" } else { "tcp" }),
        None,
        (conn_id != 0).then_some(conn_id),
    ))
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_exchange_ipv4_udp(
    handle: *const CNRuntimeHandle,
    frame: *const u8,
    frame_len: usize,
    mtu: u16,
    timeout_ms: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> u32 {
    if handle.is_null()
        || frame.is_null()
        || out_buf.is_null()
        || out_len.is_null()
        || frame_len == 0
        || frame_len > usize::from(u16::MAX)
        || timeout_ms == 0
    {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = unsafe { &*handle };
        let packet = unsafe { slice::from_raw_parts(frame, frame_len) };
        let deadline = Duration::from_millis(u64::from(timeout_ms));
        match h
            .tokio_rt
            .block_on(exchange_runtime(packet, &h.proxy_runtime, mtu, deadline))
        {
            Ok(reply) if reply.len() <= out_cap => {
                unsafe {
                    ptr::copy_nonoverlapping(reply.as_ptr(), out_buf, reply.len());
                    out_len.write(reply.len());
                }
                0
            }
            Ok(_) => 1,
            Err(_) => 2,
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_runtime_close(owner: *mut *mut CNRuntimeHandle) -> u32 {
    if owner.is_null() {
        return 1;
    }
    let raw = unsafe { owner.replace(ptr::null_mut()) };
    if raw.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let CNRuntimeHandle {
            proxy_runtime,
            tokio_rt,
            shutdown_tx,
            server_task,
        } = *unsafe { Box::from_raw(raw) };
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(task) = server_task {
            let _ = tokio_rt.block_on(task);
        }
        drop(proxy_runtime);
        drop(tokio_rt);
        0
    }))
    .unwrap_or(2)
}
