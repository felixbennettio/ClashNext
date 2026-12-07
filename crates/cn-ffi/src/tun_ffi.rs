use crate::{json_result, parse_profile_by_format, MAX_BYTES};
use cn_dataplane::{
    runtime::ProxyRuntime,
    tun::{QueueError, UserspaceTunEngine},
};
use cn_dns::configured::SharedDns;
use std::{
    collections::HashMap,
    ffi::c_char,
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
) -> u64 {
    if profile.is_null()
        || !(1..=MAX_BYTES).contains(&profile_len)
        || cnrb_path.is_null() != (cnrb_path_len == 0)
        || cnrb_path_len > MAX_BYTES
        || !(1280..=9000).contains(&mtu)
        || sniff > 1
    {
        return 0;
    }
    catch_unwind(|| {
        let profile =
            str::from_utf8(unsafe { slice::from_raw_parts(profile, profile_len) }).ok()?;
        let profile = parse_profile_by_format(0, profile)?;
        let runtime = if cnrb_path.is_null() {
            ProxyRuntime::from_profile(&profile).ok()?
        } else {
            let path = unsafe { slice::from_raw_parts(cnrb_path, cnrb_path_len) };
            let path = Path::new(str::from_utf8(path).ok()?);
            ProxyRuntime::from_profile_and_cnrb_mmap(&profile, path, true).ok()?
        };
        if profile.dns.enable {
            runtime.attach_dns(Some(SharedDns::from_config(&profile.dns).ok()?));
        }
        runtime.set_sniff_enabled(sniff == 1);
        let mut entries = sessions().lock().ok()?;
        if entries.by_handle.len() == MAX_SESSIONS {
            return None;
        }
        let handle = entries.last_handle.checked_add(1)?;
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
    })
    .ok()
    .flatten()
    .unwrap_or(0)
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
    use std::ptr;

    #[test]
    fn tun_queue_abi_leaves_outputs_unchanged_and_invalidates_closed_handles() {
        unsafe {
            let profile = b"dns:\n  nameserver: ['127.0.0.1:5353']\n  direct-nameserver: ['127.0.0.1:5353']\nrules: ['MATCH,REJECT']\n";
            let mut handle = cn_tun_open(profile.as_ptr(), profile.len(), ptr::null(), 0, 1500, 0);
            assert_ne!(handle, 0);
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
            assert!(cn_tun_snapshot_json(0).is_null());
            let snap_ptr = cn_tun_snapshot_json(handle);
            assert!(!snap_ptr.is_null());
            let snap_str = std::ffi::CStr::from_ptr(snap_ptr).to_str().unwrap();
            let snap_json: serde_json::Value = serde_json::from_str(snap_str).unwrap();
            crate::cn_json_free(snap_ptr);
            assert_eq!(snap_json["schema_version"], 2);
            assert_eq!(snap_json["origin"], "live_runtime");
            assert_eq!(snap_json["takeover"]["tun_active"], true);
            let stale = handle;
            assert_eq!(cn_tun_close(&mut handle), OK);
            assert_eq!(handle, 0);
            assert_eq!(cn_tun_close(&mut handle), OK);
            assert_eq!(cn_tun_memory_warning(stale), INVALID);
            assert!(cn_tun_snapshot_json(stale).is_null());
        }
    }
}
