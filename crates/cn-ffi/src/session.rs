use cn_ir::{clash::import_clash_yaml, wireguard::SplitPeerConfig};
use cn_mesh::session::Session;
use std::{
    io,
    net::Ipv4Addr,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice, str,
};
use tokio::{
    net::UdpSocket,
    runtime::{Builder, Runtime},
};

pub struct CNMeshSession {
    session: Session,
    runtime: Runtime,
    mtu: usize,
}

fn status(err: io::Error) -> u32 {
    match err.kind() {
        io::ErrorKind::WouldBlock => 3,
        io::ErrorKind::InvalidInput => 1,
        _ => 2,
    }
}

// The C header requires serialized access and exclusive ownership of each handle.
#[no_mangle]
pub unsafe extern "C" fn cn_session_open(
    profile: *const u8,
    len: usize,
    name: *const u8,
    name_len: usize,
) -> *mut CNMeshSession {
    unsafe { cn_session_open_with_route(profile, len, name, name_len, ptr::null_mut()) }
}

#[no_mangle]
pub unsafe extern "C" fn cn_session_open_with_route(
    profile: *const u8,
    len: usize,
    name: *const u8,
    name_len: usize,
    route: *mut super::CNSplitRoute,
) -> *mut CNMeshSession {
    if profile.is_null()
        || name.is_null()
        || !(1..=super::MAX_BYTES).contains(&len)
        || !(1..=super::MAX_BYTES).contains(&name_len)
    {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        let yaml = str::from_utf8(unsafe { slice::from_raw_parts(profile, len) }).ok()?;
        let name = str::from_utf8(unsafe { slice::from_raw_parts(name, name_len) }).ok()?;
        let profile = import_clash_yaml(yaml).ok()?;
        let cfg = SplitPeerConfig::try_from(profile.find_node(name)?).ok()?;
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .ok()?;
        let session = runtime
            .block_on(async {
                let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
                Session::start(&cfg, sock, 1).await
            })
            .ok()?;
        if !route.is_null() {
            unsafe { route.write(super::CNSplitRoute::from(&cfg)) };
        }
        Some(Box::into_raw(Box::new(CNMeshSession {
            session,
            runtime,
            mtu: usize::from(cfg.mtu),
        })))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn cn_session_send(
    handle: *mut CNMeshSession,
    packet: *const u8,
    len: usize,
) -> u32 {
    if handle.is_null() || packet.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        if !(1..=handle.mtu).contains(&len) {
            return 1;
        }
        handle
            .session
            .try_send(unsafe { slice::from_raw_parts(packet, len) })
            .map_or_else(status, |_| 0)
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_session_recv(
    handle: *mut CNMeshSession,
    packet: *mut u8,
    capacity: usize,
    len: *mut usize,
) -> u32 {
    if handle.is_null() || packet.is_null() || len.is_null() {
        return 1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &mut *handle };
        if capacity < handle.mtu {
            return 1;
        }
        match handle.session.try_recv() {
            Ok(data) if data.len() <= capacity => {
                unsafe {
                    ptr::copy_nonoverlapping(data.as_ptr(), packet, data.len());
                    len.write(data.len());
                }
                0
            }
            Ok(_) => 2,
            Err(e) => status(e),
        }
    }))
    .unwrap_or(2)
}

#[no_mangle]
pub unsafe extern "C" fn cn_session_stop(owner: *mut *mut CNMeshSession) -> u32 {
    if owner.is_null() {
        return 1;
    }
    let raw = unsafe { owner.replace(ptr::null_mut()) };
    if raw.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let CNMeshSession {
            session, runtime, ..
        } = *unsafe { Box::from_raw(raw) };
        runtime.block_on(session.stop()).map_or_else(status, |_| 0)
    }))
    .unwrap_or(2)
}
