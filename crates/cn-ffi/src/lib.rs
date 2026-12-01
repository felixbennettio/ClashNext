use cn_ir::clash::import_clash_yaml;

const MAX_BYTES: usize = 8 * 1024 * 1024;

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
        let profile = import_clash_yaml(input).ok()?;
        let count = profile
            .nodes
            .iter()
            .filter(|n| !matches!(n.name.as_str(), "DIRECT" | "REJECT"))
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
    }
}
