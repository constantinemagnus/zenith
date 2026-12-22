//! Darwin counterparts of `/proc/self/fd` and `/proc/meminfo`.

#[cfg(any(target_os = "macos", all(test, unix)))]
use std::path::PathBuf;

/// The path in a buffer filled by `fcntl(F_GETPATH)`: NUL-terminated and absolute.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn parse_f_getpath_buf(buf: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CStr::from_bytes_until_nul(buf).ok()?.to_bytes();
    path.starts_with(b"/")
        .then(|| PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

/// Memory that can be handed out without swapping. Darwin's free count already
/// includes speculative pages; inactive pages are reclaimed on demand.
#[cfg(any(target_os = "macos", test))]
fn available_bytes(free_pages: u32, inactive_pages: u32, page_size: u64) -> u64 {
    (u64::from(free_pages) + u64::from(inactive_pages)).saturating_mul(page_size)
}

/// Resolve the live path of an open file descriptor.
#[cfg(target_os = "macos")]
pub(crate) fn fd_path_macos(file: &std::fs::File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;

    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: the descriptor is open for the call and `F_GETPATH` writes at most
    // `PATH_MAX` bytes (terminator included) to `buf`.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc == -1 {
        return None;
    }
    parse_f_getpath_buf(&buf)
}

/// Available physical memory in bytes, the counterpart of Linux's `MemAvailable`.
#[cfg(target_os = "macos")]
pub(crate) fn read_memory_budget_macos() -> Option<u64> {
    use std::sync::OnceLock;

    // Every `mach_host_self` call adds a reference to the port, so ask only once.
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    // `libc` deprecates its Mach bindings in favor of the `mach2` crate, which is
    // not worth a dependency for one call.
    #[allow(deprecated)]
    // SAFETY: takes no arguments and has no preconditions.
    let host = *HOST.get_or_init(|| unsafe { libc::mach_host_self() });

    // SAFETY: a struct of integers, for which all-zero bytes are valid.
    let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `count` is the size of `stats` in `integer_t` units, and the kernel
    // writes no more than that.
    let rc = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&raw mut stats).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if rc != libc::KERN_SUCCESS {
        return None;
    }
    // SAFETY: no preconditions.
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    Some(available_bytes(stats.free_count, stats.inactive_count, page_size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn f_getpath_buffer_parsing() {
        use std::os::unix::ffi::OsStrExt;

        let mut buf = [0u8; 1024];
        assert_eq!(parse_f_getpath_buf(&buf), None);
        buf[..10].copy_from_slice(b"/Users/a b");
        assert_eq!(parse_f_getpath_buf(&buf), Some(PathBuf::from("/Users/a b")));
        // Bytes after the terminator are leftovers.
        buf[11..14].copy_from_slice(b"xyz");
        assert_eq!(parse_f_getpath_buf(&buf), Some(PathBuf::from("/Users/a b")));

        let non_utf8 = parse_f_getpath_buf(b"/tmp/\xff\0").unwrap();
        assert_eq!(non_utf8.as_os_str().as_bytes(), b"/tmp/\xff");

        assert_eq!(parse_f_getpath_buf(b""), None);
        assert_eq!(parse_f_getpath_buf(b"/not/terminated"), None);
        assert_eq!(parse_f_getpath_buf(b"relative\0"), None);
    }

    #[test]
    fn available_memory_does_not_overflow() {
        assert_eq!(available_bytes(2, 3, 16384), 5 * 16384);
        assert_eq!(available_bytes(u32::MAX, u32::MAX, 16384), 2 * u64::from(u32::MAX) * 16384);
        assert_eq!(available_bytes(u32::MAX, 1, u64::MAX), u64::MAX);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_calls_return_plausible_values() {
        let path = std::env::temp_dir().join(format!("zenith-getpath-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        assert_eq!(fd_path_macos(&file), std::fs::canonicalize(&path).ok());
        std::fs::remove_file(&path).unwrap();
        assert!(read_memory_budget_macos().is_some_and(|b| b > 1 << 20));
    }
}
