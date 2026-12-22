//! Windows host platform hooks: AppUserModelID, process CPU time, and memory
//! budget (owned by `opus-m6a-windows`).
//!
//! The pure helpers are compiled on every platform so Linux unit tests cover them.
#![cfg_attr(not(windows), allow(dead_code))]

/// Longest AppUserModelID Windows accepts.
const MAX_AUMID_CHARS: usize = 128;

/// Sanitize a Zenith `app_id` into a valid Windows AppUserModelID (<= 128 chars,
/// no whitespace or NUL). A valid app ID comes back unchanged, so it equals the
/// `PKEY_AppUserModel_ID` that `zenith-pkg` writes into the Start Menu shortcut.
pub fn sanitize_app_user_model_id(app_id: &str) -> String {
    let cleaned: String = app_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_AUMID_CHARS)
        .collect();
    if cleaned.is_empty() {
        "dev.zenith.app".to_string()
    } else {
        cleaned
    }
}

/// Nanoseconds in a `FILETIME` duration (100 ns units split into two halves).
fn filetime_to_ns(low: u32, high: u32) -> u64 {
    ((u64::from(high) << 32) | u64::from(low)).saturating_mul(100)
}

/// Set the current process's explicit Windows AppUserModelID on startup so
/// taskbar grouping and icons match the Start Menu `.lnk` shortcut. Must run
/// before the first window is created. Failure only costs grouping, so it warns.
#[cfg(target_os = "windows")]
pub fn set_process_app_user_model_id(app_id: &str) {
    use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;

    let wide: Vec<u16> = sanitize_app_user_model_id(app_id)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    let hr = unsafe { SetCurrentProcessExplicitAppUserModelID(wide.as_ptr()) };
    if hr < 0 {
        eprintln!("zenith-host: warning: could not set the AppUserModelID (HRESULT {hr:#010x})");
    }
}

/// Whole-process CPU time (user + kernel) in nanoseconds on Windows. 0 if unavailable.
#[cfg(target_os = "windows")]
pub fn process_cpu_ns_windows() -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the pseudo-handle is always valid and all four out-pointers are live.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return 0;
    }
    filetime_to_ns(kernel.dwLowDateTime, kernel.dwHighDateTime)
        .saturating_add(filetime_to_ns(user.dwLowDateTime, user.dwHighDateTime))
}

/// Available physical memory in bytes on Windows (`GlobalMemoryStatusEx`).
#[cfg(target_os = "windows")]
pub fn read_memory_budget_windows() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status` is a live struct whose `dwLength` holds its size.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0).then_some(status.ullAvailPhys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_app_ids_are_unchanged() {
        assert_eq!(
            sanitize_app_user_model_id("io.example.my_app-1"),
            "io.example.my_app-1"
        );
        let longest = "a".repeat(128);
        assert_eq!(sanitize_app_user_model_id(&longest), longest);
    }

    #[test]
    fn invalid_app_ids_are_cleaned_capped_and_never_empty() {
        assert_eq!(sanitize_app_user_model_id("com. ex\0a\tmple\\é.app"), "com.example.app");
        assert_eq!(sanitize_app_user_model_id(&"b".repeat(500)).len(), 128);
        assert_eq!(sanitize_app_user_model_id(""), "dev.zenith.app");
        assert_eq!(sanitize_app_user_model_id(" \0日本"), "dev.zenith.app");
    }

    #[test]
    fn filetime_halves_combine_and_saturate() {
        assert_eq!(filetime_to_ns(0, 0), 0);
        assert_eq!(filetime_to_ns(1, 0), 100);
        // One second is 10,000,000 units of 100 ns.
        assert_eq!(filetime_to_ns(10_000_000, 0), 1_000_000_000);
        assert_eq!(filetime_to_ns(0, 1), (1u64 << 32) * 100);
        assert_eq!(filetime_to_ns(u32::MAX, u32::MAX), u64::MAX);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win32_queries_return_plausible_values() {
        set_process_app_user_model_id("com.example.test");
        assert!(read_memory_budget_windows().unwrap() > 0);
        let before = process_cpu_ns_windows();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(100) {
            std::hint::black_box(0);
        }
        assert!(process_cpu_ns_windows() > before);
    }
}
