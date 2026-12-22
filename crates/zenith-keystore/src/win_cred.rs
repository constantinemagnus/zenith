//! Windows Credential Manager backend for `zenith-keystore` (owned by `opus-m6a-windows`).
//!
//! The key is one `CRED_TYPE_GENERIC` credential of the current user, persisted
//! for this machine only (never roamed). Credential Manager encrypts it with the
//! user's DPAPI keys. Its calls never prompt, but they go to a system service and
//! take no timeout, so each one runs on its own thread with a deadline. There is no
//! "locked" state: a session without a credential set (service account, some CI and
//! SSH logons) fails with `ERROR_NO_SUCH_LOGON_SESSION`, which counts as unreachable
//! so that callers can fall back to the key file.

use crate::Attributes;
#[cfg(target_os = "windows")]
use crate::{Key, Lookup, SecretBackend, StoreError};

/// Credential Manager looks entries up by one string, so all attributes go into
/// it: `dev.zenith:data-dir=...;purpose=...`, sorted, with the separators escaped
/// so that different attributes never produce the same name.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn target_name_for_attrs(attrs: &Attributes) -> String {
    fn escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '%' => out.push_str("%25"),
                ';' => out.push_str("%3B"),
                '=' => out.push_str("%3D"),
                // A NUL would cut the name short.
                '\0' => out.push_str("%00"),
                c => out.push(c),
            }
        }
        out
    }
    let mut pairs: Vec<String> = attrs
        .iter()
        .map(|(k, v)| format!("{}={}", escape(k), escape(v)))
        .collect();
    pairs.sort_unstable();
    format!("dev.zenith:{}", pairs.join(";"))
}

#[cfg(target_os = "windows")]
pub(crate) struct WindowsCredManager;

/// Upper bound for one lookup or store.
#[cfg(target_os = "windows")]
const OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Run `op` on its own thread, which is abandoned if it takes too long: the calls
/// cannot be cancelled.
#[cfg(target_os = "windows")]
fn bounded<T: Send + 'static>(op: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};

    let (tx, rx) = sync_channel(1);
    std::thread::Builder::new()
        .name("zenith-credman".into())
        .spawn(move || {
            let _ = tx.send(op());
        })
        .map_err(|e| format!("cannot start Credential Manager thread: {e}"))?;
    rx.recv_timeout(OP_TIMEOUT).map_err(|e| match e {
        RecvTimeoutError::Timeout => format!(
            "no answer from Windows Credential Manager within {} ms",
            OP_TIMEOUT.as_millis()
        ),
        RecvTimeoutError::Disconnected => "the Credential Manager thread panicked".into(),
    })
}

#[cfg(target_os = "windows")]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A credential returned by `CredReadW`, freed on drop.
#[cfg(target_os = "windows")]
struct Credential(std::ptr::NonNull<windows_sys::Win32::Security::Credentials::CREDENTIALW>);

#[cfg(target_os = "windows")]
impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `CredReadW` and is freed exactly once.
        unsafe { windows_sys::Win32::Security::Credentials::CredFree(self.0.as_ptr().cast()) };
    }
}

#[cfg(target_os = "windows")]
impl SecretBackend for WindowsCredManager {
    fn lookup(&self, attrs: &Attributes) -> Lookup {
        let target = target_name_for_attrs(attrs);
        bounded(move || lookup(&target)).unwrap_or_else(Lookup::Unreachable)
    }

    fn store(&self, attrs: &Attributes, key: &Key) -> Result<(), StoreError> {
        let (target, key) = (target_name_for_attrs(attrs), *key);
        bounded(move || store(&target, key)).unwrap_or_else(|e| Err(StoreError::Unreachable(e)))
    }
}

#[cfg(target_os = "windows")]
fn lookup(target: &str) -> Lookup {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredReadW};

    let target = to_wide(target);
    let mut raw = std::ptr::null_mut();
    // SAFETY: `target` is NUL-terminated and `raw` is a live out-pointer.
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) } == 0 {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            Lookup::NotFound { collection_locked: false }
        } else {
            // Includes ERROR_NO_SUCH_LOGON_SESSION and access or RPC failures:
            // none of them says whether an entry exists.
            Lookup::Unreachable(format!("Windows Credential Manager: {e}"))
        };
    }
    let Some(cred) = std::ptr::NonNull::new(raw).map(Credential) else {
        return Lookup::Unreadable("CredReadW returned no credential".into());
    };
    // SAFETY: `cred` points to a credential that lives until it is dropped.
    let (blob, len) = unsafe {
        let c = cred.0.as_ref();
        (c.CredentialBlob, c.CredentialBlobSize as usize)
    };
    let mut key: Key = [0; crate::KEY_LEN];
    if blob.is_null() || len != key.len() {
        return Lookup::Corrupt(format!(
            "it holds {len} bytes instead of {}",
            crate::KEY_LEN
        ));
    }
    // SAFETY: `blob` points to `len` bytes, checked above to match `key`.
    unsafe { std::ptr::copy_nonoverlapping(blob, key.as_mut_ptr(), key.len()) };
    Lookup::Found(key)
}

#[cfg(target_os = "windows")]
fn store(target: &str, mut blob: Key) -> Result<(), StoreError> {
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredWriteW,
    };

    let mut target = to_wide(target);
    let mut user = to_wide("zenith");
    let mut comment = to_wide("Zenith cache HMAC key");
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: comment.as_mut_ptr(),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: every pointer in `cred` is null or refers to a live local buffer,
    // and the strings are NUL-terminated.
    if unsafe { CredWriteW(&cred, 0) } == 0 {
        let e = std::io::Error::last_os_error();
        return Err(StoreError::Unreachable(format!("Windows Credential Manager: {e}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> Attributes {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn target_name_is_sorted_and_stable() {
        let a = attrs(&[
            ("purpose", "cwasm-hmac"),
            ("data-dir", r"\\?\C:\Users\me\AppData\Local\zenith"),
            ("application", "dev.zenith"),
        ]);
        assert_eq!(
            target_name_for_attrs(&a),
            r"dev.zenith:application=dev.zenith;data-dir=\\?\C:\Users\me\AppData\Local\zenith;purpose=cwasm-hmac"
        );
    }

    #[test]
    fn different_attributes_never_share_a_target_name() {
        let one = attrs(&[("a", "1;b=2")]);
        let two = attrs(&[("a", "1"), ("b", "2")]);
        assert_ne!(target_name_for_attrs(&one), target_name_for_attrs(&two));
        assert_ne!(
            target_name_for_attrs(&attrs(&[("a", ";")])),
            target_name_for_attrs(&attrs(&[("a", "%3B")]))
        );
        assert!(!target_name_for_attrs(&attrs(&[("a", "x\0y")])).contains('\0'));
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "touches the real OS keyring; run explicitly with --ignored"]
    fn credential_round_trip() {
        use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredDeleteW};

        if std::env::var(crate::ENV_VAR).as_deref() == Ok("off") {
            return;
        }
        let a = attrs(&[("application", "dev.zenith.test"), ("pid", &std::process::id().to_string())]);
        assert!(matches!(
            WindowsCredManager.lookup(&a),
            Lookup::NotFound { collection_locked: false } | Lookup::Unreachable(_)
        ));
        if let Err(e) = WindowsCredManager.store(&a, &[7; crate::KEY_LEN]) {
            // No credential set in this logon session: must be the fallback case.
            assert!(matches!(e, StoreError::Unreachable(_)));
            return;
        }
        let found = WindowsCredManager.lookup(&a);
        let target = to_wide(&target_name_for_attrs(&a));
        // SAFETY: `target` is NUL-terminated.
        let deleted = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        assert!(matches!(found, Lookup::Found(k) if k == [7; crate::KEY_LEN]));
        assert_ne!(deleted, 0, "the test credential was left behind");
    }
}
