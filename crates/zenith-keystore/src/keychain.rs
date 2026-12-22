//! macOS login keychain backend (file-based keychain, `SecKeychain*` API).
//!
//! The modern data protection keychain needs an entitlement backed by a provisioning
//! profile, which command line tools cannot have.
//!
//! Three binaries share the entry: `zenith-compile` writes it, `zenith` and
//! `zenith-host` read it. `securityd` guards an item twice:
//! * Its ACL. By default only the creating binary may read, so the item is created
//!   with an "any application" ACL, like `security add-generic-password -A`.
//! * Its partition list, checked regardless of the ACL. The creator's partition is
//!   `teamid:<team>` if it is signed with an Apple-issued certificate, but specific to
//!   that one binary (`cdhash:`) or `unsigned:` otherwise.
//!
//! So an entry written by an ad-hoc signed `zenith-compile` would lock `zenith-host`
//! out, and an existing but unreadable entry is a hard error. `MacOsKeychain::store`
//! therefore refuses unless this process has a team partition, and the caller falls
//! back to the key file.

use crate::Attributes;

/// The item's account name: all attributes, in an order that does not depend on the
/// map, escaped so that different attributes never give the same name.
pub(crate) fn keychain_account_key(attrs: &Attributes) -> String {
    let escape = |s: &str| s.replace('%', "%25").replace(';', "%3B").replace('=', "%3D");
    let mut pairs: Vec<String> = attrs
        .iter()
        .map(|(k, v)| format!("{}={}", escape(k), escape(v)))
        .collect();
    pairs.sort();
    pairs.join(";")
}

#[cfg(target_os = "macos")]
pub(crate) use backend::MacOsKeychain;

#[cfg(target_os = "macos")]
mod backend {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use core_foundation::array::{CFArray, CFArrayRef};
    use core_foundation::base::{CFType, CFTypeRef, OSStatus, TCFType};
    use core_foundation::string::{CFString, CFStringRef};

    use super::keychain_account_key;
    use crate::{Attributes, KEY_LEN, Key, Lookup, SecretBackend, StoreError};

    const SERVICE: &str = "dev.zenith";
    const LABEL: &str = "Zenith .cwasm cache key";

    /// Upper bound for one whole lookup or store.
    const OP_TIMEOUT: Duration = Duration::from_secs(2);

    const ERR_AUTH_FAILED: OSStatus = -25293;
    const ERR_DUPLICATE_ITEM: OSStatus = -25299;
    const ERR_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_NO_DEFAULT_KEYCHAIN: OSStatus = -25307;
    const ERR_INTERACTION_NOT_ALLOWED: OSStatus = -25308;

    const UNLOCK_STATE_STATUS: u32 = 1;
    const GENERIC_PASSWORD_ITEM_CLASS: u32 = u32::from_be_bytes(*b"genp");
    const LABEL_ITEM_ATTR: u32 = u32::from_be_bytes(*b"labl");
    const ACCOUNT_ITEM_ATTR: u32 = u32::from_be_bytes(*b"acct");
    const SERVICE_ITEM_ATTR: u32 = u32::from_be_bytes(*b"svce");

    /// The certificate kinds for which `securityd` assigns a `teamid:` partition
    /// (`partitionIdForProcess` in Apple's `clientid.cpp`): Mac App Store, Developer ID,
    /// Mac Development and Mac Distribution.
    const TEAM_SIGNED: &str = "anchor apple generic and (\
        certificate leaf[field.1.2.840.113635.100.6.1.9] or \
        (certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]) or \
        (certificate 1[field.1.2.840.113635.100.6.2.1] and certificate leaf[field.1.2.840.113635.100.6.1.12]) or \
        (certificate 1[field.1.2.840.113635.100.6.2.1] and certificate leaf[field.1.2.840.113635.100.6.1.7]))";

    #[repr(C)]
    struct SecKeychainAttribute {
        tag: u32,
        length: u32,
        data: *mut c_void,
    }

    #[repr(C)]
    struct SecKeychainAttributeList {
        count: u32,
        attr: *mut SecKeychainAttribute,
    }

    // All `Sec*Ref` types are CF objects, declared here as plain `CFTypeRef`.
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;
        fn SecKeychainGetStatus(keychain: CFTypeRef, status: *mut u32) -> OSStatus;
        fn SecKeychainFindGenericPassword(
            keychain_or_array: CFTypeRef,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            password_len: *mut u32,
            password: *mut *mut c_void,
            item: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecKeychainItemCopyContent(
            item: CFTypeRef,
            item_class: *mut u32,
            attrs: *mut SecKeychainAttributeList,
            len: *mut u32,
            data: *mut *mut c_void,
        ) -> OSStatus;
        fn SecKeychainItemFreeContent(
            attrs: *mut SecKeychainAttributeList,
            data: *mut c_void,
        ) -> OSStatus;
        fn SecKeychainItemCopyKeychain(item: CFTypeRef, keychain: *mut CFTypeRef) -> OSStatus;
        fn SecKeychainItemCreateFromContent(
            item_class: u32,
            attrs: *mut SecKeychainAttributeList,
            len: u32,
            data: *const c_void,
            keychain: CFTypeRef,
            initial_access: CFTypeRef,
            item: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecKeychainItemModifyAttributesAndData(
            item: CFTypeRef,
            attrs: *const SecKeychainAttributeList,
            len: u32,
            data: *const c_void,
        ) -> OSStatus;

        fn SecAccessCreate(
            descriptor: CFStringRef,
            trusted: CFArrayRef,
            access: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecAccessCopyMatchingACLList(access: CFTypeRef, authorization: CFTypeRef) -> CFArrayRef;
        fn SecACLSetContents(
            acl: CFTypeRef,
            applications: CFArrayRef,
            description: CFStringRef,
            prompt_selector: u16,
        ) -> OSStatus;
        static kSecACLAuthorizationDecrypt: CFStringRef;

        fn SecCodeCopySelf(flags: u32, code: *mut CFTypeRef) -> OSStatus;
        fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
        fn SecRequirementCreateWithString(
            text: CFStringRef,
            flags: u32,
            requirement: *mut CFTypeRef,
        ) -> OSStatus;
    }

    pub(crate) struct MacOsKeychain;

    impl SecretBackend for MacOsKeychain {
        fn lookup(&self, attrs: &Attributes) -> Lookup {
            let account = keychain_account_key(attrs);
            // Set once a matching entry is known. From then on no failure, a timeout
            // included, may look like an absent keychain.
            let matched = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&matched);
            match bounded(move || lookup(&account, &seen)) {
                Ok(found) => found,
                Err(e) if matched.load(Ordering::Acquire) => Lookup::Unreadable(e),
                Err(e) => Lookup::Unreachable(e),
            }
        }

        fn store(&self, attrs: &Attributes, key: &Key) -> Result<(), StoreError> {
            let (account, key) = (keychain_account_key(attrs), *key);
            bounded(move || store(&account, &key)).unwrap_or_else(|e| Err(StoreError::Unreachable(e)))
        }
    }

    /// Run `op` on its own thread, which is abandoned if it takes too long: a call into
    /// `securityd` cannot be cancelled.
    fn bounded<T: Send + 'static>(op: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("zenith-keychain".into())
            .spawn(move || {
                let _ = tx.send(op());
            })
            .map_err(|e| format!("cannot start keychain thread: {e}"))?;
        rx.recv_timeout(OP_TIMEOUT).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => {
                format!("no answer from the keychain within {} ms", OP_TIMEOUT.as_millis())
            }
            mpsc::RecvTimeoutError::Disconnected => "the keychain thread panicked".into(),
        })
    }

    fn describe(call: &str, status: OSStatus) -> String {
        format!("{call} failed with OSStatus {status}")
    }

    fn check(call: &str, status: OSStatus) -> Result<(), String> {
        if status == 0 { Ok(()) } else { Err(describe(call, status)) }
    }

    /// Take ownership of a reference returned by a `Copy`/`Create` function.
    fn owned(call: &str, raw: CFTypeRef) -> Result<CFType, String> {
        if raw.is_null() {
            return Err(format!("{call} returned nothing"));
        }
        // SAFETY: `raw` is a non-null CF object whose +1 reference belongs to us.
        Ok(unsafe { CFType::wrap_under_create_rule(raw) })
    }

    /// Fail instead of showing a dialog. This is process-wide and never undone: Zenith
    /// has no use for keychain dialogs, and restoring it would race with other lookups.
    /// (`kSecUseAuthenticationUI` has no effect on file-based keychains.)
    fn forbid_dialogs() -> Result<(), String> {
        // SAFETY: no preconditions.
        let status = unsafe { SecKeychainSetUserInteractionAllowed(0) };
        check("SecKeychainSetUserInteractionAllowed", status)
    }

    /// Whether `keychain` (the default one if `None`) is unlocked.
    fn is_unlocked(keychain: Option<&CFType>) -> Result<bool, OSStatus> {
        let raw = keychain.map_or(ptr::null(), TCFType::as_CFTypeRef);
        let mut state = 0;
        // SAFETY: `raw` is null or a live keychain, `state` is a valid out-pointer.
        match unsafe { SecKeychainGetStatus(raw, &mut state) } {
            0 => Ok(state & UNLOCK_STATE_STATUS != 0),
            status => Err(status),
        }
    }

    /// Find the item without reading its secret, which needs no unlocked keychain.
    fn find(account: &str) -> Result<CFType, OSStatus> {
        let mut item: CFTypeRef = ptr::null();
        // SAFETY: the strings are passed with their lengths and outlive the call; null
        // asks for the default search list and for no password.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                ptr::null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr(),
                account.len() as u32,
                account.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item,
            )
        };
        match status {
            0 => owned("SecKeychainFindGenericPassword", item).map_err(|_| ERR_ITEM_NOT_FOUND),
            status => Err(status),
        }
    }

    fn lookup(account: &str, matched: &AtomicBool) -> Lookup {
        if let Err(e) = forbid_dialogs() {
            return Lookup::Unreachable(e);
        }
        let item = match find(account) {
            Ok(item) => item,
            Err(ERR_ITEM_NOT_FOUND) => {
                return match is_unlocked(None) {
                    Ok(unlocked) => Lookup::NotFound { collection_locked: !unlocked },
                    Err(ERR_NO_DEFAULT_KEYCHAIN) => {
                        Lookup::Unreachable("there is no default keychain".into())
                    }
                    Err(status) => Lookup::Unreachable(describe("SecKeychainGetStatus", status)),
                };
            }
            // Includes "interaction not allowed": no entry has been reported yet.
            Err(status) => {
                return Lookup::Unreachable(describe("SecKeychainFindGenericPassword", status));
            }
        };
        matched.store(true, Ordering::Release);

        let (mut len, mut data) = (0u32, ptr::null_mut());
        // SAFETY: `item` is live and both out-pointers are valid; class and attributes
        // are not requested.
        let status = unsafe {
            SecKeychainItemCopyContent(
                item.as_CFTypeRef(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut len,
                &mut data,
            )
        };
        if status != 0 {
            return read_failure(&item, status);
        }
        let key = if data.is_null() {
            None
        } else {
            // SAFETY: on success `data` points to `len` initialized bytes that are ours
            // until freed below, and nothing else refers to them.
            let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) };
            let key = Key::try_from(bytes).ok();
            // SAFETY: `data` was allocated by `SecKeychainItemCopyContent` and `bytes`
            // is not used again.
            unsafe { SecKeychainItemFreeContent(ptr::null_mut(), data) };
            key
        };
        key.map_or_else(
            || Lookup::Corrupt(format!("it is not {KEY_LEN} bytes long")),
            Lookup::Found,
        )
    }

    /// An entry exists but was not handed over: is its keychain locked, or are we not
    /// allowed to read it?
    fn read_failure(item: &CFType, status: OSStatus) -> Lookup {
        let mut keychain: CFTypeRef = ptr::null();
        // SAFETY: `item` is live and the out-pointer is valid.
        let rc = unsafe { SecKeychainItemCopyKeychain(item.as_CFTypeRef(), &mut keychain) };
        let keychain = check("SecKeychainItemCopyKeychain", rc)
            .and_then(|()| owned("SecKeychainItemCopyKeychain", keychain));
        if keychain.is_ok_and(|kc| is_unlocked(Some(&kc)) == Ok(false)) {
            return Lookup::Locked;
        }
        let hint = match status {
            ERR_AUTH_FAILED | ERR_INTERACTION_NOT_ALLOWED => {
                "; was it created by a Zenith build with a different code signature?"
            }
            _ => "",
        };
        Lookup::Unreadable(format!("{}{hint}", describe("SecKeychainItemCopyContent", status)))
    }

    fn store(account: &str, key: &Key) -> Result<(), StoreError> {
        let unreachable = StoreError::Unreachable;
        forbid_dialogs().map_err(unreachable)?;
        if !is_team_signed().map_err(unreachable)? {
            return Err(unreachable(
                "this build is not signed with an Apple Developer certificate, so other Zenith \
                 programs could not read a keychain entry it creates"
                    .into(),
            ));
        }
        match is_unlocked(None) {
            Ok(true) => {}
            Ok(false) => return Err(StoreError::Locked),
            Err(ERR_NO_DEFAULT_KEYCHAIN) => return Err(StoreError::NoCollection),
            Err(status) => return Err(unreachable(describe("SecKeychainGetStatus", status))),
        }

        let access = any_application_access().map_err(unreachable)?;
        let attr = |tag, s: &str| SecKeychainAttribute {
            tag,
            length: s.len() as u32,
            data: s.as_ptr().cast_mut().cast(),
        };
        let mut attrs = [
            attr(SERVICE_ITEM_ATTR, SERVICE),
            attr(ACCOUNT_ITEM_ATTR, account),
            attr(LABEL_ITEM_ATTR, LABEL),
        ];
        let mut list = SecKeychainAttributeList {
            count: attrs.len() as u32,
            attr: attrs.as_mut_ptr(),
        };
        // SAFETY: `list` describes `attrs`, whose strings outlive the call and are only
        // read; `key` is passed with its length; null selects the default keychain and
        // declines the new item's reference.
        let status = unsafe {
            SecKeychainItemCreateFromContent(
                GENERIC_PASSWORD_ITEM_CLASS,
                &mut list,
                KEY_LEN as u32,
                key.as_ptr().cast(),
                ptr::null(),
                access.as_CFTypeRef(),
                ptr::null_mut(),
            )
        };
        match status {
            0 => Ok(()),
            ERR_DUPLICATE_ITEM => replace(account, key),
            ERR_INTERACTION_NOT_ALLOWED => Err(StoreError::Locked),
            ERR_NO_DEFAULT_KEYCHAIN => Err(StoreError::NoCollection),
            status => Err(unreachable(describe("SecKeychainItemCreateFromContent", status))),
        }
    }

    fn replace(account: &str, key: &Key) -> Result<(), StoreError> {
        let item = find(account)
            .map_err(|s| StoreError::Unreachable(describe("SecKeychainFindGenericPassword", s)))?;
        // SAFETY: `item` is live, null keeps the attributes, `key` has the given length.
        let status = unsafe {
            SecKeychainItemModifyAttributesAndData(
                item.as_CFTypeRef(),
                ptr::null(),
                KEY_LEN as u32,
                key.as_ptr().cast(),
            )
        };
        check("SecKeychainItemModifyAttributesAndData", status).map_err(StoreError::Unreachable)
    }

    /// Whether `securityd` puts this process into a partition shared by its team.
    fn is_team_signed() -> Result<bool, String> {
        let mut code: CFTypeRef = ptr::null();
        // SAFETY: valid out-pointer; 0 is `kSecCSDefaultFlags`.
        check("SecCodeCopySelf", unsafe { SecCodeCopySelf(0, &mut code) })?;
        let code = owned("SecCodeCopySelf", code)?;

        let text = CFString::from_static_string(TEAM_SIGNED);
        let mut requirement: CFTypeRef = ptr::null();
        // SAFETY: `text` is live and the out-pointer is valid.
        let status = unsafe {
            SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut requirement)
        };
        check("SecRequirementCreateWithString", status)?;
        let requirement = owned("SecRequirementCreateWithString", requirement)?;

        // Unsigned, ad-hoc signed and tampered code all fail here.
        // SAFETY: both objects are live.
        Ok(unsafe { SecCodeCheckValidity(code.as_CFTypeRef(), 0, requirement.as_CFTypeRef()) } == 0)
    }

    /// Access settings that let any application read the secret, subject to the
    /// partition list.
    fn any_application_access() -> Result<CFType, String> {
        let label = CFString::from_static_string(LABEL);
        let mut access: CFTypeRef = ptr::null();
        // SAFETY: `label` is live, null means "trust the calling application" and the
        // out-pointer is valid.
        let status =
            unsafe { SecAccessCreate(label.as_concrete_TypeRef(), ptr::null(), &mut access) };
        check("SecAccessCreate", status)?;
        let access = owned("SecAccessCreate", access)?;

        // SAFETY: `access` is live and the constant is a valid authorization tag.
        let acls = unsafe {
            SecAccessCopyMatchingACLList(access.as_CFTypeRef(), kSecACLAuthorizationDecrypt.cast())
        };
        if acls.is_null() {
            return Err("SecAccessCopyMatchingACLList returned nothing".into());
        }
        // SAFETY: a non-null array of CF objects whose +1 reference belongs to us.
        let acls: CFArray<CFType> = unsafe { CFArray::wrap_under_create_rule(acls) };
        for acl in acls.iter() {
            // SAFETY: `acl` and `label` are live; a null list means "any application".
            let status = unsafe {
                SecACLSetContents(acl.as_CFTypeRef(), ptr::null(), label.as_concrete_TypeRef(), 0)
            };
            check("SecACLSetContents", status)?;
        }
        Ok(access)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Read-only, and must return whatever state the machine's keychain is in.
        #[test]
        #[ignore = "touches the real OS keyring; run explicitly with --ignored"]
        fn lookup_of_an_absent_entry_is_bounded_and_never_a_match() {
            if std::env::var(crate::ENV_VAR).as_deref() == Ok("off") {
                return;
            }
            let attrs = Attributes::from([("application".into(), "dev.zenith.test-absent".into())]);
            let start = std::time::Instant::now();
            let res = MacOsKeychain.lookup(&attrs);
            assert!(matches!(res, Lookup::NotFound { .. } | Lookup::Unreachable(_)));
            assert!(start.elapsed() < OP_TIMEOUT + Duration::from_secs(1));
        }

        /// Test binaries are at most ad-hoc signed; also proves the requirement parses.
        #[test]
        fn test_binary_is_not_team_signed() {
            assert_eq!(is_team_signed(), Ok(false));
            assert!(any_application_access().is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pairs: &[(&str, &str)]) -> String {
        keychain_account_key(&pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    #[test]
    fn account_key_is_deterministic_and_injective() {
        let expected = "application=dev.zenith;data-dir=/Users/a b/Library;purpose=cwasm-hmac";
        let pairs = [
            ("purpose", "cwasm-hmac"),
            ("application", "dev.zenith"),
            ("data-dir", "/Users/a b/Library"),
        ];
        // Each map has its own iteration order.
        for _ in 0..16 {
            assert_eq!(key(&pairs), expected);
        }
        assert_eq!(key(&[]), "");
        assert_eq!(key(&[("a", "1;b=2")]), "a=1%3Bb%3D2");
        assert_ne!(key(&[("a", "1;b=2")]), key(&[("a", "1"), ("b", "2")]));
        assert_ne!(key(&[("a", "%3B")]), key(&[("a", ";")]));
        assert_ne!(key(&[("d", "/x")]), key(&[("d", "/y")]));
    }
}
