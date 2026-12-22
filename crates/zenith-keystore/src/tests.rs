use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

const K1: Key = [0x11; KEY_LEN];
const K2: Key = [0x22; KEY_LEN];

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("zenith-ks-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write_key(&self, key: &Key) {
        ensure_dir_mode(&self.0.join("keys"), 0o700).unwrap();
        assert!(publish_file_if_absent(&key_file_path(&self.0), key, Some(0o600)).unwrap());
    }

    fn write_marker(&self) {
        ensure_dir_mode(&self.0.join("keys"), 0o700).unwrap();
        fs::write(self.0.join("keys/cache.hmac.keyring"), MARKER_TEXT).unwrap();
    }

    fn file(&self) -> Option<Key> {
        read_key_file(&key_file_path(&self.0)).unwrap()
    }

    fn marker(&self) -> bool {
        self.0.join("keys/cache.hmac.keyring").exists()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Fault {
    #[default]
    None,
    Unreachable,
    /// Entries are visible but locked.
    ItemLocked,
    /// Nothing is visible and nothing can be created until unlock.
    CollectionLocked,
    Corrupt,
    /// The entry is reported, then reading it fails.
    Unreadable,
    /// `store` works, but the entry cannot be read back.
    UnreadableAfterStore,
    /// `store` works, then the keyring locks and hides the entry.
    HiddenAfterStore,
    /// Reachable, but has nowhere to store.
    NoCollection,
    /// `store` takes effect but its reply is lost.
    StoreReplyLost,
    /// `store` claims success and does nothing.
    StoreDropped,
}

type Hook = Box<dyn FnOnce(&Fake)>;

#[derive(Default)]
struct Fake {
    entry: RefCell<Option<(Attributes, Key)>>,
    fault: Fault,
    /// Runs once, right after the first lookup, to interleave another process.
    after_lookup: RefCell<Option<Hook>>,
}

impl Fake {
    fn with(fault: Fault) -> Self {
        Self { fault, ..Self::default() }
    }

    fn holding(self, dir: &Tmp, key: Key) -> Self {
        *self.entry.borrow_mut() = Some((Paths::new(&dir.0).attrs, key));
        self
    }

    fn key(&self) -> Option<Key> {
        self.entry.borrow().as_ref().map(|(_, k)| *k)
    }
}

impl SecretBackend for Fake {
    fn lookup(&self, attrs: &Attributes) -> Lookup {
        let hit = self.entry.borrow().as_ref().filter(|(a, _)| a == attrs).map(|(_, k)| *k);
        let res = match (self.fault, hit) {
            (Fault::Unreachable, _) => Lookup::Unreachable("no bus".into()),
            (Fault::ItemLocked, Some(_)) => Lookup::Locked,
            (Fault::Corrupt, Some(_)) => Lookup::Corrupt("bad".into()),
            (Fault::Unreadable | Fault::UnreadableAfterStore, Some(_)) => {
                Lookup::Unreadable("denied".into())
            }
            (Fault::CollectionLocked, _) | (Fault::HiddenAfterStore, Some(_)) => Lookup::NotFound { collection_locked: true },
            (_, Some(k)) => Lookup::Found(k),
            (_, None) => Lookup::NotFound { collection_locked: false },
        };
        let hook = self.after_lookup.borrow_mut().take();
        if let Some(hook) = hook {
            hook(self);
        }
        res
    }

    fn store(&self, attrs: &Attributes, key: &Key) -> std::result::Result<(), StoreError> {
        match self.fault {
            Fault::CollectionLocked => return Err(StoreError::Locked),
            Fault::NoCollection => return Err(StoreError::NoCollection),
            Fault::StoreDropped => return Ok(()),
            _ => {}
        }
        *self.entry.borrow_mut() = Some((attrs.clone(), *key));
        if self.fault == Fault::StoreReplyLost {
            return Err(StoreError::Unreachable("no answer".into()));
        }
        Ok(())
    }
}

fn read(b: &Fake, d: &Tmp) -> Result<Key> {
    load_with(Some(b), &d.0)
}

fn write(b: &Fake, d: &Tmp) -> Result<(Key, Option<String>)> {
    load_or_create_with(Some(b), &d.0)
}

#[test]
fn reader_prefers_the_keyring_and_ignores_a_planted_file() {
    let d = Tmp::new("planted");
    d.write_key(&K2);
    let b = Fake::default().holding(&d, K1);
    assert_eq!(read(&b, &d).unwrap(), K1);
    assert_eq!(d.file(), Some(K2), "a reader never modifies anything");
    assert!(!d.marker());
}

#[test]
fn reader_uses_the_file_when_the_keyring_has_no_entry_or_is_unreachable() {
    for fault in [Fault::None, Fault::Unreachable, Fault::CollectionLocked] {
        let d = Tmp::new("rfile");
        let b = Fake::with(fault);
        assert!(matches!(read(&b, &d), Err(KeystoreError::Missing { .. })));
        d.write_key(&K1);
        assert_eq!(read(&b, &d).unwrap(), K1);
        assert_eq!(b.key(), None, "a reader never imports");
    }
}

#[test]
fn reader_never_falls_back_to_a_file_for_a_locked_or_corrupt_entry() {
    for (fault, want_unlock) in
        [(Fault::ItemLocked, true), (Fault::Corrupt, false), (Fault::Unreadable, false)]
    {
        let d = Tmp::new("rlocked");
        d.write_key(&K2);
        let b = Fake::with(fault).holding(&d, K1);
        let err = read(&b, &d).unwrap_err().to_string();
        assert_eq!(err.contains("unlock"), want_unlock, "{err}");
    }
    // A provider that hides entries while locked: the marker tells them apart.
    let d = Tmp::new("rhidden");
    d.write_key(&K2);
    d.write_marker();
    let b = Fake::with(Fault::CollectionLocked);
    assert!(matches!(read(&b, &d), Err(KeystoreError::Locked)));
}

#[test]
fn reader_reports_an_unreachable_keyring_that_holds_the_key() {
    let d = Tmp::new("runreach");
    d.write_marker();
    let b = Fake::with(Fault::Unreachable);
    assert!(matches!(read(&b, &d), Err(KeystoreError::Unreachable(_))));
}

#[test]
fn reader_survives_a_concurrent_import() {
    let d = Tmp::new("race");
    d.write_key(&K1);
    let b = Fake::default();
    let dir = d.0.clone();
    *b.after_lookup.borrow_mut() = Some(Box::new(move |b| {
        load_or_create_with(Some(b), &dir).unwrap();
    }));
    assert_eq!(read(&b, &d).unwrap(), K1);
    assert_eq!(d.file(), None);
}

#[test]
fn writer_creates_in_the_keyring_and_is_stable() {
    let d = Tmp::new("wnew");
    let b = Fake::default();
    let (key, warning) = write(&b, &d).unwrap();
    assert_eq!(warning, None);
    assert_ne!(key, [0; KEY_LEN]);
    assert_eq!(b.key(), Some(key));
    assert_eq!(d.file(), None);
    assert!(d.marker());
    assert_eq!(write(&b, &d).unwrap().0, key);
    assert_eq!(read(&b, &d).unwrap(), key);
}

#[test]
fn writer_imports_the_file_key_then_removes_the_file() {
    let d = Tmp::new("import");
    d.write_key(&K1);
    let b = Fake::default();
    assert_eq!(write(&b, &d).unwrap(), (K1, None));
    assert_eq!(b.key(), Some(K1));
    assert_eq!(d.file(), None);
    assert!(d.marker());
}

#[test]
fn writer_finishes_an_interrupted_import_but_keeps_a_different_file() {
    let d = Tmp::new("resume");
    d.write_key(&K1);
    let b = Fake::default().holding(&d, K1);
    assert_eq!(write(&b, &d).unwrap(), (K1, None));
    assert_eq!(d.file(), None);
    assert!(d.marker());

    d.write_key(&K2);
    assert_eq!(write(&b, &d).unwrap(), (K1, None));
    assert_eq!(d.file(), Some(K2));
}

#[test]
fn writer_keeps_the_file_until_the_import_is_read_back() {
    let d = Tmp::new("dropped");
    d.write_key(&K1);
    let (key, warning) = write(&Fake::with(Fault::StoreDropped), &d).unwrap();
    assert_eq!(key, K1);
    assert!(warning.unwrap().contains("read back"));
    assert_eq!(d.file(), Some(K1));
    assert!(!d.marker());
}

#[test]
fn writer_falls_back_to_the_file_with_a_warning() {
    for fault in [Fault::Unreachable, Fault::CollectionLocked, Fault::NoCollection] {
        let d = Tmp::new("wfall");
        let b = Fake::with(fault);
        let (key, warning) = write(&b, &d).unwrap();
        assert!(warning.is_some());
        assert_eq!(d.file(), Some(key));
        assert!(!d.marker());
        assert_eq!(write(&b, &d).unwrap().0, key);
        assert_eq!(read(&b, &d).unwrap(), key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(key_file_path(&d.0)), 0o600);
            assert_eq!(mode(d.0.join("keys")), 0o700);
        }
    }
}

#[test]
fn writer_with_a_lost_store_reply_keeps_one_key_everywhere() {
    let d = Tmp::new("lost");
    let b = Fake::with(Fault::StoreReplyLost);
    let (key, warning) = write(&b, &d).unwrap();
    assert!(warning.is_some());
    assert_eq!(d.file(), Some(key));
    assert_eq!(b.key(), Some(key));
}

#[test]
fn writer_never_mints_a_second_key() {
    // Entry visible but unusable: no marker needed to know it exists.
    for fault in [Fault::ItemLocked, Fault::Corrupt, Fault::Unreadable] {
        let d = Tmp::new("wlocked");
        let b = Fake::with(fault).holding(&d, K1);
        assert!(write(&b, &d).is_err());
        assert_eq!(d.file(), None);
        assert_eq!(b.key(), Some(K1));
    }
    // Entry not visible, but the marker says the key went to the keyring.
    for fault in [Fault::Unreachable, Fault::CollectionLocked, Fault::NoCollection] {
        let d = Tmp::new("wmarker");
        d.write_marker();
        let b = Fake::with(fault);
        let err = write(&b, &d).unwrap_err().to_string();
        assert!(err.contains("keyring"), "{err}");
        assert_eq!(d.file(), None);
    }
}

#[test]
fn writer_fails_closed_when_the_new_entry_is_unreadable() {
    let d = Tmp::new("wback");
    let b = Fake::with(Fault::UnreadableAfterStore);
    assert!(matches!(write(&b, &d), Err(KeystoreError::Unreadable(_))));
    assert_eq!(d.file(), None);
    // The keyring now holds a key, so a writer that cannot reach it must not mint another.
    assert!(d.marker());
    assert!(matches!(write(&Fake::with(Fault::Unreachable), &d), Err(KeystoreError::Unreachable(_))));
    assert_eq!(d.file(), None);

    // Locked between the store and the read-back.
    for fault in [Fault::ItemLocked, Fault::HiddenAfterStore] {
        let d = Tmp::new("wbacklocked");
        assert!(matches!(write(&Fake::with(fault), &d), Err(KeystoreError::Locked)));
        assert!(d.marker());
        assert_eq!(d.file(), None);
    }

    // An import keeps the file, so nothing is lost and the next run finishes it.
    let d = Tmp::new("wback2");
    d.write_key(&K1);
    let b = Fake::with(Fault::UnreadableAfterStore);
    assert!(write(&b, &d).is_err());
    assert_eq!((d.file(), b.key()), (Some(K1), Some(K1)));
}

#[test]
fn concurrent_writers_agree_on_one_key() {
    struct Shared(std::sync::Mutex<Option<Key>>);
    impl SecretBackend for Shared {
        fn lookup(&self, _: &Attributes) -> Lookup {
            match *self.0.lock().unwrap() {
                Some(k) => Lookup::Found(k),
                None => Lookup::NotFound { collection_locked: false },
            }
        }
        fn store(&self, _: &Attributes, key: &Key) -> std::result::Result<(), StoreError> {
            std::thread::sleep(std::time::Duration::from_millis(5));
            *self.0.lock().unwrap() = Some(*key);
            Ok(())
        }
    }
    let d = Tmp::new("conc");
    let b = Shared(Default::default());
    let keys: Vec<Key> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| s.spawn(|| load_or_create_with(Some(&b), &d.0).unwrap().0))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(keys.iter().all(|k| *k == keys[0]));
}

#[test]
fn off_uses_only_the_file() {
    let d = Tmp::new("off");
    assert!(matches!(load_with(None, &d.0), Err(KeystoreError::Missing { .. })));
    let (key, warning) = load_or_create_with(None, &d.0).unwrap();
    assert_eq!(warning, None);
    assert_eq!(d.file(), Some(key));
    assert_eq!(load_with(None, &d.0).unwrap(), key);
}

#[test]
fn mode_values_are_strict() {
    assert!(keyring_enabled(None).unwrap());
    assert!(keyring_enabled(Some(OsStr::new("auto"))).unwrap());
    assert!(!keyring_enabled(Some(OsStr::new("off"))).unwrap());
    for bad in ["", "OFF", "0", "on"] {
        assert!(matches!(keyring_enabled(Some(OsStr::new(bad))), Err(KeystoreError::BadMode(_))));
    }
}

#[test]
fn entries_are_bound_to_the_canonical_data_dir() {
    let (a, b) = (Tmp::new("dir-a"), Tmp::new("dir-b"));
    assert_ne!(Paths::new(&a.0).attrs, Paths::new(&b.0).attrs);
    let fake = Fake::default().holding(&a, K1);
    assert!(read(&fake, &b).is_err(), "another data dir must not see the key");
    #[cfg(unix)]
    {
        let link = b.0.join("link");
        std::os::unix::fs::symlink(&a.0, &link).unwrap();
        assert_eq!(load_with(Some(&fake), &link).unwrap(), K1);
    }
}

#[cfg(unix)]
#[test]
fn unsafe_key_files_are_errors_not_absences() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let d = Tmp::new("bad");
    d.write_key(&K1);
    let path = key_file_path(&d.0);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_key_file(&path).unwrap_err().to_string().contains("0644"));
    // Neither fallback nor import accepts it, and it is never replaced.
    assert!(load_or_create_with(None, &d.0).is_err());
    assert!(write(&Fake::default(), &d).is_err());
    assert!(read(&Fake::with(Fault::Unreachable), &d).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let link = d.0.join("keys/link");
    symlink(&path, &link).unwrap();
    assert!(read_key_file(&link).is_err());
    let short = d.0.join("keys/short");
    assert!(publish_file_if_absent(&short, &K1[..16], Some(0o600)).unwrap());
    assert!(read_key_file(&short).unwrap_err().to_string().contains("32 bytes"));
}

/// Tests against a real bus. Each outer test re-runs this binary under
/// `dbus-run-session` with a private bus that can activate nothing, and with
/// HOME, XDG and runtime directories inside a temp dir, so neither the user's
/// keyring nor their data can be reached.
#[cfg(target_os = "linux")]
mod private_bus {
    use std::io::Write as _;
    use std::pin::Pin;
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use futures_core::Stream as _;
    use zbus::{Connection, MessageStream, ObjectPath, Variant};

    use super::*;
    use crate::secret_service::SecretService;

    const INNER: &str = "ZENITH_KEYSTORE_TEST_INNER";

    fn installed(bin: &str) -> bool {
        let found = std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()));
        if !found {
            eprintln!("SKIPPED: `{bin}` is not installed");
        }
        found
    }

    fn run_inner(name: &str) {
        if !installed("dbus-run-session") {
            return;
        }
        let t = Tmp::new("bus");
        let conf = t.0.join("bus.conf");
        fs::write(
            &conf,
            format!(
                "<busconfig><type>session</type><listen>unix:dir={}</listen><auth>EXTERNAL</auth>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                t.0.display()
            ),
        )
        .unwrap();
        ensure_dir_mode(&t.0.join("run"), 0o700).unwrap();
        let out = Command::new("dbus-run-session")
            .arg("--config-file")
            .arg(&conf)
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args([&format!("tests::private_bus::{name}"), "--exact", "--nocapture"])
            .env(INNER, "1")
            .env("HOME", &t.0)
            .env("XDG_DATA_HOME", t.0.join("data"))
            .env("XDG_CACHE_HOME", t.0.join("cache"))
            .env("XDG_CONFIG_HOME", t.0.join("config"))
            .env("XDG_RUNTIME_DIR", t.0.join("run"))
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("GNOME_KEYRING_CONTROL")
            .env_remove(ENV_VAR)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        eprintln!("{text}{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && text.contains("1 passed"));
    }

    fn data_dir() -> PathBuf {
        assert!(std::env::var_os(INNER).is_some());
        PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap()).join("zenith")
    }

    fn is_inner() -> bool {
        std::env::var_os(INNER).is_some()
    }

    struct Daemon(Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_gnome_keyring() -> Daemon {
        let mut child = Command::new("gnome-keyring-daemon")
            .args(["--foreground", "--unlock", "--components=secrets"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"test-password").unwrap();
        let daemon = Daemon(child);
        let attrs = Paths::new(&data_dir()).attrs;
        let deadline = Instant::now() + Duration::from_secs(10);
        while matches!(SecretService.lookup(&attrs), Lookup::Unreachable(_)) {
            assert!(Instant::now() < deadline, "gnome-keyring-daemon did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    #[test]
    fn round_trip() {
        if installed("gnome-keyring-daemon") {
            run_inner("inner_round_trip");
        }
    }

    #[test]
    fn inner_round_trip() {
        if !is_inner() {
            return;
        }
        let _daemon = start_gnome_keyring();
        let dir = data_dir();
        ensure_dir_mode(&dir.join("keys"), 0o700).unwrap();
        publish_file_if_absent(&key_file_path(&dir), &K1, Some(0o600)).unwrap();
        assert_eq!(load(&dir).unwrap(), K1, "file key before the import");

        // Public writer path: imports, reads back, removes the file.
        assert_eq!(load_or_create(&dir).unwrap(), K1);
        assert!(!key_file_path(&dir).exists());
        assert!(dir.join("keys/cache.hmac.keyring").exists());
        assert_eq!(load_or_create(&dir).unwrap(), K1);
        assert_eq!(Prefetch::spawn(dir.clone()).join().unwrap(), K1);

        // Same service, other data dir: separate entry.
        let other = dir.with_file_name("other");
        assert!(matches!(load(&other), Err(KeystoreError::Missing { .. })));
        assert_ne!(load_or_create(&other).unwrap(), K1);
        assert_eq!(load(&dir).unwrap(), K1);

        let mut ms: Vec<f64> = (0..200)
            .map(|_| {
                let t = Instant::now();
                load(&dir).unwrap();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        ms.sort_by(f64::total_cmp);
        eprintln!(
            "keyring load latency over {} runs: p50 {:.2} ms, p95 {:.2} ms, max {:.2} ms",
            ms.len(),
            ms[ms.len() / 2],
            ms[ms.len() * 95 / 100],
            ms[ms.len() - 1]
        );

        // Lock the keyring: an error for reader and writer, even with a planted file.
        crate::secret_service::lock_default_collection().unwrap();
        publish_file_if_absent(&key_file_path(&dir), &K2, Some(0o600)).unwrap();
        assert!(matches!(load(&dir), Err(KeystoreError::Locked)));
        assert!(matches!(load_or_create(&dir), Err(KeystoreError::Locked)));
        // A data dir without an entry cannot store into it: warned file fallback.
        let third = dir.with_file_name("third");
        let key = load_or_create(&third).unwrap();
        assert_eq!(read_key_file(&key_file_path(&third)).unwrap(), Some(key));
    }

    #[test]
    fn no_service_on_the_bus() {
        run_inner("inner_no_service");
    }

    #[test]
    fn inner_no_service() {
        if !is_inner() {
            return;
        }
        let dir = data_dir();
        let (key, warning) = load_or_create_with(Some(&SecretService), &dir).unwrap();
        assert!(warning.is_some());
        assert_eq!(read_key_file(&key_file_path(&dir)).unwrap(), Some(key));
        assert_eq!(load(&dir).unwrap(), key);
        fs::remove_file(key_file_path(&dir)).unwrap();
        fs::write(dir.join("keys/cache.hmac.keyring"), MARKER_TEXT).unwrap();
        assert!(matches!(load(&dir), Err(KeystoreError::Unreachable(_))));
        assert!(matches!(load_or_create(&dir), Err(KeystoreError::Unreachable(_))));
        assert!(!key_file_path(&dir).exists());
    }

    #[derive(Clone, Copy, Debug)]
    enum Reply {
        Error,
        Malformed,
        Silent,
    }

    /// What the stub service does: one entry, `locked` or not, holding `K1`;
    /// calls to `method` get `reply` instead of a proper answer.
    #[derive(Clone, Copy, Debug)]
    struct Script {
        locked: bool,
        method: &'static str,
        reply: Reply,
    }

    fn serve_script(script: Arc<Mutex<Script>>) -> tokio::runtime::Runtime {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let conn = Connection::session().await.unwrap();
            let mut calls = MessageStream::from(&conn);
            conn.call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "RequestName",
                &("org.freedesktop.secrets", 0u32),
            )
            .await
            .unwrap();
            tokio::spawn(async move {
                while let Some(Ok(msg)) =
                    std::future::poll_fn(|cx| Pin::new(&mut calls).poll_next(cx)).await
                {
                    if msg.message_type() == zbus::message::Type::MethodCall {
                        let now = *script.lock().unwrap();
                        answer(&conn, &msg, now).await.unwrap();
                    }
                }
            });
        });
        rt
    }

    async fn answer(conn: &Connection, msg: &zbus::Message, script: Script) -> zbus::Result<()> {
        let call = msg.header();
        let member = call.member().map(|m| m.to_string()).unwrap_or_default();
        let path = |p: &'static str| ObjectPath::try_from(p).unwrap();
        let item = || path("/org/freedesktop/secrets/collection/c/1");
        if member == script.method {
            return match script.reply {
                Reply::Error => conn.reply_error(&call, "org.example.Denied", &("denied",)).await,
                Reply::Malformed => conn.reply(&call, &(42u32,)).await,
                Reply::Silent => Ok(()),
            };
        }
        match member.as_str() {
            "SearchItems" if script.locked => {
                conn.reply(&call, &(Vec::<ObjectPath<'_>>::new(), vec![item()])).await
            }
            "SearchItems" => conn.reply(&call, &(vec![item()], Vec::<ObjectPath<'_>>::new())).await,
            "Unlock" => conn.reply(&call, &(vec![item()], path("/"))).await,
            "OpenSession" => {
                conn.reply(&call, &(Variant::from(""), path("/org/freedesktop/secrets/session/1"))).await
            }
            "GetSecrets" => {
                let secret = (item(), Vec::<u8>::new(), K1.to_vec(), "application/octet-stream");
                conn.reply(&call, &HashMap::from([(item(), secret)])).await
            }
            other => conn.reply_error(&call, "org.example.Unknown", &(other,)).await,
        }
    }

    #[test]
    fn failures_after_a_match_never_reach_the_file() {
        run_inner("inner_failures_after_a_match");
    }

    #[test]
    fn inner_failures_after_a_match() {
        if !is_inner() {
            return;
        }
        // One dir with a planted key file, one without.
        let planted = data_dir();
        let empty = planted.with_file_name("empty");
        ensure_dir_mode(&planted.join("keys"), 0o700).unwrap();
        publish_file_if_absent(&key_file_path(&planted), &K2, Some(0o600)).unwrap();
        let script = Arc::new(Mutex::new(Script {
            locked: true,
            method: "nothing",
            reply: Reply::Silent,
        }));
        let _stub = serve_script(Arc::clone(&script));
        assert_eq!(load(&planted).unwrap(), K1, "the stub itself works");

        for (locked, method) in [(true, "Unlock"), (true, "OpenSession"), (false, "OpenSession"), (false, "GetSecrets")] {
            for reply in [Reply::Error, Reply::Malformed, Reply::Silent] {
                let case = Script { locked, method, reply };
                *script.lock().unwrap() = case;
                std::thread::scope(|s| {
                    let runs = [
                        s.spawn(|| load(&planted)),
                        s.spawn(|| load_or_create(&planted)),
                        s.spawn(|| load_or_create(&empty)),
                    ];
                    for run in runs {
                        let res = run.join().unwrap();
                        assert!(matches!(res, Err(KeystoreError::Unreadable(_))), "{case:?}: {:?}", res.err());
                    }
                });
                assert_eq!(read_key_file(&key_file_path(&planted)).unwrap(), Some(K2));
                assert_eq!(read_key_file(&key_file_path(&empty)).unwrap(), None);
            }
        }
    }

    #[test]
    fn hung_service_is_bounded() {
        run_inner("inner_hung_service");
    }

    #[test]
    fn inner_hung_service() {
        if !is_inner() {
            return;
        }
        let _silent = crate::secret_service::own_name_silently();
        let t = Instant::now();
        let (_, warning) = load_or_create_with(Some(&SecretService), &data_dir()).unwrap();
        assert!(warning.unwrap().contains("no answer"));
        let spent = t.elapsed();
        assert!(spent >= Duration::from_secs(1) && spent < Duration::from_secs(4), "{spent:?}");
    }
}
