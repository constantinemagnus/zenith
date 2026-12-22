//! Minimal `org.freedesktop.secrets` client over the session bus.
//!
//! Uses the "plain" session algorithm: the transport is a same-user Unix
//! socket, and any process able to read it can ask the service itself.
//! Never triggers an unlock prompt: a prompt in the middle of an app launch or
//! a CI job would block on a human, so "needs a prompt" is reported as locked.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use zbus::wire::{DynamicDeserialize, DynamicType};
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Variant};

use crate::{Attributes, KEY_LEN, Key, Lookup, SecretBackend, StoreError};

const DEST: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const LABEL: &str = "Zenith .cwasm cache key";

/// Upper bound for one whole lookup or store, connection setup included.
const OP_TIMEOUT: Duration = Duration::from_secs(2);

/// Wire form of a Secret Service secret: `(session, parameters, value, content_type)`.
type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

pub struct SecretService;

impl SecretBackend for SecretService {
    fn lookup(&self, attrs: &Attributes) -> Lookup {
        let attrs = attrs.clone();
        // Set as soon as the service reports a matching entry. From then on no
        // failure, a timeout included, may look like an absent keyring.
        let matched = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&matched);
        match bounded(OP_TIMEOUT, async move { lookup(&attrs, &seen).await }) {
            Ok(found) => found,
            Err(e) if matched.load(Ordering::Acquire) => Lookup::Unreadable(e),
            Err(e) => Lookup::Unreachable(e),
        }
    }

    fn store(&self, attrs: &Attributes, key: &Key) -> Result<(), StoreError> {
        let (attrs, key) = (attrs.clone(), *key);
        match bounded(OP_TIMEOUT, async move { store(&attrs, &key).await }) {
            Ok(res) => res,
            Err(e) => Err(StoreError::Unreachable(e)),
        }
    }
}

/// Drive `fut` on its own thread and runtime. The timer inside the runtime ends
/// a slow exchange cleanly; the channel timeout also covers anything that would
/// block the thread itself (that thread is then abandoned, never joined).
fn bounded<T: Send + 'static>(
    limit: Duration,
    fut: impl Future<Output = zbus::Result<T>> + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("zenith-keyring".into())
        .spawn(move || {
            let res = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
                .and_then(|rt| {
                    rt.block_on(async {
                        match tokio::time::timeout(limit, fut).await {
                            Ok(r) => r.map_err(|e| e.to_string()),
                            Err(_) => Err(format!("no answer within {} ms", limit.as_millis())),
                        }
                    })
                });
            let _ = tx.send(res);
        })
        .map_err(|e| format!("cannot start keyring thread: {e}"))?;
    match rx.recv_timeout(limit + Duration::from_millis(250)) {
        Ok(res) => res,
        Err(_) => Err(format!("no answer within {} ms", limit.as_millis())),
    }
}

async fn call<B, R>(
    conn: &Connection,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
) -> zbus::Result<R>
where
    B: serde::Serialize + DynamicType,
    R: for<'d> DynamicDeserialize<'d>,
{
    conn.call_method(Some(DEST), path, Some(iface), method, body)
        .await?
        .body()
        .deserialize()
}

/// Secret Service's "no object" path, returned in place of a prompt or collection.
fn is_none(path: &OwnedObjectPath) -> bool {
    path.as_str() == "/"
}

async fn open_session(conn: &Connection) -> zbus::Result<OwnedObjectPath> {
    let (_output, session): (OwnedVariant, OwnedObjectPath) = call(
        conn,
        SERVICE_PATH,
        SERVICE_IFACE,
        "OpenSession",
        &("plain", Variant::from("")),
    )
    .await?;
    Ok(session)
}

/// The default collection and whether it is locked; `None` when there is none.
async fn default_collection(conn: &Connection) -> zbus::Result<Option<(OwnedObjectPath, bool)>> {
    let path: OwnedObjectPath =
        call(conn, SERVICE_PATH, SERVICE_IFACE, "ReadAlias", &("default",)).await?;
    if is_none(&path) {
        return Ok(None);
    }
    let locked: OwnedVariant = call(
        conn,
        path.as_str(),
        "org.freedesktop.DBus.Properties",
        "Get",
        &(COLLECTION_IFACE, "Locked"),
    )
    .await?;
    Ok(Some((path, bool::try_from(locked)?)))
}

/// Unlock `objects` only if that needs no user interaction. Returns whether
/// they are all unlocked now.
async fn unlock_silently(conn: &Connection, objects: &[OwnedObjectPath]) -> zbus::Result<bool> {
    let (_unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        call(conn, SERVICE_PATH, SERVICE_IFACE, "Unlock", &(objects,)).await?;
    Ok(is_none(&prompt))
}

async fn lookup(attrs: &Attributes, matched: &AtomicBool) -> zbus::Result<Lookup> {
    let conn = Connection::session().await?;
    let (mut items, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
        call(&conn, SERVICE_PATH, SERVICE_IFACE, "SearchItems", &(attrs,)).await?;
    matched.store(!items.is_empty() || !locked.is_empty(), Ordering::Release);
    if !locked.is_empty() {
        if !unlock_silently(&conn, &locked).await? {
            return Ok(Lookup::Locked);
        }
        items.extend(locked);
    }
    if items.is_empty() {
        // Some providers hide items while their database is locked, so say
        // whether "no entry" can be trusted.
        let collection_locked = matches!(default_collection(&conn).await?, Some((_, true)));
        return Ok(Lookup::NotFound { collection_locked });
    }

    let session = open_session(&conn).await?;
    let secrets: HashMap<OwnedObjectPath, Secret> = call(
        &conn,
        SERVICE_PATH,
        SERVICE_IFACE,
        "GetSecrets",
        &(&items, &session),
    )
    .await?;
    // A match whose secret was withheld is not a missing entry.
    if items.iter().any(|item| !secrets.contains_key(item)) {
        return Ok(Lookup::Locked);
    }
    let mut found: Option<Key> = None;
    for (_, _, value, _) in secrets.values() {
        let Ok(key) = <Key>::try_from(value.as_slice()) else {
            return Ok(Lookup::Corrupt(format!("it is not {KEY_LEN} bytes long")));
        };
        if found.replace(key).is_some_and(|prev| prev != key) {
            return Ok(Lookup::Corrupt("several different entries exist".into()));
        }
    }
    Ok(found.map_or(Lookup::Locked, Lookup::Found))
}

async fn store(attrs: &Attributes, key: &Key) -> zbus::Result<Result<(), StoreError>> {
    let conn = Connection::session().await?;
    let Some((collection, locked)) = default_collection(&conn).await? else {
        return Ok(Err(StoreError::NoCollection));
    };
    if locked && !unlock_silently(&conn, std::slice::from_ref(&collection)).await? {
        return Ok(Err(StoreError::Locked));
    }
    let session = open_session(&conn).await?;
    let props: HashMap<&str, Variant<'_>> = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", Variant::from(LABEL)),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(attrs.clone()),
        ),
    ]);
    let secret: Secret = (
        session,
        Vec::new(),
        key.to_vec(),
        "application/octet-stream".into(),
    );
    let (_item, prompt): (OwnedObjectPath, OwnedObjectPath) = call(
        &conn,
        collection.as_str(),
        COLLECTION_IFACE,
        "CreateItem",
        &(props, secret, true),
    )
    .await?;
    Ok(if is_none(&prompt) {
        Ok(())
    } else {
        Err(StoreError::Locked)
    })
}

#[cfg(test)]
pub(crate) fn lock_default_collection() -> Result<(), String> {
    bounded(OP_TIMEOUT, async {
        let conn = Connection::session().await?;
        let (collection, _) = default_collection(&conn)
            .await?
            .ok_or_else(|| zbus::Error::Failure("no default collection".into()))?;
        let _: (Vec<OwnedObjectPath>, OwnedObjectPath) =
            call(&conn, SERVICE_PATH, SERVICE_IFACE, "Lock", &(vec![collection],)).await?;
        Ok(())
    })
}

/// Own the service name without ever answering a call. Dropping the returned
/// runtime releases the name.
#[cfg(test)]
pub(crate) fn own_name_silently() -> (tokio::runtime::Runtime, Connection) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let conn = rt.block_on(async {
        let conn = Connection::session().await.unwrap();
        conn.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "RequestName",
            &(DEST, 0u32),
        )
        .await
        .unwrap();
        conn
    });
    (rt, conn)
}
