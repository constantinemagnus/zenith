use std::io::Cursor;
use std::path::Path;

use minisign::{KeyAlgorithm, KeyPair, PublicKey, PublicKeyBox, SecretKey, SecretKeyBox, SignatureBox};

use crate::paths::{write_file_atomic, write_file_new};
use crate::{PkgError, Result};

const UNTRUSTED_COMMENT: &str = "zenith package signature";

/// Generate an Ed25519 minisign keypair and write the secret and public key boxes to disk.
/// Returns the deterministic publisher fingerprint (BLAKE3 hex of canonical public key bytes).
pub fn generate_keypair_files(
    secret_path: &Path,
    pub_path: &Path,
    password: Option<String>,
    force: bool,
) -> Result<String> {
    if !force {
        if secret_path.symlink_metadata().is_ok() {
            return Err(PkgError::Signing(format!(
                "secret key `{}` already exists (pass --force to overwrite)",
                secret_path.display()
            )));
        }
        if pub_path.symlink_metadata().is_ok() {
            return Err(PkgError::Signing(format!(
                "public key `{}` already exists (pass --force to overwrite)",
                pub_path.display()
            )));
        }
    }

    let kp = match password {
        Some(pw) if !pw.is_empty() => {
            KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some(pw))
        }
        _ => KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519),
    }
    .map_err(|e| PkgError::Signing(format!("keygen failed: {e}")))?;

    let sk_box = kp
        .sk
        .to_box(Some("zenith publisher secret key"))
        .map_err(|e| PkgError::Signing(format!("failed to serialize secret key: {e}")))?;
    let pk_box = kp
        .pk
        .to_box()
        .map_err(|e| PkgError::Signing(format!("failed to serialize public key: {e}")))?;

    let sk_str = sk_box.into_string();
    let pk_str = pk_box.into_string();

    if force {
        write_file_atomic(secret_path, sk_str.as_bytes(), Some(0o600))?;
        write_file_atomic(pub_path, pk_str.as_bytes(), Some(0o644))?;
    } else {
        write_file_new(secret_path, sk_str.as_bytes(), Some(0o600))?;
        if let Err(e) = write_file_new(pub_path, pk_str.as_bytes(), Some(0o644)) {
            let _ = std::fs::remove_file(secret_path);
            return Err(e);
        }
    }

    Ok(publisher_fingerprint(&kp.pk))
}

pub fn load_secret_key(path: &Path, password: Option<String>) -> Result<SecretKey> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        PkgError::Signing(format!("failed to read secret key `{}`: {e}", path.display()))
    })?;
    let sk_box = SecretKeyBox::from_string(&raw).map_err(|e| {
        PkgError::Signing(format!("invalid secret key `{}`: {e}", path.display()))
    })?;

    let sk = match password {
        None => SecretKey::from_unencrypted_box(sk_box).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("might be encrypted") {
                PkgError::EncryptedKey
            } else {
                PkgError::Signing(format!("failed to load secret key `{}`: {msg}", path.display()))
            }
        })?,
        Some(pw) => SecretKey::from_box(sk_box, Some(pw)).map_err(|e| {
            PkgError::Signing(format!("failed to decrypt secret key `{}`: {e}", path.display()))
        })?,
    };

    if sk.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(PkgError::Signing(format!(
            "unsupported key algorithm `{}` (expected Ed25519)",
            sk.algorithm()
        )));
    }
    Ok(sk)
}

pub fn load_public_key_file(path: &Path) -> Result<PublicKey> {
    let pk = PublicKey::from_file(path)
        .map_err(|e| PkgError::Signing(format!("failed to load public key `{}`: {e}", path.display())))?;
    ensure_ed25519_pk(&pk)?;
    Ok(pk)
}

pub fn load_public_key_str(s: &str) -> Result<PublicKey> {
    let pk_box = PublicKeyBox::from_string(s)
        .map_err(|e| PkgError::Signing(format!("invalid public key: {e}")))?;
    let pk = pk_box
        .into_public_key()
        .map_err(|e| PkgError::Signing(format!("invalid public key: {e}")))?;
    ensure_ed25519_pk(&pk)?;
    Ok(pk)
}

pub fn public_key_box_string(pk: &PublicKey) -> Result<String> {
    Ok(pk
        .to_box()
        .map_err(|e| PkgError::Signing(format!("failed to encode public key: {e}")))?
        .into_string())
}

pub fn ensure_ed25519_pk(pk: &PublicKey) -> Result<()> {
    if pk.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(PkgError::Signing(format!(
            "unsupported public key algorithm `{}` (expected Ed25519)",
            pk.algorithm()
        )));
    }
    Ok(())
}

/// Deterministic publisher key fingerprint: lowercase BLAKE3 hex of canonical `PublicKey::to_bytes()`.
pub fn publisher_fingerprint(pk: &PublicKey) -> String {
    blake3::hash(&pk.to_bytes()).to_hex().to_string()
}

pub fn trusted_comment(app_id: &str, version: &str, content_blake3: &str) -> String {
    format!("zenith-pkg-v1 app_id={app_id} version={version} blake3={content_blake3}")
}

pub fn sign_content_digest(
    sk: &SecretKey,
    pk: Option<&PublicKey>,
    content_digest: &[u8],
    app_id: &str,
    version: &str,
    content_blake3: &str,
) -> Result<SignatureBox> {
    if sk.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(PkgError::Signing(format!(
            "unsupported secret key algorithm `{}` (expected Ed25519)",
            sk.algorithm()
        )));
    }
    let comment = trusted_comment(app_id, version, content_blake3);
    minisign::sign(
        pk,
        sk,
        Cursor::new(content_digest),
        Some(&comment),
        Some(UNTRUSTED_COMMENT),
    )
    .map_err(|e| PkgError::Signing(format!("signing failed: {e}")))
}

pub fn verify_content_digest(
    pk: &PublicKey,
    sig_box: &SignatureBox,
    content_digest: &[u8],
    expected_app_id: &str,
    expected_version: &str,
    expected_content_blake3: &str,
) -> Result<String> {
    ensure_ed25519_pk(pk)?;
    if sig_box.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(PkgError::Signing(format!(
            "unsupported signature algorithm `{}` (expected Ed25519)",
            sig_box.algorithm()
        )));
    }

    minisign::verify(pk, sig_box, Cursor::new(content_digest), true, false, false)
        .map_err(|e| PkgError::Signing(format!("signature verification failed: {e}")))?;

    let actual_comment = sig_box
        .trusted_comment()
        .map_err(|e| PkgError::Signing(format!("missing trusted comment: {e}")))?;
    let expected_comment = trusted_comment(expected_app_id, expected_version, expected_content_blake3);
    if actual_comment != expected_comment {
        return Err(PkgError::Signing(format!(
            "trusted comment mismatch: expected `{expected_comment}`, got `{actual_comment}`"
        )));
    }

    Ok(actual_comment)
}

/// Read a password from stdin, disabling terminal echo when stdin is a TTY/console.
pub fn prompt_password(prompt: &str) -> Result<String> {
    use std::io::{self, BufRead, IsTerminal, Write};

    eprint!("{prompt}");
    let _ = io::stderr().flush();

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stdin.as_raw_fd();
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is stdin and `orig` is a valid pointer to termios storage.
        let got = unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) };
        if got != 0 {
            let mut line = String::new();
            stdin.lock().read_line(&mut line)?;
            eprintln!();
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
        // SAFETY: initialized by successful `tcgetattr` above.
        let orig = unsafe { orig.assume_init() };
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        // SAFETY: valid fd and initialized termios struct.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
        let mut line = String::new();
        let res = stdin.lock().read_line(&mut line);
        // SAFETY: restore original terminal attributes unconditionally.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
        eprintln!();
        res?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Console::{
            CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
            SetConsoleMode,
        };

        struct ConsoleEchoGuard {
            handle: HANDLE,
            orig_mode: CONSOLE_MODE,
        }
        impl Drop for ConsoleEchoGuard {
            fn drop(&mut self) {
                // SAFETY: `self.handle` was obtained from `GetStdHandle(STD_INPUT_HANDLE)`
                // and `self.orig_mode` was retrieved by `GetConsoleMode`.
                let _ = unsafe { SetConsoleMode(self.handle, self.orig_mode) };
            }
        }

        // SAFETY: `STD_INPUT_HANDLE` is a valid standard-handle selector.
        let console = unsafe { GetStdHandle(STD_INPUT_HANDLE) }.ok().and_then(|handle| {
            if handle.is_invalid() {
                return None;
            }
            let mut orig_mode = CONSOLE_MODE(0);
            // SAFETY: `handle` is valid and `orig_mode` is a valid out-pointer.
            unsafe { GetConsoleMode(handle, &mut orig_mode) }.ok()?;
            Some((handle, orig_mode))
        });
        // Not a console: nothing echoes, so just read. But never read a passphrase from
        // a console that keeps showing it.
        let guard = match console {
            None => None,
            Some((handle, orig_mode)) => {
                let noecho = CONSOLE_MODE(orig_mode.0 & !ENABLE_ECHO_INPUT.0);
                // SAFETY: `handle` is a valid console input handle.
                if let Err(e) = unsafe { SetConsoleMode(handle, noecho) } {
                    eprintln!();
                    return Err(PkgError::Signing(format!(
                        "cannot hide the passphrase on this console: {e}"
                    )));
                }
                Some(ConsoleEchoGuard { handle, orig_mode })
            }
        };

        let mut line = String::new();
        let res = stdin.lock().read_line(&mut line);
        drop(guard);
        eprintln!();
        res?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        eprintln!();
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify() {
        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let digest = b"zenith-pkg-v1\nmanifest.toml\x0010\0abcd\n";
        let hash = blake3::hash(digest).to_hex().to_string();

        let sig = sign_content_digest(&kp.sk, Some(&kp.pk), digest, "com.example.a", "1.0.0", &hash).unwrap();
        let comment = verify_content_digest(&kp.pk, &sig, digest, "com.example.a", "1.0.0", &hash).unwrap();
        assert!(comment.contains("app_id=com.example.a"));

        // Tampered digest rejected
        assert!(verify_content_digest(&kp.pk, &sig, b"tampered", "com.example.a", "1.0.0", &hash).is_err());
        // App ID mismatch rejected
        assert!(verify_content_digest(&kp.pk, &sig, digest, "com.example.b", "1.0.0", &hash).is_err());
        // Version mismatch rejected
        assert!(verify_content_digest(&kp.pk, &sig, digest, "com.example.a", "2.0.0", &hash).is_err());

        // Different key rejected
        let other = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        assert!(verify_content_digest(&other.pk, &sig, digest, "com.example.a", "1.0.0", &hash).is_err());
    }

    #[test]
    fn keypair_files_unencrypted_and_encrypted_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zenith-sign-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sk_u = dir.join("unenc.key");
        let pk_u = dir.join("unenc.pub");
        let fp_u = generate_keypair_files(&sk_u, &pk_u, None, false).unwrap();
        assert!(generate_keypair_files(&sk_u, &pk_u, None, false).is_err());

        let loaded_sk = load_secret_key(&sk_u, None).unwrap();
        let loaded_pk = load_public_key_file(&pk_u).unwrap();
        assert_eq!(publisher_fingerprint(&loaded_pk), fp_u);
        assert_eq!(
            publisher_fingerprint(&PublicKey::from_secret_key(&loaded_sk).unwrap()),
            fp_u
        );

        let sk_e = dir.join("enc.key");
        let pk_e = dir.join("enc.pub");
        let fp_e = generate_keypair_files(&sk_e, &pk_e, Some("hunter2".into()), false).unwrap();
        assert!(matches!(
            load_secret_key(&sk_e, None),
            Err(PkgError::EncryptedKey)
        ));
        assert!(load_secret_key(&sk_e, Some("wrong".into())).is_err());
        let loaded_sk_e = load_secret_key(&sk_e, Some("hunter2".into())).unwrap();
        assert_eq!(
            publisher_fingerprint(&PublicKey::from_secret_key(&loaded_sk_e).unwrap()),
            fp_e
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
