//! File I/O and passphrase prompts for the keys defined in [`crate::zsig`].

use std::io::{self, Read};
use std::path::Path;

pub use zeroize::Zeroizing;

use crate::cwasm_meta::open_regular_nofollow_read;
use crate::paths::{write_file_atomic, write_file_new};
pub use crate::zsig::{PublicKey, SigningKey, Suite};
use crate::zsig::{
    MAX_ZKEY_FILE_BYTES, MAX_ZPUB_FILE_BYTES, encode_zkey_encrypted, encode_zkey_unencrypted,
    encode_zpub, parse_zkey_bytes, parse_zpub_bytes,
};
use crate::{PkgError, Result};

/// Generate a key pair and write it as `.zkey` and `.zpub`. Without a passphrase, or with an
/// empty one, the secret key is stored unencrypted.
pub fn generate_keypair_files(
    secret_path: &Path,
    pub_path: &Path,
    suite: Suite,
    password: Option<&Zeroizing<String>>,
    force: bool,
) -> Result<PublicKey> {
    if !force {
        for (what, path) in [("secret", secret_path), ("public", pub_path)] {
            if path.symlink_metadata().is_ok() {
                return Err(PkgError::Signing(format!(
                    "{what} key `{}` already exists (pass --force to overwrite)",
                    path.display()
                )));
            }
        }
    }

    let sk = SigningKey::generate(suite)?;
    let zkey = match password {
        Some(pw) if !pw.is_empty() => Zeroizing::new(encode_zkey_encrypted(&sk, pw.as_str())?),
        _ => encode_zkey_unencrypted(&sk),
    };
    let zpub = encode_zpub(sk.public_key());

    if force {
        write_file_atomic(secret_path, zkey.as_bytes(), Some(0o600))?;
        write_file_atomic(pub_path, zpub.as_bytes(), Some(0o644))?;
    } else {
        write_file_new(secret_path, zkey.as_bytes(), Some(0o600))?;
        if let Err(e) = write_file_new(pub_path, zpub.as_bytes(), Some(0o644)) {
            let _ = std::fs::remove_file(secret_path);
            return Err(e);
        }
    }

    Ok(sk.public_key().clone())
}

/// Load a `.zkey`. Without a passphrase, an encrypted one is [`PkgError::EncryptedKey`], so
/// callers can find out whether to prompt.
pub fn load_secret_key(path: &Path, password: Option<&Zeroizing<String>>) -> Result<SigningKey> {
    let bytes = read_small_file(path, "secret key", MAX_ZKEY_FILE_BYTES)?;
    parse_zkey_bytes(&bytes, password.map(|p| p.as_str())).map_err(|e| in_file(path, e))
}

pub fn load_public_key_file(path: &Path) -> Result<PublicKey> {
    let bytes = read_small_file(path, "public key", MAX_ZPUB_FILE_BYTES)?;
    parse_zpub_bytes(&bytes).map_err(|e| in_file(path, e))
}

/// Say which of several key files is bad.
fn in_file(path: &Path, e: PkgError) -> PkgError {
    match e {
        PkgError::Signing(msg) => PkgError::Signing(format!("`{}`: {msg}", path.display())),
        other => other,
    }
}

/// Read a regular file of at most `max` bytes without following a link at `path`. The bytes
/// are wiped on drop.
pub(crate) fn read_small_file(path: &Path, what: &str, max: u64) -> Result<Zeroizing<Vec<u8>>> {
    let failed = |why: &dyn std::fmt::Display| {
        PkgError::Signing(format!("cannot read {what} `{}`: {why}", path.display()))
    };
    let file = open_regular_nofollow_read(path).map_err(|e| match e {
        PkgError::Io(e) => failed(&e),
        PkgError::MetaVerify(_) => failed(&"not a regular file"),
        other => other,
    })?;
    // Room for everything up front: a growing buffer would leave unwiped copies behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(max as usize + 1));
    file.take(max + 1).read_to_end(&mut bytes).map_err(|e| failed(&e))?;
    if bytes.len() as u64 > max {
        return Err(PkgError::LimitExceeded(format!(
            "{what} `{}` exceeds {max} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Read one line without its line ending. It is trimmed in place, because a trimmed copy
/// would leave the original unwiped.
fn read_passphrase_line(stdin: &io::Stdin) -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    stdin.read_line(&mut line)?;
    trim_line_ending(&mut line);
    Ok(line)
}

fn trim_line_ending(line: &mut String) {
    while line.ends_with(['\r', '\n']) {
        line.pop();
    }
}

/// Read a password from stdin, disabling terminal echo when stdin is a TTY/console.
pub fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Write};

    eprint!("{prompt}");
    let _ = io::stderr().flush();

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Ok(read_passphrase_line(&stdin)?);
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stdin.as_raw_fd();
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is stdin and `orig` is a valid pointer to termios storage.
        let got = unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) };
        if got != 0 {
            let line = read_passphrase_line(&stdin)?;
            eprintln!();
            return Ok(line);
        }
        // SAFETY: initialized by successful `tcgetattr` above.
        let orig = unsafe { orig.assume_init() };
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        // SAFETY: valid fd and initialized termios struct.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
        let line = read_passphrase_line(&stdin);
        // SAFETY: restore original terminal attributes unconditionally.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
        eprintln!();
        Ok(line?)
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

        let line = read_passphrase_line(&stdin);
        drop(guard);
        // Only a console without echo swallowed the user's own line break.
        if console.is_some() {
            eprintln!();
        }
        Ok(line?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let line = read_passphrase_line(&stdin)?;
        eprintln!();
        Ok(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zenith-sign-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn keypair_files_unencrypted_and_encrypted_roundtrip() {
        let dir = make_temp_dir("roundtrip");
        let password = |p: &str| Zeroizing::new(p.to_string());
        let paths = |name: &str| (dir.join(format!("{name}.zkey")), dir.join(format!("{name}.zpub")));
        let generate = |name: &str, pw: Option<&Zeroizing<String>>, force| {
            let (sk, pk) = paths(name);
            generate_keypair_files(&sk, &pk, Suite::Ed25519, pw, force)
        };

        // An empty passphrase means none.
        for (name, pw) in [("none", None), ("empty", Some(password("")))] {
            let public = generate(name, pw.as_ref(), false).unwrap();
            let (sk, pk) = paths(name);
            assert_eq!(load_public_key_file(&pk).unwrap(), public);
            assert_eq!(load_secret_key(&sk, None).unwrap().public_key(), &public);
        }

        let public = generate("enc", Some(&password("hunter2")), false).unwrap();
        let (sk, pk) = paths("enc");
        assert_eq!(load_public_key_file(&pk).unwrap(), public);
        assert!(matches!(load_secret_key(&sk, None), Err(PkgError::EncryptedKey)));
        let loaded = load_secret_key(&sk, Some(&password("hunter2"))).unwrap();
        assert_eq!(loaded.public_key(), &public);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&sk).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Either existing file is enough to refuse, and nothing changes.
        let before = fs::read(&pk).unwrap();
        assert!(generate("enc", None, false).is_err());
        assert!(matches!(load_secret_key(&sk, None), Err(PkgError::EncryptedKey)));
        fs::remove_file(&sk).unwrap();
        assert!(generate("enc", None, false).is_err());
        assert!(!sk.exists());
        assert_eq!(fs::read(&pk).unwrap(), before);

        let replaced = generate("enc", None, true).unwrap();
        assert_ne!(replaced, public);
        assert_eq!(load_secret_key(&sk, None).unwrap().public_key(), &replaced);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_files_must_be_small_regular_files() {
        let dir = make_temp_dir("files");
        let big = dir.join("big");
        fs::write(&big, vec![b'#'; MAX_ZKEY_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(load_secret_key(&big, None), Err(PkgError::LimitExceeded(_))));
        fs::write(&big, vec![b'#'; MAX_ZPUB_FILE_BYTES as usize + 1]).unwrap();
        assert!(matches!(load_public_key_file(&big), Err(PkgError::LimitExceeded(_))));

        // Errors name the file, because several can be given.
        fs::write(&big, "garbage").unwrap();
        let name = big.display().to_string();
        assert!(load_secret_key(&big, None).unwrap_err().to_string().contains(&name));
        assert!(load_public_key_file(&big).unwrap_err().to_string().contains(&name));

        // Exactly at the limit, and the buffer never grew.
        fs::write(&big, vec![b'#'; MAX_ZKEY_FILE_BYTES as usize]).unwrap();
        let bytes = read_small_file(&big, "file", MAX_ZKEY_FILE_BYTES).unwrap();
        assert_eq!(bytes.len() as u64, MAX_ZKEY_FILE_BYTES);
        assert_eq!(bytes.capacity() as u64, MAX_ZKEY_FILE_BYTES + 1);

        #[cfg(unix)]
        {
            let (sk, pk) = (dir.join("a.zkey"), dir.join("a.zpub"));
            generate_keypair_files(&sk, &pk, Suite::Ed25519, None, false).unwrap();
            let (sk_link, pk_link) = (dir.join("sk-link"), dir.join("pk-link"));
            std::os::unix::fs::symlink(&sk, &sk_link).unwrap();
            std::os::unix::fs::symlink(&pk, &pk_link).unwrap();
            assert!(matches!(load_secret_key(&sk_link, None), Err(PkgError::Signing(_))));
            assert!(matches!(load_public_key_file(&pk_link), Err(PkgError::Signing(_))));
            assert!(matches!(load_secret_key(&dir, None), Err(PkgError::Signing(_))));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_line_ending_is_trimmed_from_a_passphrase() {
        for (line, want) in [(" pw \r\n", " pw "), ("pw\n", "pw"), ("pw", "pw"), ("\n", "")] {
            let mut line = line.to_string();
            trim_line_ending(&mut line);
            assert_eq!(line, want);
        }
    }
}
