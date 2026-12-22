#[cfg(unix)]
#[test]
fn cli_install_update_rollback_preserve_symlink_and_user_edits() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use zenith_pkg::archive::{PackInput, pack_bundle};
    use zenith_pkg::cwasm_meta::{blake3_hex, compute_aot_cache_key, sign_and_write_meta};
    use zenith_pkg::paths::{ensure_dir_mode, publish_file_if_absent};

    let dir = std::env::temp_dir().join(format!("zenith-cli-int-f05-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let data_home = dir.join("data");
    let cache_home = dir.join("cache");
    let bin_home = dir.join("bin");
    let src = dir.join("src");
    fs::create_dir_all(&data_home).unwrap();
    fs::create_dir_all(&cache_home).unwrap();
    fs::create_dir_all(&bin_home).unwrap();
    fs::create_dir_all(&src).unwrap();

    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let fake_compile = dir.join("fake-compile");
    fs::write(
        &fake_compile,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"--print-target-key\" ]; then\n  printf 'wasmtime_version=51.0.2\\nruntime_build=test\\narch={arch}\\nos={os}\\ncompat_hash=0123456789abcdef\\ncpu_features=none\\ncompile_flags=none\\n'\n  exit 0\nfi\nexit 1\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_compile, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_host = dir.join("fake-host");
    fs::write(&fake_host, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).unwrap();

    let keys = data_home.join("zenith").join("keys");
    ensure_dir_mode(&keys, 0o700).unwrap();
    let hmac_key = [0x5a; 32];
    publish_file_if_absent(&keys.join("cache.hmac"), &hmac_key, Some(0o600)).unwrap();

    let make_bundle = |ver: &str, cmd: &str, wasm_bytes: &[u8]| {
        let vsrc = src.join(ver);
        fs::create_dir_all(&vsrc).unwrap();
        let manifest_src = format!(
            "schema = 1\n[app]\nid = \"com.example.f05cli\"\nname = \"F05 CLI\"\nversion = \"{ver}\"\n[runtime]\nworld = \"desktop\"\nworker_memory_mib = 64\n[capabilities]\nprofile = \"strict\"\nclipboard = false\nworkers = false\n[integration]\ncommand = \"{cmd}\"\n"
        );
        let mpath = vsrc.join("manifest.toml");
        let wpath = vsrc.join("app.wasm");
        fs::write(&mpath, manifest_src).unwrap();
        fs::write(&wpath, wasm_bytes).unwrap();
        let b3 = blake3_hex(wasm_bytes);
        let bundle = dir.join(format!("f05cli-{ver}.zenith"));
        pack_bundle(&PackInput {
            manifest_path: &mpath,
            wasm_path: &wpath,
            assets_dir: None,
            output_path: &bundle,
            sign_key: None,
            pub_key: None,
        })
        .unwrap();

        let cache_key = compute_aot_cache_key(&b3, "test", "0123456789abcdef", arch, os, "none", "none");
        let aot_dir = cache_home.join("zenith").join("aot");
        fs::create_dir_all(&aot_dir).unwrap();
        let cwasm_path = aot_dir.join(format!("{cache_key}.cwasm"));
        let cwasm_payload = b"dummy-cwasm-payload";
        fs::write(&cwasm_path, cwasm_payload).unwrap();
        sign_and_write_meta(
            &cwasm_path,
            cwasm_payload,
            &hmac_key,
            true,
            true,
            false,
            "0123456789abcdef",
            &b3,
        )
        .unwrap();
        bundle
    };

    let b1 = make_bundle("1.0.0", "mycmd", b"\0asm\x01\x00\x00\x00v1");
    let b2_sym = make_bundle("2.0.0", "symcmd", b"\0asm\x01\x00\x00\x00v2");

    // 1. Pre-existing symlink at launcher destination on `install`.
    let target = dir.join("user-tool");
    fs::write(&target, b"#!/bin/sh\necho user-tool\n").unwrap();
    let sym = bin_home.join("mycmd");
    std::os::unix::fs::symlink(&target, &sym).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_zenith"))
        // Never touch the developer's keyring or home.
        .env("ZENITH_KEYRING", "off")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("XDG_BIN_HOME", &bin_home)
        .args([
            "install",
            "--yes",
            "--unsigned",
            "--zenith-compile",
            fake_compile.to_str().unwrap(),
            "--zenith-host",
            fake_host.to_str().unwrap(),
            b1.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(!out.status.success(), "install should fail on symlink collision");
    assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
    assert!(fs::symlink_metadata(&sym).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&sym).unwrap(), target);
    assert_eq!(fs::read_to_string(&target).unwrap(), "#!/bin/sh\necho user-tool\n");
    assert!(!data_home.join("applications").join("com.example.f05cli.desktop").exists());
    assert!(!data_home.join("zenith").join("apps").join("com.example.f05cli").join("state.toml").exists());
    assert!(!data_home.join("zenith").join("locks").join("com.example.f05cli.tx.toml").exists());

    // 2. Clean install succeeds after removing symlink.
    fs::remove_file(&sym).unwrap();
    let ok = Command::new(env!("CARGO_BIN_EXE_zenith"))
        // Never touch the developer's keyring or home.
        .env("ZENITH_KEYRING", "off")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("XDG_BIN_HOME", &bin_home)
        .args([
            "install",
            "--yes",
            "--unsigned",
            "--zenith-compile",
            fake_compile.to_str().unwrap(),
            "--zenith-host",
            fake_host.to_str().unwrap(),
            b1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ok.status.success(), "stderr: {}", String::from_utf8_lossy(&ok.stderr));

    // 3. Pre-existing symlink at new command destination on `update` leaves symlink AND v1 intact.
    let sym2 = bin_home.join("symcmd");
    std::os::unix::fs::symlink(&target, &sym2).unwrap();
    let upd_fail = Command::new(env!("CARGO_BIN_EXE_zenith"))
        // Never touch the developer's keyring or home.
        .env("ZENITH_KEYRING", "off")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("XDG_BIN_HOME", &bin_home)
        .args([
            "update",
            "--yes",
            "--unsigned",
            "--zenith-compile",
            fake_compile.to_str().unwrap(),
            "--zenith-host",
            fake_host.to_str().unwrap(),
            b2_sym.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!upd_fail.status.success());
    assert!(String::from_utf8_lossy(&upd_fail.stderr).contains("symlink"));
    assert!(fs::symlink_metadata(&sym2).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&sym2).unwrap(), target);
    assert!(!data_home.join("zenith").join("locks").join("com.example.f05cli.tx.toml").exists());

    // 4. Uninstall leaves stable lock file inode intact outside app_dir.
    let lock_file = data_home.join("zenith").join("locks").join("com.example.f05cli.lock");
    assert!(lock_file.exists());
    let uninst = Command::new(env!("CARGO_BIN_EXE_zenith"))
        // Never touch the developer's keyring or home.
        .env("ZENITH_KEYRING", "off")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("XDG_BIN_HOME", &bin_home)
        .args(["uninstall", "com.example.f05cli"])
        .output()
        .unwrap();
    assert!(uninst.status.success(), "stderr: {}", String::from_utf8_lossy(&uninst.stderr));
    assert!(!data_home.join("zenith").join("apps").join("com.example.f05cli").exists());
    assert!(lock_file.exists());

    let _ = fs::remove_dir_all(&dir);
}
