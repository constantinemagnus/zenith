//! `zenith pack` prints the SIMD lint on stderr and still succeeds.

use std::fs;
use std::process::{Command, Output};

fn pack(tag: &str, wasm: &[u8]) -> Output {
    let dir = std::env::temp_dir().join(format!("zenith-cli-simd-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("manifest.toml"),
        "schema = 1\n[app]\nid = \"com.example.simd\"\nname = \"Simd\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    fs::write(dir.join("app.wasm"), wasm).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_zenith"))
        .env("ZENITH_KEYRING", "off")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .arg("pack")
        .arg(&dir)
        .arg("-o")
        .arg(dir.join("out.zenith"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(dir.join("out.zenith").is_file());
    let _ = fs::remove_dir_all(&dir);
    out
}

/// An empty component padded with one custom section.
fn padded_component(pad: u32) -> Vec<u8> {
    let mut c = b"\0asm\x0d\0\x01\0\0".to_vec();
    let len = pad + 2;
    // Fixed-width 5-byte LEB128.
    c.extend((0..5).map(|i| ((len >> (7 * i)) & 0x7f) as u8 | if i < 4 { 0x80 } else { 0 }));
    c.extend([1, b'p']);
    c.resize(c.len() + pad as usize, 0);
    c
}

#[test]
fn large_component_without_simd_warns_and_packs() {
    let err = String::from_utf8(pack("warn", &padded_component(300 * 1024)).stderr).unwrap();
    assert!(err.contains("WARNING") && err.contains("--manifest-path"), "{err}");
}

#[test]
fn small_component_is_silent() {
    assert!(pack("small", &padded_component(1024)).stderr.is_empty());
}

#[test]
fn unparsable_module_only_adds_a_note() {
    let mut wasm = padded_component(300 * 1024);
    wasm.push(0xff);
    let err = String::from_utf8(pack("bad", &wasm).stderr).unwrap();
    assert!(err.contains("SIMD check skipped") && !err.contains("WARNING"), "{err}");
}
