use std::fs;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

use zenith_pkg::cwasm_meta::{Fnv1a64, WASMTIME_VERSION, blake3_hex, sign_and_write_meta};
use zenith_pkg::paths::{data_dir, write_file_atomic};
use wasmtime::{Config, Engine, OptLevel, Result, bail};

/// Windows always needs native unwind info: on Win64 every non-leaf function must
/// have `.pdata`/`.xdata` entries, or SEH (and with it Wasmtime's trap handling)
/// cannot unwind through compiled code. Elsewhere it only helps debuggers.
const fn should_enable_native_unwind_info(debug_symbols: bool, is_windows: bool) -> bool {
    debug_symbols || is_windows
}

#[cfg(windows)]
const _: () = assert!(should_enable_native_unwind_info(false, true));

fn build_engine(epoch_interruption: bool, debug_symbols: bool) -> Result<(Engine, bool)> {
    let native_unwind_info = should_enable_native_unwind_info(debug_symbols, cfg!(windows));
    let mut config = Config::new();
    config.cranelift_opt_level(OptLevel::Speed);
    config.wasm_simd(true);
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.epoch_interruption(epoch_interruption);
    config.generate_address_map(debug_symbols);
    config.native_unwind_info(native_unwind_info);
    config.debug_info(false);
    config.debug_symbols(debug_symbols);

    let engine = Engine::new(&config)?;
    Ok((engine, native_unwind_info))
}

fn compat_hash_hex(engine: &Engine) -> String {
    let mut compat_hasher = Fnv1a64::new();
    engine
        .precompile_compatibility_hash()
        .hash(&mut compat_hasher);
    format!("{:016x}", compat_hasher.finish())
}

fn cpu_features_summary() -> String {
    let mut feats: Vec<&str> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        for (name, present) in [
            ("sse4.2", std::arch::is_x86_feature_detected!("sse4.2")),
            ("popcnt", std::arch::is_x86_feature_detected!("popcnt")),
            ("bmi1", std::arch::is_x86_feature_detected!("bmi1")),
            ("bmi2", std::arch::is_x86_feature_detected!("bmi2")),
            ("lzcnt", std::arch::is_x86_feature_detected!("lzcnt")),
            ("fma", std::arch::is_x86_feature_detected!("fma")),
            ("avx", std::arch::is_x86_feature_detected!("avx")),
            ("avx2", std::arch::is_x86_feature_detected!("avx2")),
            ("avx512f", std::arch::is_x86_feature_detected!("avx512f")),
        ] {
            if present {
                feats.push(name);
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        for (name, present) in [
            ("neon", std::arch::is_aarch64_feature_detected!("neon")),
            ("fp", std::arch::is_aarch64_feature_detected!("fp")),
            ("crc", std::arch::is_aarch64_feature_detected!("crc")),
            ("lse", std::arch::is_aarch64_feature_detected!("lse")),
        ] {
            if present {
                feats.push(name);
            }
        }
    }
    if feats.is_empty() {
        "default".to_string()
    } else {
        feats.join(",")
    }
}

fn compile_flags_string(
    epoch_interruption: bool,
    debug_symbols: bool,
    native_unwind_info: bool,
) -> String {
    format!(
        "opt=speed,simd=true,epoch={epoch_interruption},async=true,debug={debug_symbols},unwind={native_unwind_info}"
    )
}

fn runtime_build_string() -> String {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    format!("zenith-compile-{}+{profile}", env!("CARGO_PKG_VERSION"))
}

fn usage() -> &'static str {
    "Usage: zenith-compile <input.wasm> [-o <output.cwasm>] [--no-epoch] [--debug]\n\
     \x20      zenith-compile --print-target-key [--no-epoch] [--debug]"
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut epoch_interruption = true;
    let mut debug_symbols = false;
    let mut print_target_key = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-o" | "--output" => {
                let p = args.next().ok_or_else(|| {
                    wasmtime::format_err!("missing path after {arg}\n{}", usage())
                })?;
                output = Some(PathBuf::from(p));
            }
            "--no-epoch" => {
                epoch_interruption = false;
            }
            "--debug" => {
                debug_symbols = true;
            }
            "--print-target-key" => {
                print_target_key = true;
            }
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other if !other.starts_with('-') && input.is_none() => {
                input = Some(PathBuf::from(other));
            }
            other => {
                bail!("unexpected argument: {other}\n{}", usage());
            }
        }
    }

    let (engine, native_unwind_info) = build_engine(epoch_interruption, debug_symbols)?;
    let compat_hash = compat_hash_hex(&engine);

    if print_target_key {
        let runtime_build = runtime_build_string();
        let cpu_features = cpu_features_summary();
        let compile_flags =
            compile_flags_string(epoch_interruption, debug_symbols, native_unwind_info);
        print!(
            "wasmtime_version={WASMTIME_VERSION}\n\
             runtime_build={runtime_build}\n\
             arch={}\n\
             os={}\n\
             compat_hash={compat_hash}\n\
             cpu_features={cpu_features}\n\
             compile_flags={compile_flags}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
        );
        return Ok(());
    }

    let input = input.ok_or_else(|| wasmtime::format_err!("missing input.wasm\n{}", usage()))?;
    let output = output.unwrap_or_else(|| input.with_extension("cwasm"));

    let wasm_bytes = fs::read(&input)?;
    let wasm_blake3 = blake3_hex(&wasm_bytes);
    let cwasm_bytes = engine.precompile_component(&wasm_bytes)?;

    write_file_atomic(&output, &cwasm_bytes, Some(0o644))?;

    let key = zenith_keystore::load_or_create(&data_dir()?)?;
    let meta_path = sign_and_write_meta(
        &output,
        &cwasm_bytes,
        &key,
        epoch_interruption,
        true,
        debug_symbols,
        &compat_hash,
        &wasm_blake3,
    )?;

    eprintln!(
        "zenith-compile: {} ({} bytes) -> {} ({} bytes), debug={debug_symbols}, compat_hash={compat_hash}, wasm_blake3={wasm_blake3}, meta={}",
        input.display(),
        wasm_bytes.len(),
        output.display(),
        cwasm_bytes.len(),
        meta_path.display(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_always_enables_native_unwind_info() {
        assert!(should_enable_native_unwind_info(false, true));
        assert!(should_enable_native_unwind_info(true, true));
    }

    #[test]
    fn unix_enables_native_unwind_info_only_with_debug_symbols() {
        assert!(!should_enable_native_unwind_info(false, false));
        assert!(should_enable_native_unwind_info(true, false));
    }

    #[test]
    fn build_engine_applies_the_platform_rule() {
        for debug_symbols in [false, true] {
            let (_, unwind) = build_engine(true, debug_symbols).unwrap();
            assert_eq!(unwind, debug_symbols || cfg!(windows));
        }
    }
}
