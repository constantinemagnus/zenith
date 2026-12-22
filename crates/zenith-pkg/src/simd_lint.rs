//! Warns about large components built without SIMD128.
//!
//! Cargo looks up `.cargo/config.toml` from the working directory, not from
//! `--manifest-path`, so building from elsewhere silently drops `+simd128`.

use wasmparser::{OperatorsReader, Parser, Payload};

/// Small components rarely have hot loops worth vectorising.
const MIN_COMPONENT_BYTES: usize = 256 * 1024;

/// Opcode prefix shared by all v128 instructions, relaxed SIMD included.
const SIMD_PREFIX: u8 = 0xfd;

/// Count v128 instructions in every core module, however deeply nested.
fn count_simd_ops(wasm: &[u8]) -> wasmparser::Result<u64> {
    let mut count = 0;
    let mut scan = |mut ops: OperatorsReader| -> wasmparser::Result<()> {
        while !ops.eof() {
            let opcode = usize::try_from(ops.original_position())
                .ok()
                .and_then(|at| wasm.get(at));
            count += u64::from(opcode == Some(&SIMD_PREFIX));
            ops.read()?;
        }
        Ok(())
    };
    for payload in Parser::new(0).parse_all(wasm) {
        match payload? {
            Payload::CodeSectionEntry(body) => scan(body.get_operators_reader()?)?,
            // The only constant expressions that can hold a v128.
            Payload::GlobalSection(globals) => {
                for global in globals {
                    scan(global?.init_expr.get_operators_reader())?;
                }
            }
            _ => {}
        }
    }
    Ok(count)
}

/// The warning to print for `wasm`, or `None` if it is small or uses SIMD.
pub fn missing_simd_warning(wasm: &[u8]) -> Result<Option<String>, String> {
    if wasm.len() <= MIN_COMPONENT_BYTES || count_simd_ops(wasm).map_err(|e| e.to_string())? > 0 {
        return Ok(None);
    }
    Ok(Some(format!(
        "
zenith: WARNING: this {} KiB component contains no SIMD (v128) instructions.
  If the crate enables `+simd128` in its `.cargo/config.toml`, that setting was not applied:
  Cargo reads `.cargo/config.toml` relative to the working directory, so
  `cargo build --manifest-path <crate>/Cargo.toml` run from elsewhere silently drops it.
  Fix: `cd` into the crate, run `cargo build --release --target wasm32-wasip3` there, and pack again.
",
        wasm.len() / 1024
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb(mut n: usize, out: &mut Vec<u8>) {
        while n >= 0x80 {
            out.push(n as u8 | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }

    fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
        out.push(id);
        leb(body.len(), out);
        out.extend_from_slice(body);
    }

    /// Core module with one `() -> ()` function: `i32.const 0xfd; drop`, plus
    /// `v128.const 0; drop` if `simd`.
    fn module(simd: bool) -> Vec<u8> {
        let mut code = vec![0x00, 0x41, 0xfd, 0x01, 0x1a];
        if simd {
            code.extend([0xfd, 0x0c]);
            code.extend([0; 16]);
            code.push(0x1a);
        }
        code.push(0x0b);
        let mut entry = vec![1];
        leb(code.len(), &mut entry);
        entry.extend(code);
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(1, &[1, 0x60, 0, 0], &mut m);
        section(3, &[1, 0], &mut m);
        section(10, &entry, &mut m);
        m
    }

    /// Component holding `modules`, padded with a custom section.
    fn component(modules: &[Vec<u8>], nested: Option<Vec<u8>>, pad: usize) -> Vec<u8> {
        let mut c = b"\0asm\x0d\0\x01\0".to_vec();
        for m in modules {
            section(1, m, &mut c);
        }
        if let Some(n) = nested {
            section(4, &n, &mut c);
        }
        let mut custom = vec![1, b'p'];
        custom.resize(pad + 2, 0);
        section(0, &custom, &mut c);
        c
    }

    const BIG: usize = MIN_COMPONENT_BYTES;

    #[test]
    fn warns_only_for_large_components_without_simd() {
        let warning = missing_simd_warning(&component(&[module(false)], None, BIG)).unwrap().unwrap();
        for needle in ["--manifest-path", ".cargo/config.toml", "`cd`", "+simd128"] {
            assert!(warning.contains(needle), "{needle} missing from: {warning}");
        }
        assert_eq!(missing_simd_warning(&component(&[module(true)], None, BIG)), Ok(None));
        assert_eq!(missing_simd_warning(&component(&[module(false)], None, 100)), Ok(None));
    }

    #[test]
    fn counts_every_module_and_only_opcodes() {
        // The 0xfd immediate of `i32.const` is not an opcode.
        assert_eq!(count_simd_ops(&component(&[module(false)], None, 0)).unwrap(), 0);
        assert_eq!(count_simd_ops(&component(&[module(true), module(false), module(true)], None, 0)).unwrap(), 2);
        let inner = component(&[module(true)], None, 0);
        let nested = component(&[module(false)], Some(inner), BIG);
        assert_eq!(count_simd_ops(&nested).unwrap(), 1);
        assert_eq!(missing_simd_warning(&nested), Ok(None));
    }

    #[test]
    fn counts_global_initializers() {
        // One immutable v128 global: `v128.const 0; end`.
        let mut body = vec![1, 0x7b, 0, 0xfd, 0x0c];
        body.extend([0; 16]);
        body.push(0x0b);
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        section(6, &body, &mut m);
        assert_eq!(count_simd_ops(&component(&[m], None, 0)).unwrap(), 1);
    }

    #[test]
    fn unparsable_input_is_an_error_not_a_warning() {
        assert!(missing_simd_warning(&vec![0; BIG + 1]).is_err());
    }
}
