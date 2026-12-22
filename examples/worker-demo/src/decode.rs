//! Worker-side procedural HDR tile "decode": a domain-warped fBm nebula with
//! emissive filaments and point stars, evaluated over one 2048×2048 virtual
//! image so the 4×4 grid of 512×512 tiles joins seamlessly.
//!
//! Pure Rust, no allocation per texel, uniform cost per texel (so a parallel
//! 16-tile decode scales cleanly with worker count). Output is `Rgba16Float`
//! little-endian, row-major, `TILE_SIZE * TEXEL_BYTES` bytes per row.

use half::f16;

pub const GRID: u32 = 4;
pub const TILE_COUNT: u32 = GRID * GRID;
pub const TILE_SIZE: u32 = 512;
pub const TEXEL_BYTES: u32 = 8; // Rgba16Float
pub const ROW_BYTES: u32 = TILE_SIZE * TEXEL_BYTES;
pub const TILE_BYTES: u64 = (TILE_SIZE * TILE_SIZE * TEXEL_BYTES) as u64;
/// Rows per streamed strip (and per cancellation check): 16 × 4096 B = 64 KiB.
pub const STRIP_ROWS: u32 = 16;
pub const STRIP_BYTES: usize = (STRIP_ROWS * ROW_BYTES) as usize;
/// fBm octaves of the four warp fields and of the final field: 4×2 + 3 = 11
/// value-noise taps per texel (~35-40 ms per tile on one native core).
const WARP_OCTAVES: u32 = 2;
const FIELD_OCTAVES: u32 = 3;

#[inline(always)]
fn hash(x: i32, y: i32, seed: u32) -> u32 {
    let mut h = (x as u32).wrapping_mul(0x8da6_b343) ^ (y as u32).wrapping_mul(0xd816_3841) ^ seed;
    h ^= h >> 15;
    h = h.wrapping_mul(0x2c1b_3c6d);
    h ^= h >> 12;
    h = h.wrapping_mul(0x297a_2d39);
    h ^ (h >> 15)
}

#[inline(always)]
fn unit(h: u32) -> f32 {
    (h >> 8) as f32 * (1.0 / 16_777_216.0)
}

#[inline(always)]
fn value_noise(x: f32, y: f32, seed: u32) -> f32 {
    let (fx, fy) = (x.floor(), y.floor());
    let (ix, iy) = (fx as i32, fy as i32);
    let (tx, ty) = (x - fx, y - fy);
    let (sx, sy) = (tx * tx * (3.0 - 2.0 * tx), ty * ty * (3.0 - 2.0 * ty));
    let a = unit(hash(ix, iy, seed));
    let b = unit(hash(ix + 1, iy, seed));
    let c = unit(hash(ix, iy + 1, seed));
    let d = unit(hash(ix + 1, iy + 1, seed));
    let top = a + (b - a) * sx;
    let bottom = c + (d - c) * sx;
    top + (bottom - top) * sy
}

#[inline(always)]
fn fbm(mut x: f32, mut y: f32, seed: u32, octaves: u32) -> f32 {
    // Rotate ~37° and scale ×2.03 per octave to hide the lattice.
    const C: f32 = 0.798_6;
    const S: f32 = 0.601_8;
    let mut sum = 0.0;
    let mut amp = 0.5;
    for o in 0..octaves {
        sum += amp * value_noise(x, y, seed.wrapping_add(o.wrapping_mul(0x9e37_79b9)));
        let (nx, ny) = (C * x - S * y, S * x + C * y);
        x = nx * 2.03 + 17.1;
        y = ny * 2.03 - 3.7;
        amp *= 0.5;
    }
    sum
}

/// Linear-light HDR radiance at virtual-image pixel (`gx`, `gy`).
#[inline(always)]
pub fn radiance(gx: u32, gy: u32, seed: u32) -> [f32; 3] {
    let px = gx as f32 * (1.0 / 384.0);
    let py = gy as f32 * (1.0 / 384.0);
    // Inigo Quilez-style double domain warp.
    let qx = fbm(px, py, seed, WARP_OCTAVES);
    let qy = fbm(px + 5.2, py + 1.3, seed ^ 0x51, WARP_OCTAVES);
    let rx = fbm(px + 4.0 * qx + 1.7, py + 4.0 * qy + 9.2, seed ^ 0xa3, WARP_OCTAVES);
    let ry = fbm(px + 4.0 * qx + 8.3, py + 4.0 * qy + 2.8, seed ^ 0xf7, WARP_OCTAVES);
    let f = fbm(px + 4.0 * rx, py + 4.0 * ry, seed ^ 0x1d, FIELD_OCTAVES);

    // Base nebula colour (deep blue -> magenta -> amber), then HDR emission.
    let t = (f * 1.6 - 0.25).clamp(0.0, 1.0);
    let mut rgb = [
        0.04 + 0.9 * t * t + 0.5 * rx * qy,
        0.02 + 0.35 * t * qx + 0.25 * ry * ry,
        0.10 + 0.55 * (1.0 - t) * qy + 0.3 * rx,
    ];
    let filament = (f - 0.55).max(0.0) * 4.0;
    let glow = filament * filament * filament * 1.5; // up to ~7 in the brightest cores
    rgb[0] += glow * 1.0;
    rgb[1] += glow * 0.62;
    rgb[2] += glow * 0.38;

    // Sparse point stars, 2×2 px, radiance 6–24.
    let star = hash((gx >> 1) as i32, (gy >> 1) as i32, seed ^ 0x5747_4152);
    if star & 0x3ff == 0 {
        let k = 6.0 + 18.0 * unit(star);
        let tint = unit(star.rotate_left(11));
        rgb[0] += k * (0.8 + 0.2 * tint);
        rgb[1] += k * 0.85;
        rgb[2] += k * (1.0 - 0.25 * tint);
    }
    rgb
}

/// Append rows `y0..y1` of `tile` (Rgba16Float LE) to `out`.
pub fn decode_rows(tile: u32, seed: u32, y0: u32, y1: u32, out: &mut Vec<u8>) {
    let ox = (tile % GRID) * TILE_SIZE;
    let oy = (tile / GRID) * TILE_SIZE;
    for y in y0..y1 {
        for x in 0..TILE_SIZE {
            let [r, g, b] = radiance(ox + x, oy + y, seed);
            for c in [r, g, b, 1.0] {
                out.extend_from_slice(&f16::from_f32(c).to_bits().to_le_bytes());
            }
        }
    }
}
