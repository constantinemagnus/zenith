// 4×4 grid of Rgba16Float HDR tiles -> exposure -> ACES filmic (Narkowicz) -> display.
// One instanced quad per tile: `instance_index` is the tile index (0..16).

struct Params {
    exposure_ev: f32,
    // 1 when the surface is linear-UNORM (Bgra8Unorm / Rgba8Unorm): encode sRGB here.
    // 0 when it is *Srgb: the hardware encodes on store.
    encode_srgb: u32,
    // Physical pixels per tile (camera zoom).
    tile_px: f32,
    // Gap between tiles, in tiles.
    gap: f32,
    // Camera centre in tile units, and surface size in physical pixels.
    center: vec2<f32>,
    viewport: vec2<f32>,
    // Per-tile fade-in (0 = placeholder, 1 = decoded image), 4 tiles per vec4.
    fade: array<vec4<f32>, 4>,
}

@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var tile_sampler: sampler;
@group(1) @binding(0) var tile_tex: texture_2d<f32>;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
    @location(1) @interpolate(flat) tile: u32,
}

@vertex
fn vs_main(@builtin(vertex_index) v: u32, @builtin(instance_index) tile: u32) -> VsOut {
    // Two triangles: (0,0) (1,0) (0,1) / (0,1) (1,0) (1,1).
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0.0, 0.0), vec2<f32>(1.0, 0.0), vec2<f32>(0.0, 1.0),
        vec2<f32>(0.0, 1.0), vec2<f32>(1.0, 0.0), vec2<f32>(1.0, 1.0),
    );
    let uv = corners[v];
    let cell = vec2<f32>(f32(tile % 4u), f32(tile / 4u));
    let world = cell * (1.0 + params.gap) + uv;
    let px = (world - params.center) * params.tile_px + 0.5 * params.viewport;
    let ndc = px / params.viewport * 2.0 - 1.0;
    var out: VsOut;
    out.pos = vec4<f32>(ndc.x, -ndc.y, 0.0, 1.0);
    out.uv = uv;
    out.tile = tile;
    return out;
}

fn aces_narkowicz(x: vec3<f32>) -> vec3<f32> {
    let a = 2.51;
    let b = 0.03;
    let c = 2.43;
    let d = 0.59;
    let e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), vec3<f32>(0.0), vec3<f32>(1.0));
}

fn linear_to_srgb(c: vec3<f32>) -> vec3<f32> {
    let lo = c * 12.92;
    let hi = 1.055 * pow(c, vec3<f32>(1.0 / 2.4)) - 0.055;
    return select(hi, lo, c <= vec3<f32>(0.0031308));
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    // Sample unconditionally (uniform control flow), then blend with the placeholder.
    let hdr = textureSampleLevel(tile_tex, tile_sampler, in.uv, 0.0).rgb;
    let mapped = aces_narkowicz(hdr * exp2(params.exposure_ev));
    let checker = f32(((u32(in.uv.x * 16.0) + u32(in.uv.y * 16.0)) & 1u) == 0u);
    let placeholder = vec3<f32>(0.03 + 0.02 * checker);
    let fade = clamp(params.fade[in.tile / 4u][in.tile % 4u], 0.0, 1.0);
    let linear = mix(placeholder, mapped, fade);
    let out = select(linear, linear_to_srgb(linear), params.encode_srgb != 0u);
    return vec4<f32>(out, 1.0);
}
