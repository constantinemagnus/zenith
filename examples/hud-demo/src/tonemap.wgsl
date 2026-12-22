// Full-screen HDR quad: Rgba16Float radiance -> exposure -> ACES (Narkowicz) -> display.

struct Params {
    exposure_ev: f32,
    // 1 when the surface is linear-UNORM (Bgra8Unorm / Rgba8Unorm): encode sRGB here.
    // 0 when it is *Srgb: the hardware encodes on store.
    encode_srgb: u32,
    // Aspect-fit scale from screen UV to image UV (letterbox).
    fit: vec2<f32>,
}

@group(0) @binding(0) var hdr_tex: texture_2d<f32>;
@group(0) @binding(1) var hdr_sampler: sampler;
@group(0) @binding(2) var<uniform> params: Params;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
}

@vertex
fn vs_main(@builtin(vertex_index) i: u32) -> VsOut {
    // One triangle covering the viewport.
    let t = vec2<f32>(f32((i << 1u) & 2u), f32(i & 2u));
    var out: VsOut;
    out.pos = vec4<f32>(t * 2.0 - 1.0, 0.0, 1.0);
    out.uv = vec2<f32>(t.x, 1.0 - t.y);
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
    let p = (in.uv - 0.5) * params.fit + 0.5;
    // Sample unconditionally (uniform control flow), then letterbox.
    let hdr = textureSampleLevel(hdr_tex, hdr_sampler, clamp(p, vec2<f32>(0.0), vec2<f32>(1.0)), 0.0).rgb;
    let mapped = aces_narkowicz(hdr * exp2(params.exposure_ev));
    let inside = all(p >= vec2<f32>(0.0)) && all(p <= vec2<f32>(1.0));
    let linear = select(vec3<f32>(0.012), mapped, inside);
    let out = select(linear, linear_to_srgb(linear), params.encode_srgb != 0u);
    return vec4<f32>(out, 1.0);
}
