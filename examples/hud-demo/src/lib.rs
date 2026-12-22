//! M2b HUD demo guest (`wasm32-wasip3`): a synthetic 512×512 `Rgba16Float` HDR
//! image, ACES-tone-mapped on the GPU, under a live `egui-wgpu` HUD
//! (`zenith-egui`), all through `zenith-wgpu` (wgpu `custom` over
//! `wasi:webgpu`; no naga, no wgpu-core in the guest).
//!
//! Guest args (after `--` on the zenith-host command line):
//!   --smoke-readback   read back HDR pixel (256, 256) on frame 2 and print
//!                      `[hud-demo] PASS|FAIL readback-center-pixel: ...`
//!   --auto-wait        return `wait` once automated work is done (implied
//!                      in headless mode) so `--idle-test-ms` can run
//!   --bench-frames N   redraw continuously for N draws, print a `BENCH`
//!                      summary, then return `wait`
//!
//! Keys: Q / Esc quit (unless a text field has focus).

use std::time::{Duration, Instant};

use half::f16;
use zenith_egui::{EguiShell, egui, hid};
use zenith_sdk::{Action, BlobWriter, GpuTextureView, InputEvent, KeyEvent, ZenithApp, Sample, Window, export_app};
use wgpu::util::DeviceExt as _;

// ------------------------------------------------------------- HDR image

const HDR_SIZE: u32 = 512;
const TEXEL_BYTES: u32 = 8; // Rgba16Float
const CENTER: (u32, u32) = (256, 256);
const UPLOAD_CHUNK_ROWS: u32 = 64;
/// `wgpu::COPY_BYTES_PER_ROW_ALIGNMENT`: one readback row, reused for every request.
const READBACK_BYTES: u64 = 256;

/// Deterministic HDR radiance: gradient × checkerboard, an HDR stripe ramping
/// 1.0 → 4.0, and an HDR spot whose centre is exactly (4.0, 3.0, 2.0, 1.0).
fn hdr_texel(x: u32, y: u32) -> [f32; 4] {
    let u = x as f32 / (HDR_SIZE - 1) as f32;
    let v = y as f32 / (HDR_SIZE - 1) as f32;
    let checker = if ((x / 32) + (y / 32)).is_multiple_of(2) { 1.0 } else { 0.55 };
    let mut rgb = [
        (0.05 + 0.95 * u) * checker,
        (0.05 + 0.95 * v) * checker,
        (0.05 + 0.95 * (1.0 - u) * (1.0 - v)) * checker,
    ];
    if (448..464).contains(&y) {
        let r = 1.0 + 3.0 * u;
        rgb = [r, r * 0.9, r * 0.8];
    }
    const SPOT: [f32; 3] = [4.0, 3.0, 2.0];
    const RADIUS: f32 = 40.0;
    let dx = x as f32 - CENTER.0 as f32;
    let dy = y as f32 - CENTER.1 as f32;
    let d2 = (dx * dx + dy * dy) / (RADIUS * RADIUS);
    if d2 < 1.0 {
        let t = 1.0 - d2;
        for c in 0..3 {
            rgb[c] = rgb[c] * (1.0 - t) + SPOT[c] * t;
        }
    }
    [rgb[0], rgb[1], rgb[2], 1.0]
}

fn hdr_texel_bits(x: u32, y: u32) -> [u16; 4] {
    hdr_texel(x, y).map(|c| f16::from_f32(c).to_bits())
}

/// Stream the image into a host blob in `UPLOAD_CHUNK_ROWS`-row `append`s.
fn build_hdr_blob() -> Result<zenith_sdk::Blob, String> {
    let row_bytes = (HDR_SIZE * TEXEL_BYTES) as usize;
    let writer = BlobWriter::new(u64::from(HDR_SIZE * HDR_SIZE * TEXEL_BYTES));
    let mut chunk = Vec::with_capacity(row_bytes * UPLOAD_CHUNK_ROWS as usize);
    for y0 in (0..HDR_SIZE).step_by(UPLOAD_CHUNK_ROWS as usize) {
        chunk.clear();
        for y in y0..(y0 + UPLOAD_CHUNK_ROWS).min(HDR_SIZE) {
            for x in 0..HDR_SIZE {
                for bits in hdr_texel_bits(x, y) {
                    chunk.extend_from_slice(&bits.to_le_bytes());
                }
            }
        }
        writer.append(&chunk)?;
    }
    Ok(writer.finish())
}

// ------------------------------------------------------------- GPU state

#[repr(C)]
#[derive(Clone, Copy, PartialEq, bytemuck::Pod, bytemuck::Zeroable)]
struct Params {
    exposure_ev: f32,
    encode_srgb: u32,
    fit: [f32; 2],
}

struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    format: wgpu::TextureFormat,
    hdr_texture: wgpu::Texture,
    bind_group: wgpu::BindGroup,
    pipeline_layout: wgpu::PipelineLayout,
    shader: wgpu::ShaderModule,
    pipeline: wgpu::RenderPipeline,
    params_buffer: wgpu::Buffer,
    params: Params,
    readback: wgpu::Buffer,
}

fn hdr_pipeline(
    device: &wgpu::Device,
    layout: &wgpu::PipelineLayout,
    shader: &wgpu::ShaderModule,
    format: wgpu::TextureFormat,
) -> wgpu::RenderPipeline {
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some("hdr-tonemap"),
        layout: Some(layout),
        vertex: wgpu::VertexState {
            module: shader,
            entry_point: Some("vs_main"),
            compilation_options: Default::default(),
            buffers: &[],
        },
        primitive: wgpu::PrimitiveState::default(),
        depth_stencil: None,
        multisample: wgpu::MultisampleState::default(),
        fragment: Some(wgpu::FragmentState {
            module: shader,
            entry_point: Some("fs_main"),
            compilation_options: Default::default(),
            targets: &[Some(format.into())],
        }),
        multiview_mask: None,
        cache: None,
    })
}

/// Linear-UNORM swapchains need the shader to sRGB-encode; `*Srgb` ones encode on store.
fn needs_srgb_encode(format: wgpu::TextureFormat) -> bool {
    matches!(format, wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Rgba8Unorm)
}

impl Gpu {
    fn new(device: wgpu::Device, queue: wgpu::Queue, format: wgpu::TextureFormat) -> (Self, Result<(), String>) {
        let hdr_texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("hdr-source"),
            size: wgpu::Extent3d { width: HDR_SIZE, height: HDR_SIZE, depth_or_array_layers: 1 },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba16Float,
            usage: wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_DST
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let upload = build_hdr_blob().and_then(|blob| {
            zenith_wgpu::write_texture_from_blob(
                &queue,
                &hdr_texture,
                HDR_SIZE,
                HDR_SIZE,
                HDR_SIZE * TEXEL_BYTES,
                &blob,
            )
        });

        let params = Params { exposure_ev: 0.0, encode_srgb: needs_srgb_encode(format).into(), fit: [1.0, 1.0] };
        let params_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("tonemap-params"),
            contents: bytemuck::bytes_of(&params),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("hdr-sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });
        let bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("tonemap-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: wgpu::BufferSize::new(size_of::<Params>() as u64),
                    },
                    count: None,
                },
            ],
        });
        let hdr_view = hdr_texture.create_view(&wgpu::TextureViewDescriptor::default());
        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("tonemap-bg"),
            layout: &bgl,
            entries: &[
                wgpu::BindGroupEntry { binding: 0, resource: wgpu::BindingResource::TextureView(&hdr_view) },
                wgpu::BindGroupEntry { binding: 1, resource: wgpu::BindingResource::Sampler(&sampler) },
                wgpu::BindGroupEntry { binding: 2, resource: params_buffer.as_entire_binding() },
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("tonemap-pl"),
            bind_group_layouts: &[Some(&bgl)],
            immediate_size: 0,
        });
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("tonemap.wgsl"),
            source: wgpu::ShaderSource::Wgsl(include_str!("tonemap.wgsl").into()),
        });
        let pipeline = hdr_pipeline(&device, &pipeline_layout, &shader, format);
        let readback = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("center-pixel-readback"),
            size: READBACK_BYTES,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let gpu = Self {
            device,
            queue,
            format,
            hdr_texture,
            bind_group,
            pipeline_layout,
            shader,
            pipeline,
            params_buffer,
            params,
            readback,
        };
        (gpu, upload)
    }

    fn set_format(&mut self, format: wgpu::TextureFormat) {
        if format == self.format {
            return;
        }
        self.format = format;
        self.pipeline = hdr_pipeline(&self.device, &self.pipeline_layout, &self.shader, format);
        self.params.encode_srgb = needs_srgb_encode(format).into();
    }

    /// Copy HDR texel (256, 256) into the reused staging row and ask the host for it.
    fn request_center_readback(&self) -> u64 {
        let mut enc = self.device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("center-pixel-readback"),
        });
        enc.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &self.hdr_texture,
                mip_level: 0,
                origin: wgpu::Origin3d { x: CENTER.0, y: CENTER.1, z: 0 },
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &self.readback,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(READBACK_BYTES as u32),
                    rows_per_image: Some(1),
                },
            },
            wgpu::Extent3d { width: 1, height: 1, depth_or_array_layers: 1 },
        );
        self.queue.submit([enc.finish()]);
        zenith_wgpu::read_buffer_to_blob(&self.readback, 0, u64::from(TEXEL_BYTES))
    }
}

// ------------------------------------------------------------------- app

#[derive(Clone)]
struct Readback {
    bits: [u16; 4],
    matches: bool,
    latency: Duration,
}

struct Bench {
    target: u64,
    draws: u64,
    start: Option<Instant>,
    draw_cpu_ms: Vec<f32>,
    intervals_ms: Vec<f32>,
    done: bool,
}

struct HudDemo {
    gpu: Gpu,
    egui: EguiShell,
    real_input: bool,
    // HUD state
    exposure_ev: f32,
    note: String,
    upload_status: Result<(), String>,
    frames: u64,
    last_draw: Option<Instant>,
    frame_ms: f32,
    fps_ema: f32,
    // readback
    expected: [u16; 4],
    readback_wanted: bool,
    readback_pending: Option<(u64, Instant)>,
    readback: Option<Result<Readback, String>>,
    // modes
    headless: bool,
    smoke: bool,
    auto_wait: bool,
    smoke_done: bool,
    bench: Option<Bench>,
    quit: bool,
}

fn log(kind: &str, name: &str, detail: &str) {
    println!("[hud-demo] {kind} {name}: {detail}");
}

impl HudDemo {
    /// Q / Esc quits unless egui has keyboard focus or an IME composition is open.
    fn on_key(&mut self, k: &KeyEvent) {
        if k.pressed
            && (k.physical_code == hid::Q || k.physical_code == hid::ESC)
            && !self.egui.ime_preedit()
            && !self.egui.wants_keyboard_input()
        {
            self.quit = true;
        }
    }

    fn on_readback(&mut self, id: u64, result: Result<zenith_sdk::Blob, String>) {
        let Some((_, t0)) = self.readback_pending.filter(|(p, _)| *p == id) else {
            return;
        };
        self.readback_pending = None;
        let r = result.and_then(|blob| {
            let bytes = blob.read_range(0, TEXEL_BYTES);
            let raw: [u8; 8] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("expected {TEXEL_BYTES} bytes, got {}", bytes.len()))?;
            let bits = [0, 1, 2, 3].map(|i| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]]));
            Ok(Readback { bits, matches: bits == self.expected, latency: t0.elapsed() })
        });
        if self.smoke && !self.smoke_done {
            self.smoke_done = true;
            match &r {
                // zenith-host's headless mode runs wgpu-core's noop backend,
                // which executes no GPU work: an all-zero readback there says
                // nothing about pixel contents (a non-zero mismatch still fails).
                Ok(rb) if self.headless && !rb.matches && rb.bits == [0; 4] => log(
                    "SKIP",
                    "readback-center-pixel",
                    &format!(
                        "headless noop backend executes no GPU copies (got {}); \
                         round trip completed in {:.2} ms; verify pixels windowed",
                        hex(rb.bits),
                        rb.latency.as_secs_f64() * 1e3
                    ),
                ),
                Ok(rb) => log(
                    if rb.matches { "PASS" } else { "FAIL" },
                    "readback-center-pixel",
                    &format!(
                        "({},{}) Rgba16Float bits {} = {} vs CPU expected {} ({:.2} ms)",
                        CENTER.0,
                        CENTER.1,
                        hex(rb.bits),
                        floats(rb.bits),
                        hex(self.expected),
                        rb.latency.as_secs_f64() * 1e3
                    ),
                ),
                Err(e) => log("FAIL", "readback-center-pixel", e),
            }
        }
        self.readback = Some(r);
        self.real_input = true;
    }

    /// Non-interactive runs (finished smoke with --auto-wait / headless, or a
    /// finished benchmark) settle to `wait` unless real input arrives.
    fn settled(&self) -> bool {
        let smoke_settled = self.smoke && self.smoke_done && (self.auto_wait || self.headless);
        let bench_settled = self.bench.as_ref().is_some_and(|b| b.done);
        smoke_settled || bench_settled
    }

    fn ui(&mut self, ctx: &egui::Context) {
        egui::Window::new("zenith · HDR HUD")
            .default_pos([12.0, 12.0])
            .resizable(false)
            .show(ctx, |ui| {
                ui.heading("ACES filmic tone-map");
                ui.add(egui::Slider::new(&mut self.exposure_ev, -4.0..=4.0).text("exposure (EV)"));
                ui.separator();
                ui.label(format!(
                    "frame {:.2} ms · {:.1} fps (smoothed) · #{}",
                    self.frame_ms, self.fps_ema, self.frames
                ));
                let config = self.egui.surface_config();
                ui.label(format!(
                    "surface {}×{} @{:.2}x · {:?} · gen {}",
                    config.width, config.height, config.scale_factor, self.gpu.format, config.generation
                ));
                ui.label(format!("fonts: {}", self.egui.font_status()));
                if let Err(e) = &self.upload_status {
                    ui.colored_label(egui::Color32::LIGHT_RED, format!("HDR upload failed: {e}"));
                }
                ui.separator();
                let idle = self.readback_pending.is_none();
                if ui.add_enabled(idle, egui::Button::new("Inspect Center Pixel")).clicked() {
                    self.readback_wanted = true;
                }
                ui.monospace(format!("expected {}  {}", hex(self.expected), floats(self.expected)));
                match &self.readback {
                    None if idle => {
                        ui.monospace("readback  –");
                    }
                    None => {
                        ui.monospace("readback  pending…");
                    }
                    Some(Ok(rb)) => {
                        ui.monospace(format!("readback {}  {}", hex(rb.bits), floats(rb.bits)));
                        let (color, text) = if rb.matches {
                            (egui::Color32::LIGHT_GREEN, "MATCH")
                        } else {
                            (egui::Color32::LIGHT_RED, "MISMATCH")
                        };
                        ui.colored_label(
                            color,
                            format!("{text} · {:.2} ms round trip", rb.latency.as_secs_f64() * 1e3),
                        );
                    }
                    Some(Err(e)) => {
                        ui.colored_label(egui::Color32::LIGHT_RED, format!("readback failed: {e}"));
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("note:");
                    ui.text_edit_singleline(&mut self.note);
                });
                ui.small("Q / Esc quits (when not typing)");
            });
    }

    fn bench_tick(&mut self, now: Instant, draw_cpu: Duration) {
        let Some(b) = self.bench.as_mut().filter(|b| !b.done) else {
            return;
        };
        let start = *b.start.get_or_insert(now);
        b.draws += 1;
        b.draw_cpu_ms.push(draw_cpu.as_secs_f32() * 1e3);
        if b.draws < b.target {
            return;
        }
        b.done = true;
        let wall = now.duration_since(start).as_secs_f64() * 1e3;
        let mut iv = b.intervals_ms.clone();
        iv.sort_by(f32::total_cmp);
        let avg_iv = if iv.is_empty() { 0.0 } else { iv.iter().sum::<f32>() / iv.len() as f32 };
        let p95 = iv.get(((iv.len() as f32 * 0.95) as usize).min(iv.len().saturating_sub(1))).copied().unwrap_or(0.0);
        let cpu = b.draw_cpu_ms.iter().sum::<f32>() / b.draw_cpu_ms.len() as f32;
        log(
            "BENCH",
            "frames",
            &format!(
                "draws={} wall={wall:.1}ms avg_frame={avg_iv:.3}ms min={:.3}ms p95={p95:.3}ms max={:.3}ms fps={:.1} guest_draw_cpu_avg={cpu:.3}ms guest_mem={:.2}MiB surface={}x{} {:?}",
                b.draws,
                iv.first().copied().unwrap_or(0.0),
                iv.last().copied().unwrap_or(0.0),
                if avg_iv > 0.0 { 1000.0 / avg_iv } else { 0.0 },
                guest_linear_mem_mib(),
                self.egui.surface_config().width,
                self.egui.surface_config().height,
                self.gpu.format,
            ),
        );
    }
}

fn guest_linear_mem_mib() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        (core::arch::wasm32::memory_size(0) as f64) * 65536.0 / (1024.0 * 1024.0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

fn hex(bits: [u16; 4]) -> String {
    format!("[{:04x} {:04x} {:04x} {:04x}]", bits[0], bits[1], bits[2], bits[3])
}

fn floats(bits: [u16; 4]) -> String {
    let f = bits.map(|b| f16::from_bits(b).to_f32());
    format!("({:.4}, {:.4}, {:.4}, {:.4})", f[0], f[1], f[2], f[3])
}

impl ZenithApp for HudDemo {
    fn init(win: &Window) -> Self {
        let args: Vec<String> = std::env::args().collect();
        let mut smoke = false;
        let mut auto_wait = false;
        let mut bench = None;
        let mut it = args.iter().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--smoke-readback" => smoke = true,
                "--auto-wait" => auto_wait = true,
                "--bench-frames" => {
                    let n: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(600);
                    bench = Some(Bench {
                        target: n.max(1),
                        draws: 0,
                        start: None,
                        draw_cpu_ms: Vec::new(),
                        intervals_ms: Vec::new(),
                        done: false,
                    });
                }
                other => log("INFO", "args", &format!("ignoring unknown arg {other:?}")),
            }
        }
        let headless = std::env::var("ZENITH_MODE").as_deref() == Ok("headless");
        win.set_title("zenith hud-demo");

        let (device, queue) = zenith_wgpu::host_device_and_queue();
        let egui = EguiShell::new(win, &device, &queue);
        log("INFO", "fonts", egui.font_status());
        let config = *egui.surface_config();
        let format = egui.format();
        let (gpu, upload_status) = Gpu::new(device, queue, format);
        match &upload_status {
            Ok(()) => log(
                "PASS",
                "hdr-upload",
                &format!(
                    "{HDR_SIZE}x{HDR_SIZE} Rgba16Float via BlobWriter ({UPLOAD_CHUNK_ROWS}-row appends) -> write-texture-from-blob"
                ),
            ),
            Err(e) => log("FAIL", "hdr-upload", e),
        }

        let expected = hdr_texel_bits(CENTER.0, CENTER.1);
        let info = gpu.device.adapter_info();
        log(
            "INFO",
            "init",
            &format!(
                "adapter={:?} surface={}x{}@{:.2} {:?} headless={headless} smoke={smoke} auto_wait={auto_wait} bench={:?} guest_mem={:.2}MiB expected{:?}={}",
                info.name,
                config.width,
                config.height,
                config.scale_factor,
                format,
                bench.as_ref().map(|b| b.target),
                guest_linear_mem_mib(),
                CENTER,
                hex(expected),
            ),
        );

        Self {
            gpu,
            egui,
            real_input: true,
            exposure_ev: 0.0,
            note: String::new(),
            upload_status,
            frames: 0,
            last_draw: None,
            frame_ms: 0.0,
            fps_ema: 0.0,
            expected,
            readback_wanted: false,
            readback_pending: None,
            readback: None,
            headless,
            smoke,
            auto_wait,
            smoke_done: false,
            bench,
            quit: false,
        }
    }

    fn update(&mut self, _win: &Window, events: Vec<Sample>) -> Action {
        for sample in events {
            match sample.event {
                InputEvent::CloseRequested => self.quit = true,
                InputEvent::BufferReadDone((id, result)) => self.on_readback(id, result),
                event => {
                    if let InputEvent::Key(k) = &event {
                        self.on_key(k);
                    }
                    self.real_input |= self.egui.on_event(&event);
                }
            }
        }
        self.gpu.set_format(self.egui.format());

        if self.quit {
            return Action::Quit;
        }
        if self.bench.as_ref().is_some_and(|b| !b.done) {
            return Action::Redraw;
        }
        if self.smoke && !self.smoke_done {
            return Action::Redraw;
        }
        if self.real_input || self.readback_wanted || (self.egui.wants_repaint() && !self.settled()) {
            Action::Redraw
        } else {
            Action::Wait
        }
    }

    fn draw(&mut self, win: &Window, generation: u64, target: &GpuTextureView) {
        let t0 = Instant::now();
        if generation != self.egui.surface_config().generation {
            self.egui.set_surface_config(win.surface_config());
            self.gpu.set_format(self.egui.format());
        }
        if let Some(prev) = self.last_draw {
            let dt = t0.duration_since(prev).as_secs_f32();
            self.frame_ms = dt * 1e3;
            let fps = if dt > 0.0 { 1.0 / dt } else { 0.0 };
            self.fps_ema = if self.fps_ema == 0.0 { fps } else { self.fps_ema * 0.9 + fps * 0.1 };
            if let Some(b) = self.bench.as_mut().filter(|b| !b.done && b.start.is_some()) {
                b.intervals_ms.push(self.frame_ms);
            }
        }
        self.last_draw = Some(t0);
        self.frames += 1;
        self.real_input = false;
        if self.smoke && self.frames == 2 {
            self.readback_wanted = true;
        }

        // ---- egui pass (input, IME toggle, tessellation, texture uploads)
        let frame = EguiShell::run_pass_with(self, win, |app| &mut app.egui, Self::ui);

        // ---- uniforms (exposure + aspect fit)
        let config = self.egui.surface_config();
        let aspect = config.width.max(1) as f32 / config.height.max(1) as f32;
        let mut params = self.gpu.params;
        params.exposure_ev = self.exposure_ev;
        params.fit = if aspect >= 1.0 { [aspect, 1.0] } else { [1.0, 1.0 / aspect] };
        if params != self.gpu.params {
            self.gpu.params = params;
            self.gpu.queue.write_buffer(&self.gpu.params_buffer, 0, bytemuck::bytes_of(&params));
        }

        // ---- tone-mapped HDR scene, then the egui HUD over it, into the borrowed swapchain view
        let Gpu { pipeline, bind_group, .. } = &self.gpu;
        self.egui.render(frame, target, |enc, view| {
            let mut pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("hdr-tonemap"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations { load: wgpu::LoadOp::Clear(wgpu::Color::BLACK), store: wgpu::StoreOp::Store },
                })],
                ..Default::default()
            });
            pass.set_pipeline(pipeline);
            pass.set_bind_group(0, bind_group, &[]);
            pass.draw(0..3, 0..1);
        });

        // ---- Option-A readback (after the frame's submit)
        if self.readback_wanted && self.readback_pending.is_none() {
            self.readback_wanted = false;
            self.readback = None;
            let id = self.gpu.request_center_readback();
            self.readback_pending = Some((id, Instant::now()));
        }

        let now = Instant::now();
        self.bench_tick(now, now.duration_since(t0));
    }

    fn shutdown(&mut self) {
        log("INFO", "shutdown", &format!("frames={} guest_mem={:.2}MiB", self.frames, guest_linear_mem_mib()));
    }
}

export_app!(HudDemo);
