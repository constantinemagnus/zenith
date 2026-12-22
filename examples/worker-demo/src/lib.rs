//! M3 worker demo guest (`wasm32-wasip3`, world `desktop-with-workers`): a live
//! 4×4 grid of 512×512 `Rgba16Float` HDR tiles (32 MiB of GPU textures),
//! decoded by `worker-entry` tasks on host worker threads, uploaded straight
//! from each `worker-done` blob with `write-texture-from-blob` (pixel bytes
//! never enter UI linear memory), ACES-tone-mapped on the GPU, under an
//! `egui-wgpu` HUD (`zenith-egui`). No naga, no wgpu-core in the guest.
//!
//! Worker tasks ([`tasks`]): `decode-tile`, `uncooperative-spin`,
//! `spike-memory`, `panic-task`, `decode-blob`.
//!
//! Guest args (after `--` on the zenith-host command line):
//!   --smoke-workers    run the four stress phases (decode-16-tiles,
//!                      cancel-storm-50, spike-memory-5x, panic-recovery)
//!                      with the UI redrawing throughout, print
//!                      `[worker-demo] PASS|FAIL <phase>: ...` and a
//!                      `SUMMARY`, then return `wait` (so `--idle-test-ms` runs)
//!   --smoke-open       run the `open-file-pipeline` phase on the file passed
//!                      to zenith-host with `--open <file>`: parent-dir +
//!                      `open-child` escape rejection, `list-dir`,
//!                      `read-descriptor-to-blob`, a `decode-blob` worker and a
//!                      `write-texture-from-blob` upload into tile 0, with UI
//!                      linear memory flat; print PASS|FAIL and a `SUMMARY`,
//!                      then return `wait` (combinable with --smoke-workers).
//!                      Without it, a `file-opened` file still runs the phase.
//!   --auto-wait        no pan/zoom animation; return `wait` once queued work
//!                      is done (implied in headless mode)
//!   --bench-frames N   redraw continuously for N draws, print a `BENCH`
//!                      summary, then return `wait`
//!
//! Drag to pan, scroll to zoom, Q / Esc to quit.

mod decode;
mod tasks;

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use zenith_egui::{EguiShell, egui, hid};
use zenith_sdk::wasi::filesystem::types::Descriptor;
use zenith_sdk::{
    Action, Blob, CancelToken, GpuTextureView, InputEvent, KeyEvent, OpenedFile, ZenithApp, Sample,
    Window, export_app_with_workers, host_fs, system, worker,
};

use decode::{GRID, ROW_BYTES, TILE_BYTES, TILE_COUNT, TILE_SIZE};
use tasks::{
    SPIKE_BYTES, SPIKE_RESULT_BYTES, TASK_DECODE, TASK_DECODE_BLOB, TASK_PANIC, TASK_SPIKE, TASK_SPIN,
};

const SEED: u32 = 0x00c0_ffee;
/// Gap between tiles, in tiles.
const GAP: f32 = 0.02;
/// Draws before the first automated phase (egui's font atlas etc. are allocated
/// by then, so the decode phase's guest-memory delta measures only the decode).
const WARMUP_FRAMES: u64 = 3;
const WARMUP_MAX: Duration = Duration::from_secs(2);
const PHASE_TIMEOUT: Duration = Duration::from_secs(30);
/// Pass limit for guest linear-memory growth across the 16-tile decode (one
/// tile's pixels would be 2 MiB; all 16 would be 32 MiB) and across the
/// open-file pipeline (the file's bytes plus the tile's would be several MiB).
const MEM_FLAT_MIB: f64 = 1.0;
const FADE_SECS: f32 = 0.35;
/// Cancel-storm: staggered batch `b` fires once `b + 2` frames and
/// `(b + 1) × STAGGER_STEP` have passed since dispatch.
const STAGGER_BATCHES: usize = 3;
const STAGGER_STEP: Duration = Duration::from_millis(8);
const STORM_JOBS: usize = 50;
const CONTROL_TILES: [u32; 4] = [0, 5, 10, 15];
/// Storm dispatch indices after which a control job is inserted: two in the
/// first wave (running next to spinning workers), two further back.
const CONTROL_AFTER: [usize; 4] = [1, 4, 12, 24];
/// Names `open-child` must reject: a parent escape and a nested path.
const ESCAPE_NAMES: [&str; 2] = ["../escape", "sub/file"];
/// Tile the open-file pipeline uploads into.
const OPEN_TILE: u32 = 0;

// ------------------------------------------------------------- GPU state

#[repr(C)]
#[derive(Clone, Copy, PartialEq, bytemuck::Pod, bytemuck::Zeroable)]
struct Params {
    exposure_ev: f32,
    encode_srgb: u32,
    tile_px: f32,
    gap: f32,
    center: [f32; 2],
    viewport: [f32; 2],
    fade: [[f32; 4]; 4],
}

struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    format: wgpu::TextureFormat,
    tiles: Vec<wgpu::Texture>,
    tile_groups: Vec<wgpu::BindGroup>,
    params_group: wgpu::BindGroup,
    pipeline_layout: wgpu::PipelineLayout,
    shader: wgpu::ShaderModule,
    pipeline: wgpu::RenderPipeline,
    params_buffer: wgpu::Buffer,
    /// Last uniforms written (`None` until the first draw).
    params: Option<Params>,
}

fn tile_pipeline(
    device: &wgpu::Device,
    layout: &wgpu::PipelineLayout,
    shader: &wgpu::ShaderModule,
    format: wgpu::TextureFormat,
) -> wgpu::RenderPipeline {
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some("tile-tonemap"),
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
    fn new(device: wgpu::Device, queue: wgpu::Queue, format: wgpu::TextureFormat) -> Self {
        let params_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("params-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: wgpu::BufferSize::new(size_of::<Params>() as u64),
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let tile_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("tile-bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Texture {
                    sample_type: wgpu::TextureSampleType::Float { filterable: true },
                    view_dimension: wgpu::TextureViewDimension::D2,
                    multisampled: false,
                },
                count: None,
            }],
        });

        let params_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("tile-params"),
            size: size_of::<Params>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("tile-sampler"),
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });
        let params_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("params-bg"),
            layout: &params_bgl,
            entries: &[
                wgpu::BindGroupEntry { binding: 0, resource: params_buffer.as_entire_binding() },
                wgpu::BindGroupEntry { binding: 1, resource: wgpu::BindingResource::Sampler(&sampler) },
            ],
        });

        let mut tiles = Vec::with_capacity(TILE_COUNT as usize);
        let mut tile_groups = Vec::with_capacity(TILE_COUNT as usize);
        for _ in 0..TILE_COUNT {
            let texture = device.create_texture(&wgpu::TextureDescriptor {
                label: Some("hdr-tile"),
                size: wgpu::Extent3d { width: TILE_SIZE, height: TILE_SIZE, depth_or_array_layers: 1 },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rgba16Float,
                usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                view_formats: &[],
            });
            let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
            tile_groups.push(device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("tile-bg"),
                layout: &tile_bgl,
                entries: &[wgpu::BindGroupEntry { binding: 0, resource: wgpu::BindingResource::TextureView(&view) }],
            }));
            tiles.push(texture);
        }

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("tile-pl"),
            bind_group_layouts: &[Some(&params_bgl), Some(&tile_bgl)],
            immediate_size: 0,
        });
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("tonemap.wgsl"),
            source: wgpu::ShaderSource::Wgsl(include_str!("tonemap.wgsl").into()),
        });
        let pipeline = tile_pipeline(&device, &pipeline_layout, &shader, format);

        Self {
            device,
            queue,
            format,
            tiles,
            tile_groups,
            params_group,
            pipeline_layout,
            shader,
            pipeline,
            params_buffer,
            params: None,
        }
    }

    fn set_format(&mut self, format: wgpu::TextureFormat) {
        if format == self.format {
            return;
        }
        self.format = format;
        self.pipeline = tile_pipeline(&self.device, &self.pipeline_layout, &self.shader, format);
    }

    /// Host-side copy of a worker's result blob into tile `tile` (no guest copy).
    fn upload_tile(&self, tile: u32, blob: &Blob) -> Result<(), String> {
        let size = blob.size();
        if size != TILE_BYTES {
            return Err(format!("tile {tile}: blob is {size} bytes, want {TILE_BYTES}"));
        }
        let texture = self.tiles.get(tile as usize).ok_or_else(|| format!("no tile {tile}"))?;
        zenith_wgpu::write_texture_from_blob(&self.queue, texture, TILE_SIZE, TILE_SIZE, ROW_BYTES, blob)
    }
}

// ------------------------------------------------------------------ jobs

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Task {
    Decode(u32),
    Spin,
    Spike,
    Panic,
    /// Payload: a file's bytes (`read-descriptor-to-blob`); result: one tile.
    DecodeBlob,
}

impl Task {
    fn name(self) -> &'static str {
        match self {
            Task::Decode(_) => TASK_DECODE,
            Task::Spin => TASK_SPIN,
            Task::Spike => TASK_SPIKE,
            Task::Panic => TASK_PANIC,
            Task::DecodeBlob => TASK_DECODE_BLOB,
        }
    }
}

/// What a job is for (decides upload and how a phase scores it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Tile,
    StormNow,
    StormStagger(usize),
    Control,
    Spike,
    Panic,
    Recovery,
    OpenFile,
}

impl Role {
    fn uploads(self) -> bool {
        matches!(self, Role::Tile | Role::Control | Role::Recovery | Role::OpenFile)
    }
}

struct Job {
    task: Task,
    role: Role,
    run: u64,
    /// Kept alive until `worker-done` so `cancel()` can still reach the job.
    token: CancelToken,
    spawned: Instant,
    cancelled_at: Option<Instant>,
}

enum Outcome {
    Discarded,
    Uploaded,
    Spike { checksum: u64, peak: u64 },
}

struct Done {
    task: Task,
    role: Role,
    latency_ms: f32,
    cancel_to_done_ms: Option<f32>,
    result: Result<Outcome, String>,
}

#[derive(Default)]
struct Stats {
    spawned: u64,
    done: u64,
    ok: u64,
    err: u64,
    cancels: u64,
    uploads: u64,
    unknown_ids: u64,
    tile_ms: Vec<f32>,
}

// ---------------------------------------------------------------- phases

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TestKind {
    Decode16,
    CancelStorm,
    SpikeMemory(u32),
    PanicRecovery,
    OpenFile,
}

impl TestKind {
    fn name(self) -> String {
        match self {
            TestKind::Decode16 => "decode-16-tiles".into(),
            TestKind::CancelStorm => format!("cancel-storm-{STORM_JOBS}"),
            TestKind::SpikeMemory(n) => format!("spike-memory-{n}x"),
            TestKind::PanicRecovery => "panic-recovery".into(),
            TestKind::OpenFile => "open-file-pipeline".into(),
        }
    }
}

/// open-file-pipeline progress. Every step is an Option-A request: nothing
/// blocks a sync export, and the file's bytes never enter UI linear memory
/// (the read blob goes straight to the worker, its tile straight to the GPU).
#[derive(Default)]
enum OpenStep {
    /// Waiting for `file-opened` (zenith-host `--open <file>`).
    #[default]
    AwaitFile,
    /// `list-dir` request id.
    Listing(u64),
    /// `read-descriptor-to-blob` request id.
    Reading(u64),
    /// `decode-blob` worker spawned.
    Decoding,
    Done,
    Failed,
}

#[derive(Default)]
struct OpenAcc {
    step: OpenStep,
    /// Pipeline start (`file-opened` in hand) and UI linear memory then.
    began: Option<(Instant, f64)>,
    step_started: Option<Instant>,
    name: String,
    /// `descriptor.stat` size of the opened file, if it answered.
    stat_size: Option<u64>,
    dir: Option<Descriptor>,
    /// Kept open until its `read-done`.
    child: Option<Descriptor>,
    /// One line per verified step.
    notes: Vec<String>,
    mem_after: Option<f64>,
}

#[derive(Default, Clone, Copy)]
struct Tally {
    ok: u32,
    err: u32,
}

impl Tally {
    fn add(&mut self, ok: bool) {
        if ok { self.ok += 1 } else { self.err += 1 }
    }
    fn total(self) -> u32 {
        self.ok + self.err
    }
}

/// Per-phase accumulators (each phase uses its own subset).
#[derive(Default)]
struct Acc {
    first_err: Option<String>,
    // decode-16-tiles
    tiles: Tally,
    tile_ms: Vec<f32>,
    // cancel-storm
    stagger: [Vec<u64>; STAGGER_BATCHES],
    fired: [bool; STAGGER_BATCHES],
    spin: Tally,
    storm_decode: Tally,
    control: Tally,
    control_ms: Vec<f32>,
    now_ms: Vec<f32>,
    preempt_ms: Vec<f32>,
    spin_err_sample: Option<String>,
    // spike-memory
    spikes: Tally,
    spike_peak_mib: Vec<f64>,
    spike_ms: Vec<f32>,
    // panic-recovery
    panic_err: Option<String>,
    recovery: Option<Result<f32, String>>,
    // open-file-pipeline
    open: OpenAcc,
}

struct Run {
    kind: TestKind,
    id: u64,
    started: Instant,
    last_done: Instant,
    mem_before: f64,
    outstanding: usize,
    frames: u64,
    max_frame_ms: f32,
    acc: Acc,
}

struct TestResult {
    name: String,
    pass: bool,
    detail: String,
}

// ------------------------------------------------------------------- app

struct Bench {
    target: u64,
    draws: u64,
    start: Option<Instant>,
    intervals_ms: Vec<f32>,
    done: bool,
}

struct WorkerDemo {
    gpu: Gpu,
    egui: EguiShell,
    start: Instant,
    real_input: bool,
    dragging: bool,
    // camera
    animate: bool,
    pan: [f32; 2],
    zoom: f32,
    tile_px: f32,
    // HUD
    exposure_ev: f32,
    budget_mib: f64,
    frames: u64,
    last_draw: Option<Instant>,
    frame_ms: f32,
    fps_ema: f32,
    // workers
    jobs: HashMap<u64, Job>,
    stats: Stats,
    tile_loaded: [Option<Instant>; TILE_COUNT as usize],
    spike_checksum: u64,
    // phases
    queue: VecDeque<TestKind>,
    run: Option<Run>,
    next_run: u64,
    results: Vec<TestResult>,
    // modes
    headless: bool,
    /// Any automated smoke run (`--smoke-workers` and/or `--smoke-open`).
    smoke: bool,
    /// Queued `file-opened` files awaiting their own open-file-pipeline run.
    opened: VecDeque<OpenedFile>,
    smoke_started: Option<(Instant, f64)>,
    smoke_done: bool,
    auto_wait: bool,
    bench: Option<Bench>,
    quit: bool,
}

fn log(kind: &str, name: &str, detail: &str) {
    println!("[worker-demo] {kind} {name}: {detail}");
}

fn ms(d: Duration) -> f32 {
    d.as_secs_f32() * 1e3
}

/// First and last line of a (possibly multi-line, backtrace-carrying) error.
fn short_err(e: &str) -> String {
    let mut lines = e.lines().map(str::trim).filter(|l| !l.is_empty());
    match (lines.next(), lines.next_back()) {
        (Some(first), Some(last)) => format!("{first} ... {last}"),
        (Some(first), None) => first.to_owned(),
        _ => String::new(),
    }
}

/// (min, avg, max) of `v`; zeros when empty.
fn min_avg_max(v: &[f32]) -> (f32, f32, f32) {
    if v.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let min = v.iter().copied().fold(f32::INFINITY, f32::min);
    let max = v.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    (min, v.iter().sum::<f32>() / v.len() as f32, max)
}

fn guest_linear_mem_mib() -> f64 {
    tasks::linear_memory_bytes() as f64 / (1024.0 * 1024.0)
}

impl WorkerDemo {
    /// Q / Esc quits unless egui has keyboard focus or an IME composition is open.
    fn on_key(&mut self, k: &KeyEvent) {
        self.real_input = true;
        if k.pressed
            && (k.physical_code == hid::Q || k.physical_code == hid::ESC)
            && !self.egui.ime_preedit()
            && !self.egui.wants_keyboard_input()
        {
            self.quit = true;
        }
    }

    /// Shell input: drag-to-pan and scroll-to-zoom outside egui windows, then
    /// the event goes to egui.
    fn on_input(&mut self, event: &InputEvent) {
        let pointer_before = self.egui.pointer_pos();
        match *event {
            InputEvent::Key(ref k) => self.on_key(k),
            InputEvent::PointerButton((0, pressed, _)) => {
                self.dragging = pressed && !self.egui.is_pointer_over_egui();
            }
            InputEvent::Scroll((_, dy, pixels)) if !self.egui.is_pointer_over_egui() => {
                let steps = if pixels { dy as f32 / 120.0 } else { dy as f32 };
                self.zoom = (self.zoom * (0.15 * steps).exp()).clamp(0.25, 8.0);
            }
            _ => {}
        }
        self.real_input |= self.egui.on_event(event);
        if matches!(event, InputEvent::PointerMoved(_)) && self.dragging && self.tile_px > 0.0 {
            let d = (self.egui.pointer_pos() - pointer_before) * self.egui.pixels_per_point() / self.tile_px;
            self.pan[0] -= d.x;
            self.pan[1] -= d.y;
        }
    }

    // ---- worker jobs

    fn spawn(&mut self, task: Task, role: Role, run: u64) -> u64 {
        let payload: &[u8] = match task {
            Task::Decode(tile) => &tasks::decode_payload(tile, SEED),
            _ => &[],
        };
        self.spawn_with(task, role, run, Blob::from_bytes(payload))
    }

    fn spawn_with(&mut self, task: Task, role: Role, run: u64, payload: Blob) -> u64 {
        let token = CancelToken::new();
        let id = worker::spawn(task.name(), payload, &token);
        self.jobs.insert(id, Job { task, role, run, token, spawned: Instant::now(), cancelled_at: None });
        self.stats.spawned += 1;
        id
    }

    fn cancel(&mut self, id: u64) {
        if let Some(job) = self.jobs.get_mut(&id).filter(|j| j.cancelled_at.is_none()) {
            job.token.cancel();
            job.cancelled_at = Some(Instant::now());
            self.stats.cancels += 1;
        }
    }

    fn on_worker_done(&mut self, id: u64, result: Result<Blob, String>) {
        let Some(job) = self.jobs.remove(&id) else {
            self.stats.unknown_ids += 1;
            return;
        };
        let now = Instant::now();
        let latency_ms = ms(now.duration_since(job.spawned));
        self.stats.done += 1;
        // The blob is consumed host-side (texture upload) or read for a few
        // bytes, then dropped here, which frees it on the host.
        let result = result.and_then(|blob| self.consume(job.task, job.role, &blob));
        match &result {
            Ok(_) => self.stats.ok += 1,
            Err(_) => self.stats.err += 1,
        }
        if matches!((job.task, &result), (Task::Decode(_), Ok(_))) {
            self.stats.tile_ms.push(latency_ms);
        }
        let done = Done {
            task: job.task,
            role: job.role,
            latency_ms,
            cancel_to_done_ms: job.cancelled_at.map(|t| ms(now.duration_since(t))),
            result,
        };
        if self.run.as_ref().is_some_and(|r| r.id == job.run) {
            self.run_on_done(done);
        }
    }

    fn consume(&mut self, task: Task, role: Role, blob: &Blob) -> Result<Outcome, String> {
        match task {
            Task::Decode(tile) if role.uploads() => {
                self.gpu.upload_tile(tile, blob)?;
                self.tile_loaded[tile as usize] = Some(Instant::now());
                self.stats.uploads += 1;
                Ok(Outcome::Uploaded)
            }
            Task::DecodeBlob if role.uploads() => {
                self.gpu.upload_tile(OPEN_TILE, blob)?;
                self.tile_loaded[OPEN_TILE as usize] = Some(Instant::now());
                self.stats.uploads += 1;
                Ok(Outcome::Uploaded)
            }
            Task::Spike => {
                let raw = blob.read_range(0, SPIKE_RESULT_BYTES);
                let raw: [u8; 16] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("spike-memory: result is {} bytes, want 16", raw.len()))?;
                let mut c = [0; 8];
                let mut p = [0; 8];
                c.copy_from_slice(&raw[..8]);
                p.copy_from_slice(&raw[8..]);
                Ok(Outcome::Spike { checksum: u64::from_le_bytes(c), peak: u64::from_le_bytes(p) })
            }
            _ => Ok(Outcome::Discarded),
        }
    }

    // ---- phases

    fn start_test(&mut self, kind: TestKind) {
        let id = self.next_run;
        self.next_run += 1;
        let now = Instant::now();
        let mut run = Run {
            kind,
            id,
            started: now,
            last_done: now,
            mem_before: guest_linear_mem_mib(),
            outstanding: 0,
            frames: 0,
            max_frame_ms: 0.0,
            acc: Acc::default(),
        };
        let plan = match kind {
            TestKind::Decode16 => {
                self.tile_loaded = [None; TILE_COUNT as usize];
                (0..TILE_COUNT).map(|t| (Task::Decode(t), Role::Tile)).collect()
            }
            TestKind::CancelStorm => storm_plan(),
            TestKind::SpikeMemory(_) => vec![(Task::Spike, Role::Spike)],
            TestKind::PanicRecovery => vec![(Task::Panic, Role::Panic)],
            // Request-driven (open_begin and the completions below); the single
            // outstanding unit is the pipeline itself, retired by its decode-blob
            // worker-done or by a failed step.
            TestKind::OpenFile => {
                run.outstanding = 1;
                Vec::new()
            }
        };
        let mut now_ids = Vec::new();
        for (task, role) in plan {
            let job = self.spawn(task, role, id);
            run.outstanding += 1;
            match role {
                Role::StormNow => now_ids.push(job),
                Role::StormStagger(b) => run.acc.stagger[b].push(job),
                _ => {}
            }
        }
        // Cancel-storm: the back half of the queue is cancelled before any
        // worker can reach it (fast-fail); the rest is cancelled over the next frames.
        for job in &now_ids {
            self.cancel(*job);
        }
        log(
            "INFO",
            &kind.name(),
            &format!(
                "dispatched {} job(s){} guest_mem={:.2}MiB",
                self.jobs.values().filter(|j| j.run == id).count(),
                if now_ids.is_empty() { String::new() } else { format!(", cancelled {} immediately,", now_ids.len()) },
                run.mem_before
            ),
        );
        self.run = Some(run);
        self.open_begin();
    }

    fn run_on_done(&mut self, d: Done) {
        let Some(mut run) = self.run.take() else { return };
        run.outstanding = run.outstanding.saturating_sub(1);
        run.last_done = Instant::now();
        let a = &mut run.acc;
        let ok = d.result.is_ok();
        if let Err(e) = &d.result {
            a.first_err.get_or_insert_with(|| format!("{} ({:?}): {}", d.task.name(), d.role, short_err(e)));
        }
        let mut follow = None;
        match (run.kind, d.role) {
            (TestKind::Decode16, _) => {
                a.tiles.add(matches!(d.result, Ok(Outcome::Uploaded)));
                a.tile_ms.push(d.latency_ms);
            }
            (TestKind::CancelStorm, Role::Control) => {
                a.control.add(matches!(d.result, Ok(Outcome::Uploaded)));
                a.control_ms.push(d.latency_ms);
            }
            (TestKind::CancelStorm, role) => {
                if d.task == Task::Spin {
                    a.spin.add(ok);
                    if let Err(e) = &d.result {
                        a.spin_err_sample.get_or_insert_with(|| short_err(e));
                    }
                } else {
                    a.storm_decode.add(ok);
                }
                match (role, d.cancel_to_done_ms) {
                    (Role::StormNow, Some(t)) => a.now_ms.push(t),
                    (Role::StormStagger(_), Some(t)) if d.task == Task::Spin => a.preempt_ms.push(t),
                    _ => {}
                }
            }
            (TestKind::SpikeMemory(n), _) => {
                let good = match &d.result {
                    Ok(Outcome::Spike { checksum, peak }) => {
                        a.spike_peak_mib.push(*peak as f64 / (1024.0 * 1024.0));
                        let good = *checksum == self.spike_checksum && *peak >= SPIKE_BYTES as u64;
                        if !good {
                            a.first_err.get_or_insert_with(|| {
                                format!(
                                    "checksum {checksum:#x} (want {:#x}), peak {peak} B (want >= {SPIKE_BYTES})",
                                    self.spike_checksum
                                )
                            });
                        }
                        good
                    }
                    _ => false,
                };
                a.spikes.add(good);
                a.spike_ms.push(d.latency_ms);
                // Sequential: the next spike starts only after this one's worker-done.
                if a.spikes.total() < n {
                    follow = Some((Task::Spike, Role::Spike));
                }
            }
            (TestKind::PanicRecovery, Role::Panic) => match &d.result {
                Err(e) => {
                    a.panic_err = Some(short_err(e));
                    follow = Some((Task::Decode(0), Role::Recovery));
                }
                Ok(_) => a.first_err = Some("panic-task returned Ok".into()),
            },
            (TestKind::PanicRecovery, _) => {
                a.recovery = Some(match d.result {
                    Ok(Outcome::Uploaded) => Ok(d.latency_ms),
                    Ok(_) => Err("decode result not uploaded".into()),
                    Err(e) => Err(short_err(&e)),
                });
            }
            (TestKind::OpenFile, _) => {
                let o = &mut a.open;
                o.mem_after = Some(guest_linear_mem_mib());
                if matches!(d.result, Ok(Outcome::Uploaded)) {
                    o.notes.push(format!(
                        "decode-blob worker -> {} MiB {TILE_SIZE}x{TILE_SIZE} Rgba16Float tile in 64 KiB strips -> \
                         write-texture-from-blob into tile {OPEN_TILE} ({:.1} ms)",
                        TILE_BYTES >> 20,
                        d.latency_ms
                    ));
                    o.step = OpenStep::Done;
                } else {
                    o.step = OpenStep::Failed;
                }
            }
        }
        if let Some((task, role)) = follow {
            let id = run.id;
            self.spawn(task, role, id);
            run.outstanding += 1;
        }
        self.run = Some(run);
    }

    /// Start queued phases, fire staggered cancels, finish or time out the
    /// current phase, and print the smoke summary.
    fn advance(&mut self) {
        if let Some(run) = self.run.as_mut() {
            let mut to_cancel = Vec::new();
            if run.kind == TestKind::CancelStorm {
                let elapsed = run.started.elapsed();
                for b in 0..STAGGER_BATCHES {
                    if !run.acc.fired[b] && run.frames >= b as u64 + 2 && elapsed >= STAGGER_STEP * (b as u32 + 1) {
                        run.acc.fired[b] = true;
                        to_cancel.extend_from_slice(&run.acc.stagger[b]);
                    }
                }
            }
            for id in to_cancel {
                self.cancel(id);
            }
        }

        if let Some(run) = self.run.as_ref() {
            if run.outstanding == 0 {
                let run = self.run.take().expect("checked above");
                let (pass, detail) = self.evaluate(&run);
                self.finish(run.kind, pass, detail);
            } else if run.started.elapsed() > PHASE_TIMEOUT {
                let run = self.run.take().expect("checked above");
                let stale: Vec<u64> = self.jobs.iter().filter(|(_, j)| j.run == run.id).map(|(id, _)| *id).collect();
                for id in &stale {
                    self.cancel(*id);
                }
                let detail = if matches!(run.acc.open.step, OpenStep::AwaitFile) && run.kind == TestKind::OpenFile {
                    format!(
                        "no file-opened event within {} s (start zenith-host with --open <file>)",
                        PHASE_TIMEOUT.as_secs()
                    )
                } else {
                    format!(
                        "timed out after {} s with {} job(s) outstanding (first error: {})",
                        PHASE_TIMEOUT.as_secs(),
                        run.outstanding,
                        run.acc.first_err.as_deref().unwrap_or("none")
                    )
                };
                self.finish(run.kind, false, detail);
            }
        }

        let warm = self.frames >= WARMUP_FRAMES || self.start.elapsed() >= WARMUP_MAX;
        if self.run.is_none() && warm {
            if let Some(kind) = self.queue.pop_front() {
                if self.smoke && self.smoke_started.is_none() {
                    self.smoke_started = Some((Instant::now(), guest_linear_mem_mib()));
                }
                self.start_test(kind);
            } else if self.smoke && !self.smoke_done {
                self.smoke_done = true;
                self.summary();
            }
        }
    }

    fn evaluate(&self, run: &Run) -> (bool, String) {
        let a = &run.acc;
        let wall = ms(run.last_done.duration_since(run.started));
        let ui = format!("UI {} frames, max frame {:.1} ms", run.frames, run.max_frame_ms);
        let err = a.first_err.as_deref().unwrap_or("none");
        let with_err = |pass: bool, detail: String| if pass { detail } else { format!("{detail}; first error: {err}") };
        match run.kind {
            TestKind::Decode16 => {
                let mem_after = guest_linear_mem_mib();
                let delta = mem_after - run.mem_before;
                let (mn, avg, mx) = min_avg_max(&a.tile_ms);
                let serial = mn * TILE_COUNT as f32;
                let pass = a.tiles.ok == TILE_COUNT && delta < MEM_FLAT_MIB;
                let detail = format!(
                    "{}/{TILE_COUNT} tiles decoded ({TILE_SIZE}x{TILE_SIZE} Rgba16Float, 64 KiB strips) and uploaded via \
                     write-texture-from-blob in {wall:.1} ms wall; spawn->done min/avg/max {mn:.1}/{avg:.1}/{mx:.1} ms \
                     (~{:.2}x vs 1 core = {TILE_COUNT} x min = {serial:.0} ms); guest_mem {:.2}->{mem_after:.2} MiB \
                     (delta {delta:+.2}, limit <{MEM_FLAT_MIB}); {ui}",
                    a.tiles.ok,
                    if wall > 0.0 { serial / wall } else { 0.0 },
                    run.mem_before,
                );
                (pass, with_err(pass, detail))
            }
            TestKind::CancelStorm => {
                let spins = (STORM_JOBS / 2) as u32;
                let done = a.spin.total() + a.storm_decode.total() + a.control.total();
                let total = (STORM_JOBS + CONTROL_TILES.len()) as u32;
                let pass = done == total
                    && a.spin.err == spins
                    && a.control.ok == CONTROL_TILES.len() as u32
                    && a.storm_decode.total() == spins;
                let (_, _, pre_max) = min_avg_max(&a.preempt_ms);
                let (_, _, now_max) = min_avg_max(&a.now_ms);
                let (_, _, ctl_max) = min_avg_max(&a.control_ms);
                let detail = format!(
                    "{done}/{total} worker-done in {wall:.1} ms; {}/{spins} uncooperative-spin Err (preempted; \
                     {} stagger-cancelled, cancel->done max {pre_max:.1} ms; e.g. {:?}); storm decode-tile {} Ok / {} \
                     Err (cancelled); {} queued jobs cancelled at dispatch, cancel->done max {now_max:.1} ms; \
                     {}/{} uncancelled sibling control tiles Ok+uploaded (max {ctl_max:.1} ms); {ui}",
                    a.spin.err,
                    a.preempt_ms.len(),
                    a.spin_err_sample.as_deref().unwrap_or("-"),
                    a.storm_decode.ok,
                    a.storm_decode.err,
                    a.now_ms.len(),
                    a.control.ok,
                    CONTROL_TILES.len(),
                );
                (pass, with_err(pass, detail))
            }
            TestKind::SpikeMemory(n) => {
                let pass = a.spikes.ok == n;
                let (pmin, pmax) = a
                    .spike_peak_mib
                    .iter()
                    .fold((f64::INFINITY, 0.0f64), |(lo, hi), &v| (lo.min(v), hi.max(v)));
                let runs: Vec<String> = a.spike_ms.iter().map(|t| format!("{t:.0}")).collect();
                let detail = format!(
                    "{}/{n} sequential runs Ok (48 MiB touched per run, checksum {:#x}); worker peak linear memory \
                     {:.1}-{:.1} MiB (> 32 MiB watermark, < 128 MiB cap); per-run ms [{}]; {ui}",
                    a.spikes.ok,
                    self.spike_checksum,
                    if pmin.is_finite() { pmin } else { 0.0 },
                    pmax,
                    runs.join(", "),
                );
                (pass, with_err(pass, detail))
            }
            TestKind::PanicRecovery => {
                let pass = a.panic_err.is_some() && matches!(a.recovery, Some(Ok(_)));
                let detail = format!(
                    "panic-task -> {}; follow-up decode-tile -> {}; {ui}",
                    match &a.panic_err {
                        Some(e) => format!("Err({e:?})"),
                        None => format!("no Err ({err})"),
                    },
                    match &a.recovery {
                        Some(Ok(t)) => format!("Ok + uploaded in {t:.1} ms"),
                        Some(Err(e)) => format!("Err({e:?})"),
                        None => "not run".into(),
                    },
                );
                (pass, detail)
            }
            TestKind::OpenFile => {
                let o = &a.open;
                let (mem_before, total) = match o.began {
                    Some((t, m)) => (m, ms(run.last_done.duration_since(t))),
                    None => (run.mem_before, 0.0),
                };
                let mem_after = o.mem_after.unwrap_or_else(guest_linear_mem_mib);
                let delta = mem_after - mem_before;
                let done = matches!(o.step, OpenStep::Done);
                let pass = done && a.first_err.is_none() && delta < MEM_FLAT_MIB;
                let detail = format!(
                    "{:?}: {}; {total:.1} ms total; UI guest_mem {mem_before:.2}->{mem_after:.2} MiB \
                     (delta {delta:+.2}, limit <{MEM_FLAT_MIB}); {ui}",
                    o.name,
                    if o.notes.is_empty() { "no step completed".to_owned() } else { o.notes.join("; ") },
                );
                (pass, with_err(pass, detail))
            }
        }
    }

    // ---- open-file-pipeline

    /// `file-opened`: enqueue every delivered file so multiple `--open` args,
    /// positional files, or drops each run their own `open-file-pipeline` phase
    /// instead of overwriting or stranding earlier/later arrivals.
    fn on_file_opened(&mut self, of: OpenedFile) {
        log(
            "INFO",
            "file-opened",
            &format!("{:?} (parent-dir={})", of.display_name, of.parent_dir.is_some()),
        );
        self.opened.push_back(of);
        let awaiting_slots = usize::from(
            self.run
                .as_ref()
                .is_some_and(|r| r.kind == TestKind::OpenFile && matches!(r.acc.open.step, OpenStep::AwaitFile)),
        ) + self.queue.iter().filter(|k| **k == TestKind::OpenFile).count();
        if self.opened.len() > awaiting_slots {
            self.queue.push_back(TestKind::OpenFile);
        }
        self.open_begin();
        self.real_input = true;
    }

    /// The running open-file-pipeline phase, if it is at a step matching `at`.
    fn open_run(&mut self, at: impl Fn(&OpenStep) -> bool) -> Option<&mut Run> {
        self.run.as_mut().filter(|r| r.kind == TestKind::OpenFile && at(&r.acc.open.step))
    }

    /// Once both the phase runs and a file has arrived: check parent-dir and
    /// `open-child` confinement, then request `list-dir`.
    fn open_begin(&mut self) {
        if self.opened.is_empty() {
            return;
        }
        // Field borrows (not `open_run`): `self.opened` is popped below.
        let Some(run) = self
            .run
            .as_mut()
            .filter(|r| r.kind == TestKind::OpenFile && matches!(r.acc.open.step, OpenStep::AwaitFile))
        else {
            return;
        };
        let Some(of) = self.opened.pop_front() else { return };
        let OpenedFile { display_name, file, parent_dir } = of;
        let o = &mut run.acc.open;
        let now = Instant::now();
        o.began = Some((now, guest_linear_mem_mib()));
        o.step_started = Some(now);
        o.stat_size = file.stat().ok().map(|st| st.size);
        drop(file);
        o.name = display_name;
        let Some(dir) = parent_dir else {
            return open_fail(run, "file-opened.parent-dir is None (want the file's directory)".into());
        };
        let mut rejected = Vec::new();
        for name in ESCAPE_NAMES {
            match host_fs::open_child(&dir, name) {
                Ok(_) => return open_fail(run, format!("open-child(dir, {name:?}) returned Ok: escaped the parent directory")),
                Err(e) => rejected.push(format!("{name:?} (Err {:?})", short_err(&e))),
            }
        }
        o.notes.push(format!("parent-dir Some; open-child rejected {}", rejected.join(" and ")));
        o.step = OpenStep::Listing(host_fs::list_dir(&dir));
        o.dir = Some(dir);
    }

    /// `dir-listed`: the listing must be sorted and contain the opened file;
    /// then `open-child` it and request `read-descriptor-to-blob`.
    fn on_dir_listed(&mut self, id: u64, result: Result<Vec<String>, String>) {
        let Some(run) = self.open_run(|s| matches!(s, OpenStep::Listing(r) if *r == id)) else {
            return log("INFO", "list-dir", &format!("unmatched request {id}"));
        };
        let o = &mut run.acc.open;
        let names = match result {
            Ok(names) => names,
            Err(e) => return open_fail(run, format!("list-dir: {e}")),
        };
        if let Some(w) = names.windows(2).find(|w| w[0] > w[1]) {
            return open_fail(run, format!("list-dir not sorted: {:?} before {:?}", w[0], w[1]));
        }
        if names.binary_search(&o.name).is_err() {
            let err = format!("list-dir ({} entries) lacks {:?}", names.len(), o.name);
            return open_fail(run, err);
        }
        let now = Instant::now();
        let list_ms = o.step_started.map_or(0.0, |t| ms(now.duration_since(t)));
        o.notes.push(format!("list-dir {} sorted entries incl. the file ({list_ms:.1} ms)", names.len()));
        drop(names);
        let Some(dir) = o.dir.as_ref() else { return open_fail(run, "parent dir lost".into()) };
        let child = match host_fs::open_child(dir, &o.name) {
            Ok(child) => child,
            Err(e) => {
                let err = format!("open-child(dir, {:?}): {e}", o.name);
                return open_fail(run, err);
            }
        };
        o.step = OpenStep::Reading(host_fs::read_descriptor_to_blob(&child));
        o.child = Some(child);
        o.step_started = Some(now);
    }

    /// `read-done`: hand the file blob, unread, to a `decode-blob` worker.
    fn on_read_done(&mut self, id: u64, result: Result<Blob, String>) {
        let Some(run) = self.open_run(|s| matches!(s, OpenStep::Reading(r) if *r == id)) else {
            return log("INFO", "read-descriptor-to-blob", &format!("unmatched request {id}"));
        };
        let o = &mut run.acc.open;
        o.child = None;
        let blob = match result {
            Ok(blob) => blob,
            Err(e) => return open_fail(run, format!("read-descriptor-to-blob: {e}")),
        };
        let size = blob.size();
        if let Some(stat) = o.stat_size.filter(|s| *s != size) {
            return open_fail(run, format!("read-descriptor-to-blob: {size} bytes, descriptor.stat says {stat}"));
        }
        let read_ms = o.step_started.map_or(0.0, |t| ms(t.elapsed()));
        o.notes.push(format!(
            "open-child + read-descriptor-to-blob {size} B{} ({read_ms:.1} ms)",
            if o.stat_size.is_some() { " (= stat size)" } else { "" }
        ));
        o.step = OpenStep::Decoding;
        let run_id = run.id;
        // The blob handle moves to the worker; its bytes never enter this instance.
        self.spawn_with(Task::DecodeBlob, Role::OpenFile, run_id, blob);
    }

    fn finish(&mut self, kind: TestKind, pass: bool, detail: String) {
        let name = kind.name();
        log(if pass { "PASS" } else { "FAIL" }, &name, &detail);
        self.results.push(TestResult { name, pass, detail });
        self.real_input = true; // repaint the HUD once with the result
    }

    fn summary(&mut self) {
        let (t0, mem0) = self.smoke_started.unwrap_or((self.start, 0.0));
        let passed = self.results.iter().filter(|r| r.pass).count();
        let failed: Vec<&str> = self.results.iter().filter(|r| !r.pass).map(|r| r.name.as_str()).collect();
        println!(
            "[worker-demo] SUMMARY: {}",
            format_args!(
                "{passed}/{} PASS{} in {:.1} s; guest_mem {mem0:.2}->{:.2} MiB; {} frames; jobs spawned={} done={} \
                 ok={} err={} cancel()={}",
                self.results.len(),
                if failed.is_empty() { String::new() } else { format!(" (FAIL: {})", failed.join(", ")) },
                t0.elapsed().as_secs_f32(),
                guest_linear_mem_mib(),
                self.frames,
                self.stats.spawned,
                self.stats.done,
                self.stats.ok,
                self.stats.err,
                self.stats.cancels,
            ),
        );
    }

    /// Smooth fade-in is used in interactive viewing; non-interactive / smoke /
    /// bench runs show uploaded tiles at full opacity immediately so settling
    /// to `Action::Wait` never freezes a half-faded placeholder.
    fn fades_enabled(&self) -> bool {
        !(self.headless || self.auto_wait || self.smoke || self.bench.is_some())
    }

    fn any_tile_fading(&self) -> bool {
        self.fades_enabled()
            && self
                .tile_loaded
                .iter()
                .flatten()
                .any(|t| t.elapsed().as_secs_f32() < FADE_SECS)
    }

    /// Non-interactive runs settle to `wait` unless real input arrives.
    fn settled(&self) -> bool {
        let idle = self.run.is_none() && self.queue.is_empty();
        let smoke_settled = self.smoke && self.smoke_done;
        let auto_settled = !self.smoke && idle && (self.auto_wait || self.headless);
        let bench_settled = self.bench.as_ref().is_some_and(|b| b.done);
        smoke_settled || auto_settled || bench_settled
    }

    // ---- camera

    /// (centre in tile units, physical pixels per tile).
    fn camera(&self, w: f32, h: f32) -> ([f32; 2], f32) {
        let span = GRID as f32 + (GRID - 1) as f32 * GAP;
        let fit = 0.92 * w.min(h) / span;
        let mut center = [span * 0.5 + self.pan[0], span * 0.5 + self.pan[1]];
        let mut zoom = self.zoom;
        if self.animate {
            let t = self.start.elapsed().as_secs_f32();
            center[0] += 0.9 * (t * 0.21).sin();
            center[1] += 0.7 * (t * 0.17 + 1.0).sin();
            zoom *= 1.0 + 0.35 * (0.5 + 0.5 * (t * 0.13).sin());
        }
        (center, fit * zoom)
    }

    // ---- HUD

    fn ui(&mut self, ctx: &egui::Context) {
        egui::Window::new("zenith · worker tiles")
            .default_pos([12.0, 12.0])
            .default_width(420.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.heading("ACES filmic HDR tile grid");
                ui.add(egui::Slider::new(&mut self.exposure_ev, -4.0..=4.0).text("exposure (EV)"));
                ui.checkbox(&mut self.animate, "animate pan / zoom");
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
                ui.label(format!(
                    "guest linear memory {:.2} MiB · host budget {:.0} MiB",
                    guest_linear_mem_mib(),
                    self.budget_mib
                ));
                ui.label(format!("fonts: {}", self.egui.font_status()));
                ui.separator();

                ui.strong("workers");
                let count = |t: fn(&Task) -> bool| self.jobs.values().filter(|j| t(&j.task)).count();
                ui.label(format!(
                    "active jobs {} (decode {} · spin {} · spike {} · panic {})",
                    self.jobs.len(),
                    count(|t| matches!(t, Task::Decode(_) | Task::DecodeBlob)),
                    count(|t| *t == Task::Spin),
                    count(|t| *t == Task::Spike),
                    count(|t| *t == Task::Panic),
                ));
                let s = &self.stats;
                ui.label(format!(
                    "spawned {} · done {} · ok {} · err {} · cancel() {}",
                    s.spawned, s.done, s.ok, s.err, s.cancels
                ));
                let loaded = self.tile_loaded.iter().filter(|t| t.is_some()).count();
                ui.label(format!("tiles on GPU {loaded}/{TILE_COUNT} · blob uploads {}", s.uploads));
                let (mn, avg, mx) = min_avg_max(&s.tile_ms);
                ui.label(format!(
                    "tile decode latency last {:.1} ms · min/avg/max {mn:.1}/{avg:.1}/{mx:.1} ms",
                    s.tile_ms.last().copied().unwrap_or(0.0)
                ));
                match &self.run {
                    Some(run) => ui.label(format!(
                        "running {} · {:.1} s · {} outstanding",
                        run.kind.name(),
                        run.started.elapsed().as_secs_f32(),
                        run.outstanding
                    )),
                    None => ui.label("idle"),
                };
                ui.separator();

                let idle = self.run.is_none() && self.queue.is_empty();
                ui.horizontal_wrapped(|ui| {
                    for (label, kind) in [
                        ("Decode 16 tiles", TestKind::Decode16),
                        ("Cancel storm", TestKind::CancelStorm),
                        ("Spike memory", TestKind::SpikeMemory(1)),
                        ("Panic task", TestKind::PanicRecovery),
                    ] {
                        if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
                            self.queue.push_back(kind);
                        }
                    }
                });
                for r in self.results.iter().rev().take(6) {
                    let color = if r.pass { egui::Color32::LIGHT_GREEN } else { egui::Color32::LIGHT_RED };
                    ui.colored_label(color, format!("{} {}", if r.pass { "PASS" } else { "FAIL" }, r.name))
                        .on_hover_text(&r.detail);
                }
                ui.separator();
                ui.small("drag to pan · scroll to zoom · Q / Esc quits");
            });
    }

    fn bench_tick(&mut self, now: Instant) {
        let Some(b) = self.bench.as_mut().filter(|b| !b.done) else {
            return;
        };
        let start = *b.start.get_or_insert(now);
        b.draws += 1;
        if b.draws < b.target {
            return;
        }
        b.done = true;
        let wall = ms(now.duration_since(start));
        let mut iv = b.intervals_ms.clone();
        iv.sort_by(f32::total_cmp);
        let (mn, avg, mx) = min_avg_max(&iv);
        let p95 = iv.get(((iv.len() as f32 * 0.95) as usize).min(iv.len().saturating_sub(1))).copied().unwrap_or(0.0);
        log(
            "BENCH",
            "frames",
            &format!(
                "draws={} wall={wall:.1}ms avg_frame={avg:.3}ms min={mn:.3}ms p95={p95:.3}ms max={mx:.3}ms fps={:.1} \
                 guest_mem={:.2}MiB surface={}x{} {:?}",
                b.draws,
                if avg > 0.0 { 1000.0 / avg } else { 0.0 },
                guest_linear_mem_mib(),
                self.egui.surface_config().width,
                self.egui.surface_config().height,
                self.gpu.format,
            ),
        );
    }
}

/// End the open-file-pipeline phase as failed (no worker is in flight yet:
/// every failure precedes the `decode-blob` spawn).
fn open_fail(run: &mut Run, err: String) {
    run.last_done = Instant::now();
    run.acc.first_err.get_or_insert(err);
    run.acc.open.step = OpenStep::Failed;
    run.acc.open.child = None;
    run.outstanding = 0;
}

/// Cancel-storm dispatch order: 50 storm jobs alternating `uncooperative-spin`
/// / `decode-tile` (the front 25 cancelled in staggered batches, the back 25
/// immediately) with 4 never-cancelled control decodes interleaved, two of them
/// in the first wave so they run beside spinning workers.
fn storm_plan() -> Vec<(Task, Role)> {
    let mut plan = Vec::with_capacity(STORM_JOBS + CONTROL_TILES.len());
    let mut controls = CONTROL_TILES.iter();
    for i in 0..STORM_JOBS {
        let task = if i % 2 == 0 { Task::Spin } else { Task::Decode((i as u32 / 2) % TILE_COUNT) };
        let role = if i < STORM_JOBS / 2 { Role::StormStagger(i % STAGGER_BATCHES) } else { Role::StormNow };
        plan.push((task, role));
        if CONTROL_AFTER.contains(&i)
            && let Some(&tile) = controls.next()
        {
            plan.push((Task::Decode(tile), Role::Control));
        }
    }
    plan
}

impl ZenithApp for WorkerDemo {
    fn init(win: &Window) -> Self {
        let args: Vec<String> = std::env::args().collect();
        let mut smoke_workers = false;
        let mut smoke_open = false;
        let mut auto_wait = false;
        let mut bench = None;
        let mut it = args.iter().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--smoke-workers" => smoke_workers = true,
                "--smoke-open" => smoke_open = true,
                "--auto-wait" => auto_wait = true,
                "--bench-frames" => {
                    let n: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(600);
                    bench = Some(Bench { target: n.max(1), draws: 0, start: None, intervals_ms: Vec::new(), done: false });
                }
                other => log("INFO", "args", &format!("ignoring unknown arg {other:?}")),
            }
        }
        let headless = std::env::var("ZENITH_MODE").as_deref() == Ok("headless");
        win.set_title("zenith worker-demo");

        let (device, queue) = zenith_wgpu::host_device_and_queue();
        let egui = EguiShell::new(win, &device, &queue);
        log("INFO", "fonts", egui.font_status());
        let config = *egui.surface_config();
        let format = egui.format();
        let gpu = Gpu::new(device, queue, format);

        let smoke = smoke_workers || smoke_open;
        let mut queue = VecDeque::new();
        if smoke_workers {
            queue.extend([TestKind::Decode16, TestKind::CancelStorm, TestKind::SpikeMemory(5), TestKind::PanicRecovery]);
        }
        if smoke_open {
            queue.push_back(TestKind::OpenFile);
        }
        if !smoke {
            queue.push_back(TestKind::Decode16);
        }
        let budget_mib = system::memory_budget_bytes() as f64 / (1024.0 * 1024.0);
        let info = gpu.device.adapter_info();
        log(
            "INFO",
            "init",
            &format!(
                "adapter={:?} surface={}x{}@{:.2} {format:?} headless={headless} smoke_workers={smoke_workers} smoke_open={smoke_open} auto_wait={auto_wait} \
                 bench={:?} tiles={TILE_COUNT}x{TILE_SIZE}^2 Rgba16Float ({} MiB) guest_mem={:.2}MiB budget={budget_mib:.0}MiB",
                info.name,
                config.width,
                config.height,
                config.scale_factor,
                bench.as_ref().map(|b| b.target),
                (TILE_BYTES * u64::from(TILE_COUNT)) >> 20,
                guest_linear_mem_mib(),
            ),
        );

        Self {
            gpu,
            egui,
            start: Instant::now(),
            real_input: true,
            dragging: false,
            animate: !headless && !auto_wait,
            pan: [0.0, 0.0],
            zoom: 1.0,
            tile_px: 0.0,
            exposure_ev: 0.0,
            budget_mib,
            frames: 0,
            last_draw: None,
            frame_ms: 0.0,
            fps_ema: 0.0,
            jobs: HashMap::new(),
            stats: Stats::default(),
            tile_loaded: [None; TILE_COUNT as usize],
            spike_checksum: tasks::spike_expected_checksum(),
            queue,
            run: None,
            next_run: 1,
            results: Vec::new(),
            headless,
            smoke,
            opened: VecDeque::new(),
            smoke_started: None,
            smoke_done: false,
            auto_wait,
            bench,
            quit: false,
        }
    }

    fn update(&mut self, _win: &Window, events: Vec<Sample>) -> Action {
        for sample in events {
            match sample.event {
                InputEvent::CloseRequested => self.quit = true,
                InputEvent::WorkerDone((id, result)) => self.on_worker_done(id, result),
                InputEvent::FileOpened(of) => self.on_file_opened(of),
                InputEvent::DirListed((id, result)) => self.on_dir_listed(id, result),
                InputEvent::ReadDone((id, result)) => self.on_read_done(id, result),
                event => self.on_input(&event),
            }
        }
        self.gpu.set_format(self.egui.format());

        self.advance();

        if self.quit {
            return Action::Quit;
        }
        let busy = self.run.is_some() || !self.queue.is_empty();
        if self.bench.as_ref().is_some_and(|b| !b.done) || (self.smoke && !self.smoke_done) || busy {
            return Action::Redraw;
        }
        let settled = self.settled();
        if self.real_input
            || (!settled && (self.animate || !self.jobs.is_empty() || self.egui.wants_repaint() || self.any_tile_fading()))
        {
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
            if let Some(run) = self.run.as_mut().filter(|r| r.frames > 0) {
                run.max_frame_ms = run.max_frame_ms.max(self.frame_ms);
            }
        }
        if let Some(run) = self.run.as_mut() {
            run.frames += 1;
        }
        self.last_draw = Some(t0);
        self.frames += 1;
        self.real_input = false;

        // ---- egui pass (input, IME toggle, tessellation, texture uploads)
        let frame = EguiShell::run_pass_with(self, win, |app| &mut app.egui, Self::ui);
        let (w, h) = {
            let config = self.egui.surface_config();
            (config.width.max(1), config.height.max(1))
        };

        // ---- uniforms (camera, exposure, per-tile fade-in)
        let (center, tile_px) = self.camera(w as f32, h as f32);
        self.tile_px = tile_px;
        let mut fade = [[0.0f32; 4]; 4];
        let fades = self.fades_enabled();
        for (i, loaded) in self.tile_loaded.iter().enumerate() {
            fade[i / 4][i % 4] = match loaded {
                None => 0.0,
                Some(_) if !fades => 1.0,
                Some(t) => (t.elapsed().as_secs_f32() / FADE_SECS).min(1.0),
            };
        }
        let params = Params {
            exposure_ev: self.exposure_ev,
            encode_srgb: needs_srgb_encode(self.gpu.format).into(),
            tile_px,
            gap: GAP,
            center,
            viewport: [w as f32, h as f32],
            fade,
        };
        if self.gpu.params != Some(params) {
            self.gpu.params = Some(params);
            self.gpu.queue.write_buffer(&self.gpu.params_buffer, 0, bytemuck::bytes_of(&params));
        }

        // ---- tone-mapped tile grid, then the egui HUD over it, into the borrowed swapchain view
        let Gpu { pipeline, params_group, tile_groups, .. } = &self.gpu;
        self.egui.render(frame, target, |enc, view| {
            let mut pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("tile-tonemap"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color { r: 0.006, g: 0.006, b: 0.008, a: 1.0 }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            pass.set_pipeline(pipeline);
            pass.set_bind_group(0, params_group, &[]);
            for (i, group) in tile_groups.iter().enumerate() {
                pass.set_bind_group(1, group, &[]);
                let i = i as u32;
                pass.draw(0..6, i..i + 1);
            }
        });

        // HUD buttons queue phases during the egui pass: start them now rather
        // than waiting for the next update.
        self.advance();
        self.bench_tick(Instant::now());
    }

    fn shutdown(&mut self) {
        log(
            "INFO",
            "shutdown",
            &format!(
                "frames={} jobs_in_flight={} guest_mem={:.2}MiB",
                self.frames,
                self.jobs.len(),
                guest_linear_mem_mib()
            ),
        );
    }
}

export_app_with_workers!(WorkerDemo, tasks::Tasks);
