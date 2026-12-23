//! One `Arc<wgpu_core::global::Global>` drives the winit surface, adapter,
//! device, queue, swapchain acquire/present, and the vendored `wasi:webgpu`
//! implementation (`zenith-webgpu`) through the same `Global` + `ResourceTable`.
//!
//! Frame lifecycle (`Gpu::frame`):
//!   acquire -> create view -> host clear pass -> `app::draw(view)` ->
//!   drop view (the runner already released leaked swapchain passes/encoders and
//!   revoked the guest handle) ->
//!   `pre_present_notify` -> present -> drop texture id -> `device_poll`.
//! Guards: zero-area/minimized skip, Timeout/Occluded skip, Outdated/Lost
//! reconfigure, capped consecutive `Suboptimal` reconfigures.

use std::borrow::Cow;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use wasmtime::component::Resource;
use wasmtime::{Result, bail, format_err};
use wgpu_core::global::Global;
use wgpu_core::id::{AdapterId, DeviceId, QueueId, SurfaceId, TextureId, TextureViewId};
use wgpu_types as wgt;
use winit::window::Window;

use zenith_webgpu::host::{self, BufferInfo, HostGpu, TextureInfo};
use zenith_webgpu::{
    Buffer, Device, MpscPollNotifier, PollDevicesConfig, PollDevicesRequest, PollNotifier, Queue,
    SwapchainTracker, Texture, WasiWebGpuOptions,
};

use crate::bindings::zenith::desktop::gpu_bridge::{GpuTextureFormat, Host, SurfaceConfig};
use crate::blob::{BlobBudget, BlobReservation, HostBlob};
use crate::state::{Completion, HostState};

/// Max back-to-back `Suboptimal` frames we reconfigure for (Wayland can report
/// Suboptimal persistently during interactive resizes; avoid reconfigure storms).
const MAX_SUBOPTIMAL_RECONFIGURES: u32 = 3;

/// What `wasi:webgpu` and `gpu-bridge` need from the GPU (lives in `HostState`).
pub struct GpuShared {
    /// The one Global: the vendored `wasi:webgpu` host resolves guest ids through it too.
    pub global: Arc<Global>,
    /// Lends the host's live device/queue (`gpu-bridge.host-device` / `host-queue`).
    pub host: HostGpu,
    /// Wakes the session's [`PollThread`] while GPU async work is pending.
    pub poll_notifier: MpscPollNotifier,
    /// Passes/encoders/command buffers that reference the swapchain view lent to `draw`.
    pub swapchain: SwapchainTracker,
    pub webgpu_options: WasiWebGpuOptions,
}

/// Dedicated thread running `zenith_webgpu::poll_devices_loop`.
///
/// Idle, it parks in `requests.recv()`: no CPU, no wakeups, no epoch ticks. A
/// `wasi:webgpu` async op or `read-buffer-to-blob` notifies it, and it polls
/// `poll_all_devices` every 1 ms until every queue is empty, so map/done
/// callbacks fire even while the guest sits in `action::wait`.
///
/// The loop exits once every notifier is gone. The only one lives in the
/// store's `GpuShared`, so drop the runner (store) first; `Drop` then joins
/// with a bound.
pub struct PollThread {
    done: mpsc::Receiver<()>,
    handle: Option<JoinHandle<()>>,
}

impl PollThread {
    pub fn spawn(global: Arc<Global>) -> Result<(MpscPollNotifier, Self)> {
        let (sender, requests) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("zenith-gpu-poll".into())
            .spawn(move || {
                zenith_webgpu::poll_devices_loop(&global, requests, PollDevicesConfig::default());
                let _ = done_tx.send(());
            })?;
        Ok((
            MpscPollNotifier(sender),
            Self {
                done,
                handle: Some(handle),
            },
        ))
    }
}

impl Drop for PollThread {
    fn drop(&mut self) {
        match self.done.recv_timeout(Duration::from_millis(500)) {
            // Exited (or panicked, which disconnects `done`): reap it.
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                eprintln!("zenith-host: GPU poll thread still has a live notifier at exit; detaching it");
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct GpuStats {
    pub frames_presented: u64,
    pub frames_skipped: u64,
    pub reconfigures: u64,
    pub suboptimal: u64,
    pub views_created: u64,
    pub views_dropped: u64,
}

enum Target {
    Surface {
        id: SurfaceId,
        /// Keeps the native window alive for as long as the surface exists.
        _window: Arc<Window>,
        configured: bool,
        alpha_mode: wgt::CompositeAlphaMode,
    },
    Offscreen {
        texture: Option<TextureId>,
    },
}

pub struct Gpu {
    pub global: Arc<Global>,
    pub adapter: AdapterId,
    pub device: DeviceId,
    pub queue: QueueId,
    pub adapter_info: wgt::AdapterInfo,
    target: Target,
    pub format: wgt::TextureFormat,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f64,
    pub generation: u64,
    suboptimal_streak: u32,
    pub stats: GpuStats,
}

pub enum FrameOutcome {
    Presented,
    Skipped(&'static str),
}

fn label(s: &str) -> wgpu_core::Label<'_> {
    Some(Cow::Borrowed(s))
}

pub fn wit_format(f: wgt::TextureFormat) -> GpuTextureFormat {
    use wgt::TextureFormat as F;
    match f {
        F::Bgra8Unorm => GpuTextureFormat::Bgra8unorm,
        F::Bgra8UnormSrgb => GpuTextureFormat::Bgra8unormSrgb,
        F::Rgba8Unorm => GpuTextureFormat::Rgba8unorm,
        F::Rgba8UnormSrgb => GpuTextureFormat::Rgba8unormSrgb,
        F::Rgba16Float => GpuTextureFormat::Rgba16float,
        F::Rgb10a2Unorm => GpuTextureFormat::Rgb10a2unorm,
        _ => GpuTextureFormat::Bgra8unorm,
    }
}

fn request_device(global: &Global, adapter: AdapterId) -> Result<(DeviceId, QueueId)> {
    let desc = wgt::DeviceDescriptor {
        label: label("zenith-device"),
        required_features: wgt::Features::empty(),
        // WebGPU default limits (what a guest's own `request-device` gets), with the
        // adapter's max texture dimensions for large swapchains / images.
        required_limits: wgt::Limits::default().using_resolution(global.adapter_limits(adapter)),
        experimental_features: wgt::ExperimentalFeatures::disabled(),
        memory_hints: wgt::MemoryHints::MemoryUsage,
        trace: wgt::Trace::Off,
    };
    global
        .adapter_request_device(adapter, &desc, None, None)
        .map_err(|e| format_err!("request_device: {e}"))
}

impl Gpu {
    /// Real surface on the winit window (Vulkan on Linux/Wayland).
    pub fn new_windowed(window: Arc<Window>, display: winit::event_loop::OwnedDisplayHandle) -> Result<Self> {
        let mut desc = wgt::InstanceDescriptor::new_with_display_handle(Box::new(display)).with_env();
        if desc.backends.is_empty() {
            desc.backends = wgt::Backends::PRIMARY;
        }
        let global = Arc::new(Global::new("zenith", desc, None));
        let raw_display = window.display_handle().map_err(|e| format_err!("{e}"))?.as_raw();
        let raw_window = window.window_handle().map_err(|e| format_err!("{e}"))?.as_raw();
        // SAFETY: the window outlives the surface: `Target::Surface` holds an
        // `Arc<Window>` and `Drop for Gpu` drops the surface first.
        let surface = unsafe { global.instance_create_surface(Some(raw_display), raw_window, None) }
            .map_err(|e| format_err!("create_surface: {e}"))?;
        let adapter = global
            .request_adapter(
                &wgt::RequestAdapterOptions {
                    power_preference: wgt::PowerPreference::HighPerformance,
                    force_fallback_adapter: false,
                    compatible_surface: Some(surface),
                    apply_limit_buckets: false,
                },
                wgt::Backends::all(),
                None,
            )
            .map_err(|e| format_err!("request_adapter: {e}"))?;
        let adapter_info = global.adapter_get_info(adapter);
        let (device, queue) = request_device(&global, adapter)?;

        let caps = global
            .surface_get_capabilities(surface, adapter)
            .map_err(|e| format_err!("surface caps: {e}"))?;
        // Linear (non-sRGB) 8-bit swapchain; the M2b HDR pass tone-maps into it.
        let format = [wgt::TextureFormat::Bgra8Unorm, wgt::TextureFormat::Rgba8Unorm]
            .into_iter()
            .find(|f| caps.formats.contains(f))
            .or_else(|| caps.formats.first().copied())
            .ok_or_else(|| format_err!("surface reports no formats"))?;
        let alpha_mode = caps
            .alpha_modes
            .first()
            .copied()
            .unwrap_or(wgt::CompositeAlphaMode::Auto);
        let size = window.inner_size();
        let mut gpu = Self {
            global,
            adapter,
            device,
            queue,
            adapter_info,
            target: Target::Surface {
                id: surface,
                _window: Arc::clone(&window),
                configured: false,
                alpha_mode,
            },
            format,
            width: size.width,
            height: size.height,
            scale_factor: window.scale_factor(),
            generation: 0,
            suboptimal_streak: 0,
            stats: GpuStats::default(),
        };
        gpu.configure(size.width, size.height, window.scale_factor())?;
        Ok(gpu)
    }

    /// Headless: wgpu-core `noop` backend + an offscreen render target, so the
    /// whole Global/device/view lifecycle is exercised without a display.
    pub fn new_headless(width: u32, height: u32) -> Result<Self> {
        let mut desc = wgt::InstanceDescriptor::new_without_display_handle();
        desc.backends = wgt::Backends::NOOP;
        desc.backend_options.noop.enable = true;
        let global = Arc::new(Global::new("zenith-headless", desc, None));
        let adapter = global
            .request_adapter(
                &wgt::RequestAdapterOptions {
                    power_preference: wgt::PowerPreference::None,
                    force_fallback_adapter: false,
                    compatible_surface: None,
                    apply_limit_buckets: false,
                },
                wgt::Backends::NOOP,
                None,
            )
            .map_err(|e| format_err!("request_adapter(noop): {e}"))?;
        let adapter_info = global.adapter_get_info(adapter);
        let (device, queue) = request_device(&global, adapter)?;
        let mut gpu = Self {
            global,
            adapter,
            device,
            queue,
            adapter_info,
            target: Target::Offscreen { texture: None },
            format: wgt::TextureFormat::Bgra8Unorm,
            width,
            height,
            scale_factor: 1.0,
            generation: 0,
            suboptimal_streak: 0,
            stats: GpuStats::default(),
        };
        gpu.configure(width, height, 1.0)?;
        Ok(gpu)
    }

    /// Per-session GPU state for the store. Installs the device-lost listener on
    /// the host device, so call it once per session.
    pub fn shared(&self, poll_notifier: MpscPollNotifier) -> GpuShared {
        GpuShared {
            global: Arc::clone(&self.global),
            host: HostGpu::new(&self.global, self.adapter, self.device, self.queue),
            poll_notifier,
            swapchain: SwapchainTracker::new(),
            webgpu_options: WasiWebGpuOptions::default(),
        }
    }

    pub fn surface_config(&self) -> SurfaceConfig {
        SurfaceConfig {
            generation: self.generation,
            format: wit_format(self.format),
            width: self.width,
            height: self.height,
            scale_factor: self.scale_factor,
        }
    }

    pub fn is_zero_area(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// (Re)configure the swapchain / offscreen target. Zero area (minimized)
    /// leaves it unconfigured and frames are skipped until a real size arrives.
    pub fn configure(&mut self, width: u32, height: u32, scale_factor: f64) -> Result<()> {
        self.width = width;
        self.height = height;
        self.scale_factor = scale_factor;
        self.generation += 1;
        self.stats.reconfigures += 1;
        let (global, device, format) = (Arc::clone(&self.global), self.device, self.format);
        match &mut self.target {
            Target::Surface {
                id,
                configured,
                alpha_mode,
                ..
            } => {
                if width == 0 || height == 0 {
                    *configured = false;
                    return Ok(());
                }
                let config = wgt::SurfaceConfiguration {
                    usage: wgt::TextureUsages::RENDER_ATTACHMENT,
                    format,
                    color_space: Default::default(),
                    width,
                    height,
                    present_mode: wgt::PresentMode::Fifo,
                    desired_maximum_frame_latency: 2,
                    alpha_mode: *alpha_mode,
                    view_formats: vec![],
                };
                if let Some(e) = global.surface_configure(*id, device, &config) {
                    *configured = false;
                    bail!("surface_configure: {e}");
                }
                *configured = true;
            }
            Target::Offscreen { texture } => {
                if let Some(t) = texture.take() {
                    global.texture_drop(t);
                }
                if width == 0 || height == 0 {
                    return Ok(());
                }
                let desc = wgt::TextureDescriptor {
                    label: label("zenith-offscreen"),
                    size: wgt::Extent3d {
                        width,
                        height,
                        depth_or_array_layers: 1,
                    },
                    mip_level_count: 1,
                    sample_count: 1,
                    dimension: wgt::TextureDimension::D2,
                    format,
                    usage: wgt::TextureUsages::RENDER_ATTACHMENT | wgt::TextureUsages::COPY_SRC,
                    view_formats: vec![],
                };
                let (t, err) = global.device_create_texture(device, &desc, None);
                if let Some(e) = err {
                    global.texture_drop(t);
                    bail!("offscreen texture: {e}");
                }
                *texture = Some(t);
            }
        }
        Ok(())
    }

    fn clear_pass(&self, view: TextureViewId, color: wgt::Color) -> Result<()> {
        let g = &self.global;
        let (enc, err) = g.device_create_command_encoder(
            self.device,
            &wgt::CommandEncoderDescriptor {
                label: label("zenith-clear"),
            },
            None,
        );
        if let Some(e) = err {
            g.command_encoder_drop(enc);
            bail!("create_command_encoder: {e}");
        }
        let attachments = [Some(wgpu_core::command::RenderPassColorAttachment {
            view,
            depth_slice: None,
            resolve_target: None,
            load_op: wgpu_core::command::LoadOp::Clear(color),
            store_op: wgpu_core::command::StoreOp::Store,
        })];
        let (mut pass, err) = g.command_encoder_begin_render_pass(
            enc,
            &wgpu_core::command::RenderPassDescriptor {
                label: label("zenith-clear-pass"),
                color_attachments: Cow::Borrowed(&attachments),
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            },
        );
        let end = g.render_pass_end(&mut pass);
        let (cmd, finish_err) = g.command_encoder_finish(
            enc,
            &wgt::CommandBufferDescriptor {
                label: label("zenith-clear-cmd"),
            },
            None,
        );
        g.command_encoder_drop(enc);
        let submit = g.queue_submit(self.queue, &[cmd]);
        g.command_buffer_drop(cmd);
        if let Some(e) = err {
            bail!("begin_render_pass: {e}");
        }
        end.map_err(|e| format_err!("render_pass_end: {e}"))?;
        if let Some((l, e)) = finish_err {
            bail!("command_encoder_finish({l}): {e}");
        }
        submit.map_err(|(_, e)| format_err!("queue_submit: {e}"))?;
        Ok(())
    }

    fn create_view(&mut self, texture: TextureId) -> Result<TextureViewId> {
        let (view, err) = self.global.texture_create_view(
            texture,
            &wgpu_core::resource::TextureViewDescriptor {
                label: label("zenith-swapchain-view"),
                format: None,
                dimension: None,
                usage: None,
                range: wgt::ImageSubresourceRange::default(),
            },
            None,
        );
        self.stats.views_created += 1;
        if let Some(e) = err {
            self.drop_view(view);
            bail!("texture_create_view: {e}");
        }
        Ok(view)
    }

    fn drop_view(&mut self, view: TextureViewId) {
        self.global.texture_view_drop(view);
        self.stats.views_dropped += 1;
    }

    /// One frame. `draw` is the guest `app::draw` call; the view it receives is
    /// invalidated (wgpu side) right after it returns, whatever the outcome.
    pub fn frame(
        &mut self,
        clear: wgt::Color,
        window: Option<&Window>,
        draw: impl FnOnce(u64, TextureViewId) -> Result<()>,
    ) -> Result<FrameOutcome> {
        if self.is_zero_area() {
            self.stats.frames_skipped += 1;
            return Ok(FrameOutcome::Skipped("zero-area"));
        }
        let generation = self.generation;
        match &self.target {
            Target::Offscreen { texture } => {
                let Some(texture) = *texture else {
                    self.stats.frames_skipped += 1;
                    return Ok(FrameOutcome::Skipped("no offscreen target"));
                };
                let view = self.create_view(texture)?;
                let cleared = self.clear_pass(view, clear);
                let drawn = cleared.and_then(|()| draw(generation, view));
                self.drop_view(view);
                drawn?;
                self.poll();
                self.stats.frames_presented += 1;
                Ok(FrameOutcome::Presented)
            }
            Target::Surface { id, configured, .. } => {
                let surface = *id;
                if !*configured {
                    self.stats.frames_skipped += 1;
                    return Ok(FrameOutcome::Skipped("unconfigured"));
                }
                let out = match self.global.surface_get_current_texture(surface, None) {
                    Ok(out) => out,
                    Err(e) => bail!("surface_get_current_texture: {e}"),
                };
                use wgt::SurfaceStatus as S;
                let suboptimal = matches!(out.status, S::Suboptimal);
                let texture = match (out.status, out.texture) {
                    (S::Good | S::Suboptimal, Some(t)) => t,
                    (S::Timeout, _) | (S::Occluded, _) => {
                        self.stats.frames_skipped += 1;
                        return Ok(FrameOutcome::Skipped("timeout/occluded"));
                    }
                    (S::Outdated | S::Lost, _) => {
                        self.configure(self.width, self.height, self.scale_factor)?;
                        self.stats.frames_skipped += 1;
                        return Ok(FrameOutcome::Skipped("outdated/lost"));
                    }
                    (status, _) => bail!("surface acquire failed: {status:?}"),
                };

                let view = match self.create_view(texture) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = self.global.surface_texture_discard(surface);
                        self.global.texture_drop(texture);
                        return Err(e);
                    }
                };
                let cleared = self.clear_pass(view, clear);
                let drawn = cleared.and_then(|()| draw(generation, view));
                // Strict invalidation: the view dies before present, trap or not.
                self.drop_view(view);
                if let Err(e) = drawn {
                    let _ = self.global.surface_texture_discard(surface);
                    self.global.texture_drop(texture);
                    return Err(e);
                }
                if let Some(w) = window {
                    w.pre_present_notify();
                }
                let presented = self.global.surface_present(surface);
                self.global.texture_drop(texture);
                presented.map_err(|e| format_err!("surface_present: {e}"))?;
                self.poll();
                self.stats.frames_presented += 1;

                if suboptimal {
                    self.stats.suboptimal += 1;
                    self.suboptimal_streak += 1;
                    if self.suboptimal_streak <= MAX_SUBOPTIMAL_RECONFIGURES {
                        self.configure(self.width, self.height, self.scale_factor)?;
                    }
                } else {
                    self.suboptimal_streak = 0;
                }
                Ok(FrameOutcome::Presented)
            }
        }
    }

    /// Non-blocking device poll: retires submissions, fires map/done callbacks.
    pub fn poll(&self) {
        let _ = self.global.device_poll(self.device, wgt::PollType::Poll);
    }
}

impl Drop for Gpu {
    fn drop(&mut self) {
        let _ = self.global.device_poll(
            self.device,
            wgt::PollType::Wait {
                submission_index: None,
                timeout: Some(std::time::Duration::from_secs(1)),
            },
        );
        match &mut self.target {
            Target::Surface { id, .. } => self.global.surface_drop(*id),
            Target::Offscreen { texture } => {
                if let Some(t) = texture.take() {
                    self.global.texture_drop(t);
                }
            }
        }
        self.global.queue_drop(self.queue);
        self.global.device_drop(self.device);
        self.global.adapter_drop(self.adapter);
    }
}

// ------------------------------------------------------------- gpu-bridge

/// `write-buffer-from-blob`: validates, then uploads straight from the blob's
/// host bytes (no guest linear-memory copy).
pub fn write_buffer_from_blob(
    global: &Global,
    queue: QueueId,
    buffer: &BufferInfo,
    buffer_offset: u64,
    blob: &[u8],
    blob_offset: u64,
    size: u64,
) -> Result<(), String> {
    const ALIGN: u64 = wgt::COPY_BUFFER_ALIGNMENT;
    if !size.is_multiple_of(ALIGN) || !buffer_offset.is_multiple_of(ALIGN) {
        return Err(format!(
            "buffer-offset {buffer_offset} and size {size} must be multiples of {ALIGN}"
        ));
    }
    let blob_end = blob_offset
        .checked_add(size)
        .filter(|&end| end <= blob.len() as u64)
        .ok_or_else(|| {
            format!("blob-offset {blob_offset} + size {size} exceeds blob size {}", blob.len())
        })?;
    if buffer_offset.checked_add(size).is_none_or(|end| end > buffer.size) {
        return Err(format!(
            "buffer-offset {buffer_offset} + size {size} exceeds buffer size {}",
            buffer.size
        ));
    }
    if !buffer.usage.contains(wgt::BufferUsages::COPY_DST) {
        return Err("buffer was not created with COPY_DST usage".into());
    }
    if size == 0 {
        return Ok(());
    }
    let data = &blob[blob_offset as usize..blob_end as usize];
    global
        .queue_write_buffer(queue, **buffer.id, buffer_offset, data)
        .map_err(|e| format!("queue_write_buffer: {e}"))
}

/// `write-texture-from-blob`: writes a `width` x `height` region at the origin
/// of mip 0 / layer 0 from the blob's host bytes (no guest linear-memory copy).
pub fn write_texture_from_blob(
    global: &Global,
    queue: QueueId,
    texture: &TextureInfo,
    width: u32,
    height: u32,
    bytes_per_row: u32,
    blob: &[u8],
) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Err(format!("empty write ({width}x{height})"));
    }
    if width > texture.width || height > texture.height {
        return Err(format!(
            "{width}x{height} exceeds texture size {}x{}",
            texture.width, texture.height
        ));
    }
    if !texture.usage.contains(wgt::TextureUsages::COPY_DST) {
        return Err("texture was not created with COPY_DST usage".into());
    }
    if texture.sample_count != 1 {
        return Err("cannot write to a multisampled texture".into());
    }
    let format = texture.format;
    let block_size = format
        .block_copy_size(None)
        .ok_or_else(|| format!("{format:?} needs an aspect-specific copy"))?;
    let (bw, bh) = format.block_dimensions();
    if !width.is_multiple_of(bw) || !height.is_multiple_of(bh) {
        return Err(format!("{width}x{height} is not a multiple of {format:?}'s {bw}x{bh} blocks"));
    }
    let rows = height / bh;
    let row_bytes = u64::from(width / bw) * u64::from(block_size);
    if u64::from(bytes_per_row) < row_bytes {
        return Err(format!("bytes-per-row {bytes_per_row} < {row_bytes} bytes per row of blocks"));
    }
    let needed = u64::from(bytes_per_row) * u64::from(rows - 1) + row_bytes;
    if (blob.len() as u64) < needed {
        return Err(format!("blob has {} bytes, the write needs {needed}", blob.len()));
    }
    global
        .queue_write_texture(
            queue,
            &wgt::TexelCopyTextureInfo {
                texture: texture.id,
                mip_level: 0,
                origin: wgt::Origin3d::ZERO,
                aspect: wgt::TextureAspect::All,
            },
            &blob[..needed as usize],
            &wgt::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(bytes_per_row),
                rows_per_image: Some(rows),
            },
            &wgt::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
        )
        .map_err(|e| format!("queue_write_texture: {e}"))
}

type ReadDone = Box<dyn FnOnce(Result<HostBlob, String>) + Send>;

/// One in-flight `read-buffer-to-blob`. Holds the buffer alive until the map
/// callback runs, and completes exactly once: in [`Readback::finish`], or with
/// an error from `Drop` if wgpu-core drops the callback without calling it.
struct Readback {
    /// Weak: the callback is stored inside the Global until it fires.
    global: Weak<Global>,
    buffer: Option<Arc<zenith_webgpu::Owned<wgpu_core::id::BufferId>>>,
    /// Per-buffer mapping generation lock shared with `wasi:webgpu` `unmap`/`destroy`/`map-async`.
    map_lock: Arc<std::sync::Mutex<u64>>,
    generation: u64,
    offset: u64,
    size: u64,
    reservation: Option<BlobReservation>,
    done: Option<ReadDone>,
}

impl Readback {
    fn finish(mut self, mapped: wgpu_core::resource::BufferAccessResult) {
        let reservation = self.reservation.take();
        let result = match (mapped, self.global.upgrade(), self.buffer.as_deref()) {
            (Ok(()), Some(global), Some(buffer)) => {
                // Serialize mapped-pointer access against guest `unmap`/`destroy`/`map-async`
                // and verify no intervening unmap/remap replaced this mapping.
                let mut map_gen = self.map_lock.lock().unwrap();
                if *map_gen != self.generation {
                    Err("buffer was unmapped or remapped before readback completed".into())
                } else {
                    let blob = match global.buffer_get_mapped_range(**buffer, self.offset, Some(self.size)) {
                        Ok((ptr, len)) => {
                            // SAFETY: wgpu-core returned `ptr` for `len` mapped bytes, and
                            // `map_lock` prevents any concurrent `buffer_unmap` or
                            // `buffer_destroy` on this buffer until after the slice is copied
                            // and `buffer_unmap` runs below.
                            let slice = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), len as usize) };
                            let mut bytes = Vec::new();
                            match bytes.try_reserve_exact(slice.len()) {
                                Ok(()) => {
                                    bytes.extend_from_slice(slice);
                                    match reservation {
                                        Some(mut res) => {
                                            res.shrink_to(bytes.capacity() as u64);
                                            Ok(HostBlob::from_reserved(bytes, res))
                                        }
                                        None => Err("missing blob budget reservation".into()),
                                    }
                                }
                                Err(e) => Err(format!("readback allocation failed: {e}")),
                            }
                        }
                        Err(e) => Err(format!("get_mapped_range: {e}")),
                    };
                    *map_gen = map_gen.wrapping_add(1);
                    let _ = global.buffer_unmap(**buffer);
                    blob
                }
            }
            (Ok(()), _, _) => Err("GPU shut down before the readback completed".into()),
            (Err(e), _, _) => Err(format!("map_async: {e}")),
        };
        // Release our hold on the buffer before reporting.
        self.buffer = None;
        if let Some(done) = self.done.take() {
            done(result);
        }
    }
}

impl Drop for Readback {
    fn drop(&mut self) {
        self.buffer = None;
        if let Some(done) = self.done.take() {
            done(Err("buffer map callback was dropped without completing".into()));
        }
    }
}

/// Option-A `read-buffer-to-blob` body: validates, maps `offset..offset+size`
/// for reading, and calls `done` once (possibly before returning on an invalid
/// request or on the noop backend, otherwise from the poll thread).
pub fn read_buffer(
    global: &Arc<Global>,
    poll: &dyn PollNotifier,
    budget: &Arc<BlobBudget>,
    buffer: BufferInfo,
    offset: u64,
    size: u64,
    done: ReadDone,
) {
    let end = offset.checked_add(size);
    let invalid = if !buffer.usage.contains(wgt::BufferUsages::MAP_READ) {
        Some("buffer was not created with MAP_READ usage".to_string())
    } else if !offset.is_multiple_of(wgt::MAP_ALIGNMENT) || !size.is_multiple_of(wgt::COPY_BUFFER_ALIGNMENT) {
        Some(format!(
            "offset {offset} must be a multiple of {} and size {size} of {}",
            wgt::MAP_ALIGNMENT,
            wgt::COPY_BUFFER_ALIGNMENT
        ))
    } else if end.is_none_or(|end| end > buffer.size) {
        Some(format!("offset {offset} + size {size} exceeds buffer size {}", buffer.size))
    } else {
        None
    };
    if let Some(e) = invalid {
        return done(Err(e));
    }
    let Some(reservation) = budget.try_reserve(size) else {
        return done(Err(format!(
            "aggregate blob budget of {} bytes exceeded (requested {size}, {} reserved)",
            budget.cap(),
            budget.reserved()
        )));
    };
    if size == 0 {
        return done(Ok(HostBlob::from_reserved(Vec::new(), reservation)));
    }
    let id = **buffer.id;
    let map_lock = buffer.map_lock;
    // wgpu-core may run the callback inside `buffer_map_async`: on a rejection, and on success if
    // the device has no queue left. `finish` takes `map_lock`, so until the lock is released the
    // callback only parks its result here (`Some`); afterwards (`None`) it finishes by itself.
    let slot = Arc::new(std::sync::Mutex::new(Some(None)));
    let callback_slot = Arc::clone(&slot);
    // Register the mapping under `map_lock` so its generation strictly orders against
    // any concurrent or subsequent `unmap`/`destroy`/`map-async`. A rejection must not change
    // the generation: another readback of this buffer may still be in flight.
    let pending = {
        let mut map_gen = map_lock.lock().unwrap();
        let generation = map_gen.wrapping_add(1);
        let readback = Readback {
            global: Arc::downgrade(global),
            buffer: Some(buffer.id),
            map_lock: Arc::clone(&map_lock),
            generation,
            offset,
            size,
            reservation: Some(reservation),
            done: Some(done),
        };
        let op = wgpu_core::resource::BufferMapOperation {
            host: wgpu_core::device::HostMap::Read,
            callback: Some(Box::new(move |mapped| {
                if let Some(early) = &mut *callback_slot.lock().unwrap() {
                    *early = Some((readback, mapped));
                    return;
                }
                readback.finish(mapped);
            })),
        };
        let accepted = global.buffer_map_async(id, offset, Some(size), op).is_ok();
        if accepted {
            *map_gen = generation;
        }
        accepted
    };
    let early = slot.lock().unwrap().take().flatten();
    if let Some((readback, mapped)) = early {
        readback.finish(mapped);
    }
    if pending {
        poll.notify(PollDevicesRequest::new());
        // Non-blocking; completes right away when nothing is in flight (always on noop).
        let _ = global.poll_all_devices(false);
    }
}

impl Host for HostState {
    fn host_device(&mut self) -> wasmtime::Result<Resource<Device>> {
        Ok(self.table.push(self.gpu.host.device())?)
    }

    fn host_queue(&mut self) -> wasmtime::Result<Resource<Queue>> {
        Ok(self.table.push(self.gpu.host.queue())?)
    }

    fn write_buffer_from_blob(
        &mut self,
        queue: Resource<Queue>,
        buffer: Resource<Buffer>,
        buffer_offset: u64,
        data: Resource<HostBlob>,
        blob_offset: u64,
        size: u64,
    ) -> wasmtime::Result<Result<(), String>> {
        let queue = host::queue_id(&self.table, &queue)?;
        let buffer = host::buffer_info(&self.table, &buffer)?;
        let blob = &self.table.get(&data)?.data;
        Ok(write_buffer_from_blob(
            &self.gpu.global,
            queue,
            &buffer,
            buffer_offset,
            blob,
            blob_offset,
            size,
        ))
    }

    fn write_texture_from_blob(
        &mut self,
        queue: Resource<Queue>,
        texture: Resource<Texture>,
        width: u32,
        height: u32,
        bytes_per_row: u32,
        data: Resource<HostBlob>,
    ) -> wasmtime::Result<Result<(), String>> {
        let queue = host::queue_id(&self.table, &queue)?;
        let texture = host::texture_info(&self.table, &texture)?;
        let blob = &self.table.get(&data)?.data;
        Ok(write_texture_from_blob(
            &self.gpu.global,
            queue,
            &texture,
            width,
            height,
            bytes_per_row,
            blob,
        ))
    }

    fn read_buffer_to_blob(
        &mut self,
        buffer: Resource<Buffer>,
        offset: u64,
        size: u64,
    ) -> wasmtime::Result<u64> {
        // Look up first: a bad handle traps before a request id is issued.
        let buffer = host::buffer_info(&self.table, &buffer)?;
        self.services.try_reserve_completion_slot()?;
        let Some(id) = self.services.try_next_request_id() else {
            return self.services.reject_option_a(|id| {
                Completion::BufferReadDone(id, Err("too many in-flight requests".into()))
            });
        };
        let services = Arc::clone(&self.services);
        let budget = Arc::clone(&services.blob_budget);
        read_buffer(
            &self.gpu.global,
            &self.gpu.poll_notifier,
            &budget,
            buffer,
            offset,
            size,
            Box::new(move |r| services.complete(Completion::BufferReadDone(id, r))),
        );
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    //! `gpu-bridge` + `wasi:webgpu` on the shared Global, noop backend.

    use std::time::Instant;

    use zenith_webgpu::WasiWebGpuCtxView;
    use zenith_webgpu::wasi::webgpu::webgpu;
    use wasmtime::component::ResourceTable;
    use wasmtime_wasi::WasiCtx;

    use super::*;
    use crate::clipboard::{ClipboardHandle, ClipboardMode};
    use crate::runner::WakeSignal;
    use crate::shell::ShellState;
    use crate::state::{HostProfile, Services};
    use crate::system::SystemState;

    /// Field order is drop order: store data, then poll thread, then GPU.
    struct Harness {
        st: HostState,
        _poll: PollThread,
        gpu: Gpu,
        _rt: tokio::runtime::Runtime,
    }

    fn harness() -> Harness {
        let gpu = Gpu::new_headless(64, 64).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Arc::new(Services::new(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
        ));
        let (notifier, poll) = PollThread::spawn(Arc::clone(&gpu.global)).unwrap();
        let st = HostState {
            wasi: WasiCtx::builder().build(),
            table: ResourceTable::new(),
            services,
            profile: HostProfile::default(),
            shell: ShellState::new(None, gpu.surface_config()),
            system: SystemState::new(false),
            gpu: gpu.shared(notifier),
            canceller: crate::worker::EpochCanceller::new(crate::runner::build_engine().unwrap()),
            limiter: crate::worker::MemLimiter::new(crate::runner::POOL_MAX_MEMORY_BYTES as u64),
            workers: None,
            workers_disabled: false,
        };
        Harness {
            st,
            _poll: poll,
            gpu,
            _rt: rt,
        }
    }

    fn borrow<T: 'static>(r: &Resource<T>) -> Resource<T> {
        Resource::new_borrow(r.rep())
    }

    fn hub(g: &Global) -> wgpu_core::hub::HubReport {
        g.generate_report().hub
    }

    fn create_buffer(st: &mut HostState, dev: &Resource<Device>, size: u64, usage: webgpu::GpuBufferUsage) -> Resource<Buffer> {
        webgpu::HostGpuDevice::create_buffer(
            &mut st.webgpu_ctx(),
            borrow(dev),
            webgpu::GpuBufferDescriptor {
                size,
                usage,
                mapped_at_creation: None,
                label: None,
            },
        )
        .unwrap()
    }

    fn blob(st: &mut HostState, bytes: Vec<u8>) -> Resource<HostBlob> {
        st.table.push(HostBlob::new(bytes)).unwrap()
    }

    /// Waits (bounded) for the completion of request `id`. Completions of other
    /// requests that arrive in the same batch are kept in `stash`.
    fn read_done(
        st: &HostState,
        stash: &mut Vec<(u64, Result<Vec<u8>, String>)>,
        id: u64,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            for c in st.services.take_completions() {
                match c {
                    Completion::BufferReadDone(got, r) => {
                        stash.push((got, r.map(|b| b.data.to_vec())));
                    }
                    _ => panic!("unexpected completion"),
                }
            }
            if let Some(i) = stash.iter().position(|(got, _)| *got == id) {
                return stash.remove(i).1;
            }
            assert!(Instant::now() < deadline, "readback {id} never completed");
            st.services.signal.wait_timeout(Duration::from_millis(50));
        }
    }

    fn present(gpu: &mut Gpu) {
        let out = gpu.frame(wgt::Color::BLACK, None, |_, _| Ok(())).unwrap();
        assert!(matches!(out, FrameOutcome::Presented));
    }

    /// Real hardware: the host's `request_device` (WebGPU default limits plus the
    /// adapter's texture resolution) must succeed on Vulkan, not only on noop.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs a Vulkan adapter; run with --ignored"]
    fn vulkan_device_accepts_webgpu_default_limits() {
        let mut desc = wgt::InstanceDescriptor::new_without_display_handle();
        desc.backends = wgt::Backends::VULKAN;
        let global = Global::new("zenith-vulkan-test", desc, None);
        let adapter = global
            .request_adapter(
                &wgt::RequestAdapterOptions {
                    power_preference: wgt::PowerPreference::HighPerformance,
                    force_fallback_adapter: false,
                    compatible_surface: None,
                    apply_limit_buckets: false,
                },
                wgt::Backends::VULKAN,
                None,
            )
            .expect("no Vulkan adapter");
        let info = global.adapter_get_info(adapter);
        let (device, queue) = request_device(&global, adapter).unwrap();
        let limits = global.device_limits(device);
        eprintln!(
            "vulkan: {} max_texture_dimension_2d={} max_buffer_size={}",
            info.name, limits.max_texture_dimension_2d, limits.max_buffer_size
        );
        assert!(limits.max_texture_dimension_2d >= wgt::Limits::default().max_texture_dimension_2d);
        global.queue_drop(queue);
        global.device_drop(device);
        global.adapter_drop(adapter);
    }

    #[test]
    fn host_device_and_queue_drops_are_non_destructive() {
        let Harness { _rt, mut gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let q = st.host_queue().unwrap();
        let mut ctx = st.webgpu_ctx();
        // Everything a guest can do to lend-out handles: destroy, derive a queue, drop.
        webgpu::HostGpuDevice::destroy(&mut ctx, borrow(&dev)).unwrap();
        let q2 = webgpu::HostGpuDevice::queue(&mut ctx, borrow(&dev)).unwrap();
        webgpu::HostGpuQueue::drop(&mut ctx, q2).unwrap();
        webgpu::HostGpuQueue::drop(&mut ctx, q).unwrap();
        webgpu::HostGpuDevice::drop(&mut ctx, dev).unwrap();
        gpu.global.poll_all_devices(false).unwrap();

        let report = hub(&gpu.global);
        assert_eq!(report.devices.num_allocated, 1);
        assert_eq!(report.queues.num_allocated, 1);
        assert_eq!(report.adapters.num_allocated, 1);
        // The host device still renders; the guest can still get it again.
        present(&mut gpu);
        let dev = st.host_device().unwrap();
        let buf = create_buffer(&mut st, &dev, 16, webgpu::GpuBufferUsage::COPY_DST);
        assert!(st.table.get(&buf).is_ok());
        drop(st);
        present(&mut gpu);
    }

    #[test]
    fn write_buffer_from_blob_and_read_back() {
        let Harness { _rt, gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let q = st.host_queue().unwrap();
        let usage = webgpu::GpuBufferUsage::COPY_DST | webgpu::GpuBufferUsage::MAP_READ;
        let buf = create_buffer(&mut st, &dev, 16, usage);
        let data = blob(&mut st, (0u8..32).collect());

        let write = |st: &mut HostState, buffer_offset, blob_offset, size| {
            st.write_buffer_from_blob(borrow(&q), borrow(&buf), buffer_offset, borrow(&data), blob_offset, size)
                .unwrap()
        };
        for (buffer_offset, blob_offset, size, why) in [
            (0, 0, 3, "unaligned size"),
            (2, 0, 4, "unaligned buffer offset"),
            (0, 30, 4, "past the blob"),
            (8, 0, 16, "past the buffer"),
            (u64::MAX - 3, 0, 4, "buffer offset overflow"),
            (0, u64::MAX - 3, 4, "blob offset overflow"),
        ] {
            assert!(write(&mut st, buffer_offset, blob_offset, size).is_err(), "{why} was accepted");
        }
        assert_eq!(write(&mut st, 0, 0, 0), Ok(()));
        assert_eq!(write(&mut st, 0, 8, 16), Ok(()));
        assert_eq!(write(&mut st, 12, 0, 4), Ok(()));

        // Round trip; the guest drops its handle right after asking.
        let mut stash = Vec::new();
        let id = st.read_buffer_to_blob(borrow(&buf), 0, 16).unwrap();
        webgpu::HostGpuBuffer::drop(&mut st.webgpu_ctx(), buf).unwrap();
        let mut expected: Vec<u8> = (8u8..24).collect();
        expected[12..16].copy_from_slice(&[0, 1, 2, 3]);
        assert_eq!(read_done(&st, &mut stash, id), Ok(expected));
        assert_eq!(st.services.in_flight(), 0);
        // The readback's hold on the buffer is gone too.
        assert_eq!(hub(&gpu.global).buffers.num_allocated, 0);
    }

    #[test]
    fn read_buffer_to_blob_rejects_bad_requests() {
        let Harness { _rt, gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let readable = create_buffer(
            &mut st,
            &dev,
            64,
            webgpu::GpuBufferUsage::COPY_DST | webgpu::GpuBufferUsage::MAP_READ,
        );
        let unmappable = create_buffer(&mut st, &dev, 64, webgpu::GpuBufferUsage::COPY_DST);

        let mut stash = Vec::new();
        let id = st.read_buffer_to_blob(borrow(&readable), 8, 0).unwrap();
        assert_eq!(read_done(&st, &mut stash, id), Ok(Vec::new()));
        for (buffer, offset, size, why) in [
            (&unmappable, 0, 16, "no MAP_READ"),
            (&readable, 4, 16, "offset not 8-aligned"),
            (&readable, 0, 6, "size not 4-aligned"),
            (&readable, 56, 16, "past the end"),
            (&readable, u64::MAX - 7, 16, "overflow"),
        ] {
            let id = st.read_buffer_to_blob(borrow(buffer), offset, size).unwrap();
            assert!(read_done(&st, &mut stash, id).is_err(), "{why} was accepted");
        }
        // Back-to-back reads of one buffer each complete exactly once (the second may be
        // rejected if the first is still mapped when it starts).
        let id = st.read_buffer_to_blob(borrow(&readable), 0, 16).unwrap();
        let id2 = st.read_buffer_to_blob(borrow(&readable), 0, 16).unwrap();
        let first = read_done(&st, &mut stash, id);
        assert_eq!(first, Ok(vec![0; 16]));
        let _ = read_done(&st, &mut stash, id2);
        assert!(stash.is_empty());
        assert_eq!(st.services.in_flight(), 0);
        drop(st);
        assert_eq!(hub(&gpu.global).buffers.num_allocated, 0);
    }

    /// A read rejected because another one is in flight must neither fail that one nor leave
    /// the buffer mapped.
    #[test]
    fn rejected_read_leaves_the_pending_one_alone() {
        let Harness { _rt, gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let usage = webgpu::GpuBufferUsage::COPY_DST | webgpu::GpuBufferUsage::MAP_READ;
        let buf = create_buffer(&mut st, &dev, 64, usage);
        let BufferInfo { id, map_lock, size, usage } = host::buffer_info(&st.table, &buf).unwrap();
        let budget = Arc::clone(&st.services.blob_budget);
        let (tx, rx) = mpsc::channel();
        let read = |poll: &dyn PollNotifier, n: u32| {
            let buffer = BufferInfo { id: Arc::clone(&id), map_lock: Arc::clone(&map_lock), size, usage };
            let tx = tx.clone();
            let done = move |r: Result<HostBlob, String>| tx.send((n, r.map(|b| b.data.to_vec()))).unwrap();
            read_buffer(&gpu.global, poll, &budget, buffer, 0, 16, Box::new(done));
        };
        // `read_buffer` notifies between registering its map and polling, so read 2 starts while
        // read 1 is pending.
        let idle = |_: PollDevicesRequest| {};
        let start_second = |_: PollDevicesRequest| read(&idle, 2);
        read(&start_second, 1);
        read(&idle, 3);

        let done: Vec<_> = rx.try_iter().collect();
        assert_eq!(done.len(), 3, "{done:?}");
        assert!(matches!(&done[0], (2, Err(e)) if e.starts_with("map_async: ")), "{done:?}");
        assert_eq!(done[1], (1, Ok(vec![0; 16])), "{done:?}");
        assert_eq!(done[2], (3, Ok(vec![0; 16])), "the buffer was left mapped");
    }

    /// Without a queue (the guest dropped its own device and queue), wgpu-core calls the map
    /// callback before `buffer_map_async` returns. The read must still complete.
    #[test]
    fn read_completes_on_a_buffer_with_no_queue() {
        let Harness { _rt, gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let (device, queue) = request_device(&gpu.global, gpu.adapter).unwrap();
        let guest = HostGpu::new(&gpu.global, gpu.adapter, device, queue);
        let dev = st.table.push(guest.device()).unwrap();
        let usage = webgpu::GpuBufferUsage::COPY_DST | webgpu::GpuBufferUsage::MAP_READ;
        let buf = create_buffer(&mut st, &dev, 64, usage);
        let BufferInfo { id, map_lock, size, usage } = host::buffer_info(&st.table, &buf).unwrap();
        gpu.global.queue_drop(queue);
        gpu.global.device_drop(device);

        let budget = Arc::clone(&st.services.blob_budget);
        let global = Arc::clone(&gpu.global);
        let (tx, rx) = mpsc::channel();
        // On its own thread: a deadlock must fail the test, not hang it.
        std::thread::spawn(move || {
            for _ in 0..2 {
                let buffer = BufferInfo { id: Arc::clone(&id), map_lock: Arc::clone(&map_lock), size, usage };
                let tx = tx.clone();
                let done = move |r: Result<HostBlob, String>| tx.send(r.map(|b| b.data.to_vec())).unwrap();
                read_buffer(&global, &|_: PollDevicesRequest| {}, &budget, buffer, 0, 16, Box::new(done));
            }
        });
        for _ in 0..2 {
            let r = rx.recv_timeout(Duration::from_secs(5)).expect("the read never completed");
            assert_eq!(r, Ok(vec![0; 16]));
        }
    }

    #[test]
    fn write_texture_from_blob_validates_and_uploads() {
        let Harness { _rt, gpu: _gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let q = st.host_queue().unwrap();
        let texture = webgpu::HostGpuDevice::create_texture(
            &mut st.webgpu_ctx(),
            borrow(&dev),
            webgpu::GpuTextureDescriptor {
                size: webgpu::GpuExtent3D {
                    width: 4,
                    height: Some(4),
                    depth_or_array_layers: None,
                },
                mip_level_count: None,
                sample_count: None,
                dimension: None,
                format: webgpu::GpuTextureFormat::Rgba8unorm,
                usage: webgpu::GpuTextureUsage::COPY_DST | webgpu::GpuTextureUsage::TEXTURE_BINDING,
                view_formats: None,
                texture_binding_view_dimension: None,
                label: None,
            },
        )
        .unwrap();
        let full = blob(&mut st, vec![7; 64]);
        let short = blob(&mut st, vec![7; 60]);
        let write = |st: &mut HostState, w, h, bpr, data: &Resource<HostBlob>| {
            st.write_texture_from_blob(borrow(&q), borrow(&texture), w, h, bpr, borrow(data))
                .unwrap()
        };
        assert_eq!(write(&mut st, 4, 4, 16, &full), Ok(()));
        assert_eq!(write(&mut st, 2, 2, 8, &short), Ok(()));
        // Padded pitch: one 20-byte row + one 8-byte row fits in 60 bytes.
        assert_eq!(write(&mut st, 2, 2, 20, &short), Ok(()));
        for (w, h, bpr, data, why) in [
            (0, 4, 16, &full, "empty"),
            (5, 4, 20, &full, "wider than the texture"),
            (4, 5, 16, &full, "taller than the texture"),
            (4, 4, 12, &full, "row pitch below the row size"),
            (4, 4, 16, &short, "blob too short"),
            (4, 4, 32, &full, "padded rows past the blob"),
        ] {
            assert!(write(&mut st, w, h, bpr, data).is_err(), "{why} was accepted");
        }
    }

    /// The runner's draw flow on the real host types: a guest that leaks a pass on the
    /// lent swapchain view has it released by `end_frame`, and the frame still presents.
    #[test]
    fn leaked_swapchain_pass_is_released_before_present() {
        let Harness { _rt, mut gpu, _poll, mut st } = harness(); // reverse drop order: st first
        let dev = st.host_device().unwrap();
        let mut leaked = None;
        gpu.frame(wgt::Color::BLACK, None, |_, view| {
            assert_eq!(st.gpu.swapchain.begin_frame(view).total(), 0);
            let lent = zenith_webgpu::host::push_borrowed_texture_view(&mut st.table, &st.gpu.global, view)?;
            let mut ctx = st.webgpu_ctx();
            let enc = webgpu::HostGpuDevice::create_command_encoder(&mut ctx, borrow(&dev), None)?;
            let pass = webgpu::HostGpuCommandEncoder::begin_render_pass(
                &mut ctx,
                borrow(&enc),
                webgpu::GpuRenderPassDescriptor {
                    color_attachments: vec![Some(webgpu::GpuRenderPassColorAttachment {
                        view: borrow(&lent),
                        depth_slice: None,
                        resolve_target: None,
                        clear_value: None,
                        load_op: webgpu::GpuLoadOp::Clear,
                        store_op: webgpu::GpuStoreOp::Store,
                    })],
                    depth_stencil_attachment: None,
                    occlusion_query_set: None,
                    timestamp_writes: None,
                    max_draw_count: None,
                    label: None,
                },
            )?;
            // `draw` returns here without ending the pass or finishing the encoder.
            let leaks = st.gpu.swapchain.end_frame();
            assert_eq!((leaks.passes, leaks.encoders, leaks.command_buffers), (1, 1, 0));
            st.table.delete(lent)?;
            leaked = Some((enc, pass));
            Ok(())
        })
        .unwrap();
        let (enc, pass) = leaked.unwrap();
        assert_eq!(gpu.stats.views_created, gpu.stats.views_dropped);
        assert_eq!(hub(&gpu.global).texture_views.num_allocated, 0);
        // The guest's stale handles error instead of panicking, and still drop.
        let mut ctx = st.webgpu_ctx();
        assert!(webgpu::HostGpuRenderPassEncoder::end(&mut ctx, borrow(&pass)).is_err());
        assert!(webgpu::HostGpuCommandEncoder::finish(&mut ctx, borrow(&enc), None).is_err());
        webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, pass).unwrap();
        webgpu::HostGpuCommandEncoder::drop(&mut ctx, enc).unwrap();
        present(&mut gpu);
    }
}
