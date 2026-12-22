//! `wgpu 30` [`custom`](wgpu::custom) backend over `wasi:webgpu@0.3.0-rc.2`
//! for zenith guests (`wasm32-wasip3`).
//!
//! Every wgpu object owns the `wasi:webgpu` resource behind it; each dispatch
//! call is one WIT call, served by the host's shared `wgpu-core` `Global`. No
//! `naga` and no `wgpu-core` are linked into the guest: WGSL is validated and
//! compiled by the host.
//!
//! ```ignore
//! let (device, queue) = zenith_wgpu::host_device_and_queue();
//! // in ZenithApp::draw:
//! zenith_wgpu::with_borrowed_texture_view(target, |view| { /* render into `view` */ });
//! ```
//!
//! # Option-A rules (strictly synchronous `app` exports)
//!
//! `wasi:webgpu`'s eight `async func`s (`request-adapter`, `request-device`,
//! `map-async`, `create-*-pipeline-async`, `on-submitted-work-done`,
//! `get-compilation-info`, `pop-error-scope`) are never called: blocking on
//! them from a sync export traps (`CannotBlockSyncTask`). Instead:
//!
//! - the device/queue come from `gpu-bridge` ([`host_device_and_queue`]);
//! - `Buffer::map_async` answers `Err(BufferAsyncError)`; read back with
//!   [`read_buffer_to_blob`], completed by `InputEvent::BufferReadDone`;
//! - `Device::poll` is a no-op answering `PollStatus::Poll`;
//! - error scopes stay guest-side and pop `None`; uncaptured errors, device
//!   loss and shader compilation messages are reported by the host;
//! - `Queue::on_submitted_work_done` callbacks are dropped uncalled.
//!
//! # Copies across the boundary
//!
//! - `Queue::write_buffer_with` stages into guest memory and is flushed by
//!   one `write-buffer-with-copy` when the view drops.
//! - A mapped range (`mapped_at_creation`, e.g. `DeviceExt::create_buffer_init`)
//!   is a zeroed guest copy flushed by `get-mapped-range-set-with-copy` when the
//!   view drops (wgpu requires that before `unmap`); a `MAP_READ` range is
//!   copied in once at `get_mapped_range`.
//!
//! # Features
//!
//! - `web`: required whenever anything in the build turns on `wgpu/web`
//!   (`egui-wgpu` does, unconditionally): that adds the browser-only
//!   `QueueInterface::copy_external_image_to_texture` to wgpu's trait on all
//!   `wasm32` targets, and this backend must then implement it (it panics).

mod convert;
mod device;
mod encoder;
mod resource;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zenith_sdk::{Blob, GpuTextureView, gpu_bridge};

pub use convert::{wgpu_format_to_wit, wit_format_to_wgpu};
pub use device::{ZenithDevice, ZenithQueue};
use resource::{BorrowedView, ZenithBuffer, ZenithTexture};

/// The host's surface-compatible device and queue (`gpu-bridge.host-device` /
/// `host-queue`) as `wgpu` objects.
pub fn host_device_and_queue() -> (wgpu::Device, wgpu::Queue) {
    let device = ZenithDevice::new(gpu_bridge::host_device());
    let queue = ZenithQueue::new(gpu_bridge::host_queue());
    (wgpu::Device::from_custom(device), wgpu::Queue::from_custom(queue))
}

/// Host-side copy of `size` bytes of `data` (from `blob_offset`) into
/// `buffer` at `buffer_offset`, without passing through guest memory.
pub fn write_buffer_from_blob(
    queue: &wgpu::Queue,
    buffer: &wgpu::Buffer,
    buffer_offset: u64,
    data: &Blob,
    blob_offset: u64,
    size: u64,
) -> Result<(), String> {
    gpu_bridge::write_buffer_from_blob(
        &ZenithQueue::of_api(queue).inner,
        &ZenithBuffer::of_api(buffer).inner,
        buffer_offset,
        data,
        blob_offset,
        size,
    )
}

/// Host-side upload of a whole `width`×`height` mip-0 image (rows of
/// `bytes_per_row` bytes) from `data` into `texture`.
pub fn write_texture_from_blob(
    queue: &wgpu::Queue,
    texture: &wgpu::Texture,
    width: u32,
    height: u32,
    bytes_per_row: u32,
    data: &Blob,
) -> Result<(), String> {
    gpu_bridge::write_texture_from_blob(
        &ZenithQueue::of_api(queue).inner,
        ZenithTexture::of_api(texture).wit(),
        width,
        height,
        bytes_per_row,
        data,
    )
}

/// Option-A GPU readback: returns a request id immediately; the bytes arrive
/// as `InputEvent::BufferReadDone((id, Ok(blob)))` in a later `update()`.
///
/// The caller must have submitted the work that writes `buffer` first.
pub fn read_buffer_to_blob(buffer: &wgpu::Buffer, offset: u64, size: u64) -> u64 {
    gpu_bridge::read_buffer_to_blob(&ZenithBuffer::of_api(buffer).inner, offset, size)
}

/// Run `f` with the host's borrowed swapchain view (`app.draw`'s `target`)
/// as a `wgpu::TextureView`.
///
/// The view is valid only inside `f`: the handle is aliased without
/// ownership (never dropped by the guest), and a liveness flag is cleared when
/// `f` returns or unwinds, so a clone that escapes panics on its next use
/// instead of touching a handle the host has revoked. The view's
/// `texture()` reports a placeholder 1×1 descriptor; use
/// [`with_borrowed_surface_view`] when it must match the surface.
pub fn with_borrowed_texture_view<R>(
    target: &GpuTextureView,
    f: impl FnOnce(&wgpu::TextureView) -> R,
) -> R {
    with_borrowed_view(target, 1, 1, wgpu::TextureFormat::Bgra8Unorm, f)
}

/// [`with_borrowed_texture_view`] whose `view.texture()` reports the
/// surface's size and format.
pub fn with_borrowed_surface_view<R>(
    target: &GpuTextureView,
    config: &gpu_bridge::SurfaceConfig,
    f: impl FnOnce(&wgpu::TextureView) -> R,
) -> R {
    let format = wit_format_to_wgpu(config.format);
    with_borrowed_view(target, config.width.max(1), config.height.max(1), format, f)
}

fn with_borrowed_view<R>(
    target: &GpuTextureView,
    width: u32,
    height: u32,
    format: wgpu::TextureFormat,
    f: impl FnOnce(&wgpu::TextureView) -> R,
) -> R {
    struct Revoke(Arc<AtomicBool>);
    impl Drop for Revoke {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    let alive = Arc::new(AtomicBool::new(true));
    let _revoke = Revoke(Arc::clone(&alive));
    // SAFETY: `target` is borrowed for this whole call and `_revoke` clears
    // `alive` before it returns (or unwinds), so the alias is only used while
    // the handle is live, and `BorrowedView` never drops it.
    let borrowed = unsafe { BorrowedView::new(target.handle(), alive) };
    let texture = wgpu::Texture::from_custom(
        ZenithTexture::Borrowed(borrowed),
        &wgpu::TextureDescriptor {
            label: Some("zenith swapchain (borrowed)"),
            size: wgpu::Extent3d { width, height, depth_or_array_layers: 1 },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            view_formats: &[],
        },
    );
    let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
    f(&view)
}
