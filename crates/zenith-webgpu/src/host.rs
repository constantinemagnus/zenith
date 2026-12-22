//! ZENITH-PATCH: typed helpers for `zenith-host`.
//!
//! `zenith-host` and this crate share one `Arc<wgpu_core::global::Global>` and one
//! `ResourceTable`. `zenith:desktop/gpu-bridge` uses these helpers to put host-owned ids into
//! the table and to read wgpu-core ids (plus the metadata needed for validation) back out of
//! guest handles, without reaching into this crate's private fields.

use std::sync::{Arc, Mutex};

use wasmtime::component::{Resource, ResourceTable};
use wgpu_core::{
    global::Global,
    id::{AdapterId, BufferId, DeviceId, QueueId, TextureId, TextureViewId},
};

use crate::{
    owned::Owned,
    types::{Buffer, Device, DeviceLost, ErrorHandler, Queue, Texture, TextureView},
    wasi::webgpu::webgpu,
};

/// The host's surface-compatible adapter/device/queue, lent to guests through
/// `gpu-bridge.host-device` / `host-queue`.
///
/// Every handle it vends wraps the ids with [`Owned::borrowed`]. A guest drop, or a guest
/// `GpuDevice::destroy`, never releases or destroys the host's live device. All handles share
/// one `ErrorHandler` and one device-lost listener for the session.
pub struct HostGpu {
    device: Device,
}

impl HostGpu {
    /// Installs the session's device-lost closure on `device`. Call it once per device.
    pub fn new(
        instance: &Arc<Global>,
        adapter: AdapterId,
        device: DeviceId,
        queue: QueueId,
    ) -> Self {
        let (on_lost, lost) = DeviceLost::new();
        instance.device_set_device_lost_closure(device, on_lost);
        Self {
            device: Device {
                device: Arc::new(Owned::borrowed(instance, device)),
                queue: Arc::new(Owned::borrowed(instance, queue)),
                adapter: Arc::new(Owned::borrowed(instance, adapter)),
                error_handler: Arc::new(ErrorHandler::default()),
                lost,
            },
        }
    }

    /// A new `gpu-device` table entry for the host device.
    pub fn device(&self) -> Device {
        self.device.clone()
    }

    /// A new `gpu-queue` table entry for the host queue.
    pub fn queue(&self) -> Queue {
        Queue {
            queue: Arc::clone(&self.device.queue),
            error_handler: Arc::clone(&self.device.error_handler),
        }
    }
}

/// What `gpu-bridge` needs to know about a guest `gpu-buffer`.
pub struct BufferInfo {
    /// Holding this keeps the buffer alive, even if the guest drops its handle.
    pub id: Arc<Owned<BufferId>>,
    /// Per-buffer mapping generation lock shared with `wasi:webgpu` `unmap`/`destroy`/`map-async`.
    pub map_lock: Arc<Mutex<u64>>,
    pub size: u64,
    pub usage: wgpu_types::BufferUsages,
}

/// What `gpu-bridge` needs to know about a guest `gpu-texture`.
#[derive(Clone, Copy, Debug)]
pub struct TextureInfo {
    pub id: TextureId,
    pub format: wgpu_types::TextureFormat,
    pub width: u32,
    pub height: u32,
    pub depth_or_array_layers: u32,
    pub mip_level_count: u32,
    pub sample_count: u32,
    pub dimension: wgpu_types::TextureDimension,
    pub usage: wgpu_types::TextureUsages,
}

pub fn device_id(table: &ResourceTable, device: &Resource<Device>) -> wasmtime::Result<DeviceId> {
    Ok(*table.get(device)?.device_id())
}

pub fn queue_id(table: &ResourceTable, queue: &Resource<Queue>) -> wasmtime::Result<QueueId> {
    Ok(**table.get(queue)?.queue)
}

pub fn buffer_info(
    table: &ResourceTable,
    buffer: &Resource<Buffer>,
) -> wasmtime::Result<BufferInfo> {
    let buffer = table.get(buffer)?;
    Ok(BufferInfo {
        id: Arc::clone(&buffer.buffer_id),
        map_lock: Arc::clone(&buffer.map_lock),
        size: buffer.size,
        usage: buffer.usage,
    })
}

pub fn texture_info(
    table: &ResourceTable,
    texture: &Resource<Texture>,
) -> wasmtime::Result<TextureInfo> {
    let t = table.get(texture)?;
    Ok(TextureInfo {
        id: *t.texture_id,
        format: t.format,
        width: t.width,
        height: t.height,
        depth_or_array_layers: t.depth_or_array_layers,
        mip_level_count: t.mip_level_count,
        sample_count: t.sample_count,
        dimension: t.dimension,
        usage: t.usage,
    })
}

pub fn texture_view_id(
    table: &ResourceTable,
    view: &Resource<TextureView>,
) -> wasmtime::Result<TextureViewId> {
    Ok(**table.get(view)?)
}

/// Lends a host-owned texture view (the swapchain view) to the guest. Deleting the entry does
/// not release `view`; the host still owns it.
pub fn push_borrowed_texture_view(
    table: &mut ResourceTable,
    instance: &Arc<Global>,
    view: TextureViewId,
) -> wasmtime::Result<Resource<TextureView>> {
    Ok(table.push(Owned::borrowed(instance, view))?)
}

/// Moves ownership of a buffer created on `device` into a new `gpu-buffer` entry.
pub fn insert_buffer(
    table: &mut ResourceTable,
    instance: &Arc<Global>,
    device: &Resource<Device>,
    buffer: BufferId,
    size: u64,
    usage: wgpu_types::BufferUsages,
) -> wasmtime::Result<Resource<Buffer>> {
    let error_handler = Arc::clone(&table.get(device)?.error_handler);
    Ok(table.push(Buffer {
        buffer_id: Arc::new(Owned::new(instance, buffer)),
        map_lock: Arc::new(Mutex::new(0)),
        size,
        usage,
        map_state: webgpu::GpuBufferMapState::Unmapped,
        error_handler,
    })?)
}

/// Moves ownership of a texture created on `device` from `descriptor` into a new
/// `gpu-texture` entry.
pub fn insert_texture<L, V>(
    table: &mut ResourceTable,
    instance: &Arc<Global>,
    device: &Resource<Device>,
    texture: TextureId,
    descriptor: &wgpu_types::TextureDescriptor<L, V>,
) -> wasmtime::Result<Resource<Texture>> {
    let error_handler = Arc::clone(&table.get(device)?.error_handler);
    Ok(table.push(Texture::new(
        Owned::new(instance, texture),
        descriptor,
        error_handler,
    ))?)
}
