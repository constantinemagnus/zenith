//! Resource-like objects: each owns the `wasi:webgpu` handle behind it and
//! drops it with itself.

use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};

use zenith_sdk::wasi::webgpu::webgpu as w;
use wgpu::custom::*;

use crate::convert::{self, unsupported};

/// Recover this backend's object from a dispatch wrapper.
macro_rules! of {
    ($ty:ident, $dispatch:ty) => {
        impl $ty {
            #[allow(dead_code, reason = "generated for every object; not all are looked up")]
            #[track_caller]
            pub(crate) fn of(d: &$dispatch) -> &Self {
                d.as_custom::<Self>().expect(concat!(
                    "zenith-wgpu: ",
                    stringify!($dispatch),
                    " from another wgpu backend"
                ))
            }
        }
    };
}
pub(crate) use of;

/// Recover this backend's object from a public `wgpu` API object.
macro_rules! of_api {
    ($ty:ident, $api:ty) => {
        impl $ty {
            #[allow(dead_code, reason = "generated for every object; not all are looked up")]
            #[track_caller]
            pub(crate) fn of_api(a: &$api) -> &Self {
                a.as_custom::<Self>().expect(concat!(
                    "zenith-wgpu: ",
                    stringify!($api),
                    " from another wgpu backend"
                ))
            }
        }
    };
}

// ------------------------------------------------------------------ buffer

#[derive(Debug)]
pub struct ZenithBuffer {
    pub(crate) inner: Arc<w::GpuBuffer>,
    pub(crate) size: u64,
    pub(crate) usage: wgpu::BufferUsages,
    /// Guest-side backing copy for the current mapping (`mapped_at_creation`),
    /// preserved across sequential overlapping `get_mapped_range` views until `unmap`.
    pub(crate) mapped_cache: Arc<Mutex<Option<Vec<u8>>>>,
}
of!(ZenithBuffer, DispatchBuffer);
of_api!(ZenithBuffer, wgpu::Buffer);

impl BufferInterface for ZenithBuffer {
    fn map_async(&self, _mode: wgpu::MapMode, _range: Range<u64>, callback: BufferMapCallback) {
        // `gpu-buffer.map-async` is an `async func`: blocking on it from a
        // sync `app` export traps (`CannotBlockSyncTask`). Readback goes
        // through `zenith_wgpu::read_buffer_to_blob` (Option-A) instead.
        eprintln!(
            "zenith-wgpu: Buffer::map_async is unavailable in sync exports; \
             use zenith_wgpu::read_buffer_to_blob"
        );
        callback(Err(wgpu::BufferAsyncError));
    }

    fn get_mapped_range(
        &self,
        sub_range: Range<u64>,
    ) -> Result<DispatchBufferMappedRange, wgpu::MapRangeError> {
        let start = sub_range.start as usize;
        let end = sub_range.end as usize;
        // Preserve contents across sequential overlapping views of the same
        // mapping (e.g. write 0..8, drop, reopen 0..16 and write 8..16).
        let data = {
            let mut cache = self.mapped_cache.lock().unwrap();
            let buf = cache.get_or_insert_with(|| {
                if self.usage.contains(wgpu::BufferUsages::MAP_READ) {
                    self.inner
                        .get_mapped_range_get_with_copy(Some(0), Some(self.size))
                        .unwrap_or_else(|e| {
                            panic!("zenith-wgpu: get-mapped-range-get-with-copy: {}", e.message)
                        })
                } else {
                    vec![0; self.size as usize]
                }
            });
            buf[start..end].to_vec()
        };
        Ok(DispatchBufferMappedRange::custom(ZenithMappedRange {
            buffer: Arc::clone(&self.inner),
            cache: Arc::clone(&self.mapped_cache),
            offset: sub_range.start,
            data,
            dirty: false,
        }))
    }

    fn unmap(&self) {
        // wgpu panics on `unmap` while any view is alive, so every mapped
        // range has already flushed its bytes (on drop) by now.
        *self.mapped_cache.lock().unwrap() = None;
        if let Err(e) = self.inner.unmap() {
            panic!("zenith-wgpu: gpu-buffer.unmap: {}", e.message);
        }
    }

    fn destroy(&self) {
        *self.mapped_cache.lock().unwrap() = None;
        self.inner.destroy();
    }
}

/// A guest-memory copy of a mapped range, written back into the buffer's
/// mapping cache and to the host with `get-mapped-range-set-with-copy` on drop.
#[derive(Debug)]
pub struct ZenithMappedRange {
    buffer: Arc<w::GpuBuffer>,
    cache: Arc<Mutex<Option<Vec<u8>>>>,
    offset: u64,
    data: Vec<u8>,
    dirty: bool,
}

impl BufferMappedRangeInterface for ZenithMappedRange {
    fn len(&self) -> usize {
        self.data.len()
    }

    unsafe fn read_slice(&self) -> &[u8] {
        &self.data
    }

    unsafe fn write_slice(&mut self) -> wgpu::WriteOnly<'_, [u8]> {
        self.dirty = true;
        wgpu::WriteOnly::from(self.data.as_mut_slice())
    }
}

impl Drop for ZenithMappedRange {
    fn drop(&mut self) {
        if !self.dirty {
            return;
        }
        if let Some(buf) = self.cache.lock().unwrap().as_mut() {
            let start = self.offset as usize;
            let end = start + self.data.len();
            if end <= buf.len() {
                buf[start..end].copy_from_slice(&self.data);
            }
        }
        if let Err(e) = self.buffer.get_mapped_range_set_with_copy(
            &self.data,
            Some(self.offset),
            Some(self.data.len() as u64),
        ) {
            panic!("zenith-wgpu: get-mapped-range-set-with-copy: {}", e.message);
        }
    }
}

// ----------------------------------------------------------------- texture

#[derive(Debug)]
pub enum ZenithTexture {
    Owned(w::GpuTexture),
    /// The host's swapchain view for one `draw()` call: see
    /// [`crate::with_borrowed_texture_view`].
    Borrowed(BorrowedView),
}
of!(ZenithTexture, DispatchTexture);
of_api!(ZenithTexture, wgpu::Texture);

impl ZenithTexture {
    #[track_caller]
    pub(crate) fn wit(&self) -> &w::GpuTexture {
        match self {
            Self::Owned(t) => t,
            Self::Borrowed(_) => panic!(
                "zenith-wgpu: the borrowed swapchain texture only supports `create_view` \
                 (render-attachment use)"
            ),
        }
    }
}

impl TextureInterface for ZenithTexture {
    fn create_view(&self, desc: &wgpu::TextureViewDescriptor<'_>) -> DispatchTextureView {
        match self {
            Self::Owned(t) => DispatchTextureView::custom(ZenithTextureView::Owned(
                t.create_view(Some(&convert::texture_view_descriptor(desc))),
            )),
            // The host already made the view; the descriptor cannot reshape it.
            Self::Borrowed(b) => DispatchTextureView::custom(ZenithTextureView::Borrowed(b.alias())),
        }
    }

    fn destroy(&self) {
        if let Self::Owned(t) = self {
            t.destroy();
        }
    }
}

/// A non-owning alias of a borrowed `gpu-texture-view` handle.
///
/// The handle is never dropped (`ManuallyDrop`), so the host's view is never
/// double-dropped; every WIT use asserts `alive`, which the scope guard in
/// [`crate::with_borrowed_texture_view`] clears when `draw()`'s borrow ends,
/// so an escaped clone panics instead of touching a revoked handle.
#[derive(Debug)]
pub struct BorrowedView {
    handle: std::mem::ManuallyDrop<w::GpuTextureView>,
    alive: Arc<AtomicBool>,
}

impl BorrowedView {
    /// # Safety
    /// `handle` must be a live `gpu-texture-view` handle borrowed for as long
    /// as `alive` stays `true`.
    pub(crate) unsafe fn new(handle: u32, alive: Arc<AtomicBool>) -> Self {
        Self {
            // SAFETY: caller contract; `ManuallyDrop` means this alias never
            // issues `[resource-drop]`.
            handle: std::mem::ManuallyDrop::new(unsafe { w::GpuTextureView::from_handle(handle) }),
            alive,
        }
    }

    fn alias(&self) -> Self {
        // SAFETY: same handle and same liveness flag as `self`.
        unsafe { Self::new(self.handle.handle(), Arc::clone(&self.alive)) }
    }

    #[track_caller]
    fn get(&self) -> &w::GpuTextureView {
        assert!(
            self.alive.load(Ordering::Acquire),
            "zenith-wgpu: borrowed swapchain texture view used after its draw() scope ended"
        );
        &self.handle
    }
}

#[derive(Debug)]
pub enum ZenithTextureView {
    Owned(w::GpuTextureView),
    Borrowed(BorrowedView),
}
of!(ZenithTextureView, DispatchTextureView);
of_api!(ZenithTextureView, wgpu::TextureView);

impl ZenithTextureView {
    #[track_caller]
    pub(crate) fn wit(&self) -> &w::GpuTextureView {
        match self {
            Self::Owned(v) => v,
            Self::Borrowed(b) => b.get(),
        }
    }
}

impl TextureViewInterface for ZenithTextureView {}

// --------------------------------------------------------- simple objects

macro_rules! simple {
    ($($ty:ident($wit:ty): $iface:ident, $dispatch:ty;)*) => {$(
        #[derive(Debug)]
        pub struct $ty(pub(crate) $wit);
        of!($ty, $dispatch);
        impl $iface for $ty {}
    )*};
}

simple! {
    ZenithSampler(w::GpuSampler): SamplerInterface, DispatchSampler;
    ZenithBindGroupLayout(w::GpuBindGroupLayout): BindGroupLayoutInterface, DispatchBindGroupLayout;
    ZenithBindGroup(w::GpuBindGroup): BindGroupInterface, DispatchBindGroup;
    ZenithPipelineLayout(w::GpuPipelineLayout): PipelineLayoutInterface, DispatchPipelineLayout;
    ZenithCommandBuffer(w::GpuCommandBuffer): CommandBufferInterface, DispatchCommandBuffer;
    ZenithRenderBundle(w::GpuRenderBundle): RenderBundleInterface, DispatchRenderBundle;
}
of_api!(ZenithSampler, wgpu::Sampler);
of_api!(ZenithBindGroupLayout, wgpu::BindGroupLayout);
of_api!(ZenithPipelineLayout, wgpu::PipelineLayout);
of_api!(ZenithRenderBundle, wgpu::RenderBundle);

#[derive(Debug)]
pub struct ZenithShaderModule(pub(crate) w::GpuShaderModule);
of!(ZenithShaderModule, DispatchShaderModule);
of_api!(ZenithShaderModule, wgpu::ShaderModule);

impl ShaderModuleInterface for ZenithShaderModule {
    fn get_compilation_info(&self) -> std::pin::Pin<Box<dyn ShaderCompilationInfoFuture>> {
        // `get-compilation-info` is an `async func` (CannotBlockSyncTask);
        // the host validates WGSL and reports errors itself.
        Box::pin(std::future::ready(wgpu::CompilationInfo { messages: Vec::new() }))
    }
}

#[derive(Debug)]
pub struct ZenithRenderPipeline(pub(crate) w::GpuRenderPipeline);
of!(ZenithRenderPipeline, DispatchRenderPipeline);

impl RenderPipelineInterface for ZenithRenderPipeline {
    fn get_bind_group_layout(&self, index: u32) -> DispatchBindGroupLayout {
        DispatchBindGroupLayout::custom(ZenithBindGroupLayout(self.0.get_bind_group_layout(index)))
    }
}

#[derive(Debug)]
pub struct ZenithComputePipeline(pub(crate) w::GpuComputePipeline);
of!(ZenithComputePipeline, DispatchComputePipeline);

impl ComputePipelineInterface for ZenithComputePipeline {
    fn get_bind_group_layout(&self, index: u32) -> DispatchBindGroupLayout {
        DispatchBindGroupLayout::custom(ZenithBindGroupLayout(self.0.get_bind_group_layout(index)))
    }
}

#[derive(Debug)]
pub struct ZenithQuerySet(pub(crate) w::GpuQuerySet);
of!(ZenithQuerySet, DispatchQuerySet);
of_api!(ZenithQuerySet, wgpu::QuerySet);

impl QuerySetInterface for ZenithQuerySet {
    fn destroy(&self) {
        self.0.destroy();
    }
}

// --------------------------------------------------- descriptor helpers

pub(crate) fn texel_copy_texture<'a>(
    t: &wgpu::TexelCopyTextureInfo<'a>,
) -> w::GpuTexelCopyTextureInfo<'a> {
    w::GpuTexelCopyTextureInfo {
        texture: ZenithTexture::of_api(t.texture).wit(),
        mip_level: Some(t.mip_level),
        origin: Some(convert::origin(t.origin)),
        aspect: Some(convert::aspect(t.aspect)),
    }
}

pub(crate) fn texel_copy_buffer<'a>(b: &wgpu::TexelCopyBufferInfo<'a>) -> w::GpuTexelCopyBufferInfo<'a> {
    w::GpuTexelCopyBufferInfo {
        buffer: &ZenithBuffer::of_api(b.buffer).inner,
        offset: Some(b.layout.offset),
        bytes_per_row: b.layout.bytes_per_row,
        rows_per_image: b.layout.rows_per_image,
    }
}

pub(crate) fn binding_resource<'a>(r: &wgpu::BindingResource<'a>) -> w::GpuBindingResource<'a> {
    match r {
        wgpu::BindingResource::Buffer(b) => w::GpuBindingResource::GpuBufferBinding(w::GpuBufferBinding {
            buffer: &ZenithBuffer::of_api(b.buffer).inner,
            offset: Some(b.offset),
            size: b.size.map(u64::from),
        }),
        wgpu::BindingResource::Sampler(s) => {
            w::GpuBindingResource::GpuSampler(&ZenithSampler::of_api(s).0)
        }
        wgpu::BindingResource::TextureView(v) => {
            w::GpuBindingResource::GpuTextureView(ZenithTextureView::of_api(v).wit())
        }
        _ => unsupported!("binding resource arrays / acceleration structures / external textures"),
    }
}
