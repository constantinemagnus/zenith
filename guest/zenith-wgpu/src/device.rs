//! `DeviceInterface` and `QueueInterface` over the host's `gpu-device` / `gpu-queue`.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use zenith_sdk::wasi::webgpu::webgpu as w;
use wgpu::custom::*;

use crate::convert::{self, label, unsupported};
use crate::encoder::{ZenithCommandEncoder, ZenithRenderBundleEncoder};
use crate::resource::*;

#[derive(Debug)]
pub struct ZenithDevice {
    pub(crate) inner: w::GpuDevice,
    features: wgpu::Features,
    limits: wgpu::Limits,
    info: wgpu::AdapterInfo,
    error_scopes: AtomicU32,
}
of!(ZenithDevice, DispatchDevice);

impl ZenithDevice {
    pub(crate) fn new(inner: w::GpuDevice) -> Self {
        let supported = inner.features();
        let features = convert::FEATURES
            .iter()
            .filter(|(name, _)| supported.has(name))
            .fold(wgpu::Features::empty(), |all, (_, f)| all | *f);
        let limits = convert::limits(&inner.limits());
        let info = adapter_info(&inner.adapter_info());
        Self { inner, features, limits, info, error_scopes: AtomicU32::new(0) }
    }
}

fn adapter_info(i: &w::GpuAdapterInfo) -> wgpu::AdapterInfo {
    wgpu::AdapterInfo {
        name: i.description(),
        vendor: 0,
        device: 0,
        device_pci_bus_id: String::new(),
        driver: i.vendor(),
        driver_info: i.architecture(),
        device_type: if i.is_fallback_adapter() {
            wgpu::DeviceType::Cpu
        } else {
            wgpu::DeviceType::Other
        },
        subgroup_min_size: i.subgroup_min_size(),
        subgroup_max_size: i.subgroup_max_size(),
        backend: wgpu::Backend::BrowserWebGpu,
        transient_saves_memory: None,
        limit_bucket: None,
    }
}

fn programmable_stage<'a>(
    module: &'a wgpu::ShaderModule,
    entry_point: Option<&str>,
    options: &wgpu::PipelineCompilationOptions<'_>,
) -> w::GpuProgrammableStage<'a> {
    w::GpuProgrammableStage {
        module: &ZenithShaderModule::of_api(module).0,
        entry_point: entry_point.map(str::to_owned),
        constants: convert::constants(options.constants),
    }
}

fn layout_mode(layout: Option<&wgpu::PipelineLayout>) -> w::GpuLayoutMode<'_> {
    match layout {
        Some(l) => w::GpuLayoutMode::Specific(&ZenithPipelineLayout::of_api(l).0),
        None => w::GpuLayoutMode::Auto,
    }
}

impl DeviceInterface for ZenithDevice {
    fn features(&self) -> wgpu::Features {
        self.features
    }

    fn limits(&self) -> wgpu::Limits {
        self.limits.clone()
    }

    fn adapter_info(&self) -> wgpu::AdapterInfo {
        self.info.clone()
    }

    fn create_shader_module(
        &self,
        desc: wgpu::ShaderModuleDescriptor<'_>,
        _shader_bound_checks: wgpu::ShaderRuntimeChecks,
    ) -> DispatchShaderModule {
        #[allow(unreachable_patterns)]
        let code = match desc.source {
            wgpu::ShaderSource::Wgsl(code) => code.into_owned(),
            _ => unsupported!("non-WGSL shader source"),
        };
        DispatchShaderModule::custom(ZenithShaderModule(self.inner.create_shader_module(
            &w::GpuShaderModuleDescriptor { code, compilation_hints: None, label: label(desc.label) },
        )))
    }

    unsafe fn create_shader_module_passthrough(
        &self,
        _desc: &wgpu::ShaderModuleDescriptorPassthrough<'_>,
    ) -> DispatchShaderModule {
        unsupported!("passthrough shaders")
    }

    fn create_bind_group_layout(
        &self,
        desc: &wgpu::BindGroupLayoutDescriptor<'_>,
    ) -> DispatchBindGroupLayout {
        DispatchBindGroupLayout::custom(ZenithBindGroupLayout(self.inner.create_bind_group_layout(
            &w::GpuBindGroupLayoutDescriptor {
                entries: desc.entries.iter().map(convert::bind_group_layout_entry).collect(),
                label: label(desc.label),
            },
        )))
    }

    fn create_bind_group(&self, desc: &wgpu::BindGroupDescriptor<'_>) -> DispatchBindGroup {
        DispatchBindGroup::custom(ZenithBindGroup(self.inner.create_bind_group(
            &w::GpuBindGroupDescriptor {
                layout: &ZenithBindGroupLayout::of_api(desc.layout).0,
                entries: desc
                    .entries
                    .iter()
                    .map(|e| w::GpuBindGroupEntry {
                        binding: e.binding,
                        resource: binding_resource(&e.resource),
                    })
                    .collect(),
                label: label(desc.label),
            },
        )))
    }

    fn create_pipeline_layout(
        &self,
        desc: &wgpu::PipelineLayoutDescriptor<'_>,
    ) -> DispatchPipelineLayout {
        DispatchPipelineLayout::custom(ZenithPipelineLayout(self.inner.create_pipeline_layout(
            &w::GpuPipelineLayoutDescriptor {
                bind_group_layouts: desc
                    .bind_group_layouts
                    .iter()
                    .map(|l| l.map(|l| &ZenithBindGroupLayout::of_api(l).0))
                    .collect(),
                immediate_size: Some(desc.immediate_size),
                label: label(desc.label),
            },
        )))
    }

    fn create_render_pipeline(
        &self,
        desc: &wgpu::RenderPipelineDescriptor<'_>,
    ) -> DispatchRenderPipeline {
        if let Some(mask) = desc.multiview_mask {
            unsupported!("multiview (mask {mask})");
        }
        let vertex = programmable_stage(
            desc.vertex.module,
            desc.vertex.entry_point,
            &desc.vertex.compilation_options,
        );
        let fragment = desc.fragment.as_ref().map(|f| {
            let stage = programmable_stage(f.module, f.entry_point, &f.compilation_options);
            w::GpuFragmentState {
                targets: f
                    .targets
                    .iter()
                    .map(|t| t.as_ref().map(convert::color_target_state))
                    .collect(),
                module: stage.module,
                entry_point: stage.entry_point,
                constants: stage.constants,
            }
        });
        let descriptor = w::GpuRenderPipelineDescriptor {
            vertex: w::GpuVertexState {
                buffers: Some(
                    desc.vertex
                        .buffers
                        .iter()
                        .map(|b| b.as_ref().map(convert::vertex_buffer_layout))
                        .collect(),
                ),
                module: vertex.module,
                entry_point: vertex.entry_point,
                constants: vertex.constants,
            },
            primitive: Some(convert::primitive_state(&desc.primitive)),
            depth_stencil: desc.depth_stencil.as_ref().map(convert::depth_stencil_state),
            multisample: Some(convert::multisample_state(&desc.multisample)),
            fragment,
            layout: layout_mode(desc.layout),
            label: label(desc.label),
        };
        DispatchRenderPipeline::custom(ZenithRenderPipeline(
            self.inner.create_render_pipeline(descriptor),
        ))
    }

    fn create_mesh_pipeline(
        &self,
        _desc: &wgpu::MeshPipelineDescriptor<'_>,
    ) -> DispatchRenderPipeline {
        unsupported!("mesh pipelines")
    }

    fn create_compute_pipeline(
        &self,
        desc: &wgpu::ComputePipelineDescriptor<'_>,
    ) -> DispatchComputePipeline {
        DispatchComputePipeline::custom(ZenithComputePipeline(self.inner.create_compute_pipeline(
            w::GpuComputePipelineDescriptor {
                compute: programmable_stage(desc.module, desc.entry_point, &desc.compilation_options),
                layout: layout_mode(desc.layout),
                label: label(desc.label),
            },
        )))
    }

    unsafe fn create_pipeline_cache(
        &self,
        _desc: &wgpu::PipelineCacheDescriptor<'_>,
    ) -> DispatchPipelineCache {
        unsupported!("pipeline caches")
    }

    fn create_buffer(&self, desc: &wgpu::BufferDescriptor<'_>) -> DispatchBuffer {
        let inner = self.inner.create_buffer(&w::GpuBufferDescriptor {
            size: desc.size,
            usage: convert::buffer_usage(desc.usage),
            mapped_at_creation: Some(desc.mapped_at_creation),
            label: label(desc.label),
        });
        DispatchBuffer::custom(ZenithBuffer {
            inner: Arc::new(inner),
            size: desc.size,
            usage: desc.usage,
            mapped_cache: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    fn create_texture(&self, desc: &wgpu::TextureDescriptor<'_>) -> DispatchTexture {
        DispatchTexture::custom(ZenithTexture::Owned(
            self.inner.create_texture(&convert::texture_descriptor(desc)),
        ))
    }

    fn create_external_texture(
        &self,
        _desc: &wgpu::ExternalTextureDescriptor<'_>,
        _planes: &[&wgpu::TextureView],
    ) -> DispatchExternalTexture {
        unsupported!("external textures")
    }

    fn create_blas(
        &self,
        _desc: &wgpu::CreateBlasDescriptor<'_>,
        _sizes: wgpu::BlasGeometrySizeDescriptors,
    ) -> (Option<u64>, DispatchBlas) {
        unsupported!("acceleration structures")
    }

    fn create_tlas(&self, _desc: &wgpu::CreateTlasDescriptor<'_>) -> DispatchTlas {
        unsupported!("acceleration structures")
    }

    fn create_sampler(&self, desc: &wgpu::SamplerDescriptor<'_>) -> DispatchSampler {
        DispatchSampler::custom(ZenithSampler(
            self.inner.create_sampler(Some(&convert::sampler_descriptor(desc))),
        ))
    }

    fn create_query_set(&self, desc: &wgpu::QuerySetDescriptor<'_>) -> DispatchQuerySet {
        let type_ = match desc.ty {
            wgpu::QueryType::Occlusion => w::GpuQueryType::Occlusion,
            wgpu::QueryType::Timestamp => w::GpuQueryType::Timestamp,
            other => unsupported!("query type {other:?}"),
        };
        let set = self
            .inner
            .create_query_set(&w::GpuQuerySetDescriptor { type_, count: desc.count, label: label(desc.label) })
            .unwrap_or_else(|e| panic!("zenith-wgpu: create-query-set: {}", e.message));
        DispatchQuerySet::custom(ZenithQuerySet(set))
    }

    fn create_command_encoder(
        &self,
        desc: &wgpu::CommandEncoderDescriptor<'_>,
    ) -> DispatchCommandEncoder {
        DispatchCommandEncoder::custom(ZenithCommandEncoder(self.inner.create_command_encoder(
            Some(&w::GpuCommandEncoderDescriptor { label: label(desc.label) }),
        )))
    }

    fn create_render_bundle_encoder(
        &self,
        desc: &wgpu::RenderBundleEncoderDescriptor<'_>,
    ) -> DispatchRenderBundleEncoder {
        if let Some(mask) = desc.multiview {
            unsupported!("multiview (mask {mask})");
        }
        let ds = desc.depth_stencil.as_ref();
        DispatchRenderBundleEncoder::custom(ZenithRenderBundleEncoder(
            self.inner.create_render_bundle_encoder(&w::GpuRenderBundleEncoderDescriptor {
                depth_read_only: ds.map(|d| d.depth_read_only),
                stencil_read_only: ds.map(|d| d.stencil_read_only),
                color_formats: desc
                    .color_formats
                    .iter()
                    .map(|f| f.map(convert::wgpu_format_to_wit))
                    .collect(),
                depth_stencil_format: ds.map(|d| convert::wgpu_format_to_wit(d.format)),
                sample_count: Some(desc.sample_count),
                label: label(desc.label),
            }),
        ))
    }

    fn set_device_lost_callback(&self, _device_lost_callback: BoxDeviceLostCallback) {
        // `gpu-device.lost` is a future: awaiting it from a sync export would
        // trap. The host owns the device and reports its loss itself.
    }

    fn on_uncaptured_error(&self, _handler: Arc<dyn wgpu::UncapturedErrorHandler>) {
        // `on-uncaptured-error` is a stream (async read): the host logs
        // validation errors instead.
    }

    fn push_error_scope(&self, _filter: wgpu::ErrorFilter) -> u32 {
        // `pop-error-scope` is an `async func`; pushing host scopes that can
        // never be popped would swallow errors, so scopes stay guest-side and
        // always pop `None`.
        self.error_scopes.fetch_add(1, Ordering::Relaxed)
    }

    fn pop_error_scope(&self, _index: u32) -> Pin<Box<dyn PopErrorScopeFuture>> {
        self.error_scopes.fetch_sub(1, Ordering::Relaxed);
        Box::pin(std::future::ready(None))
    }

    unsafe fn start_graphics_debugger_capture(&self) {}

    unsafe fn stop_graphics_debugger_capture(&self) {}

    fn poll(&self, _poll_type: wgpu::wgt::PollType<u64>) -> Result<wgpu::PollStatus, wgpu::PollError> {
        // The host drives `device_poll`; a guest poll has nothing to wait on.
        Ok(wgpu::PollStatus::Poll)
    }

    fn get_internal_counters(&self) -> wgpu::InternalCounters {
        Default::default()
    }

    fn generate_allocator_report(&self) -> Option<wgpu::AllocatorReport> {
        None
    }

    fn destroy(&self) {
        // The host owns its surface device: a guest must not destroy it.
    }
}

// ------------------------------------------------------------------- queue

#[derive(Debug)]
pub struct ZenithQueue {
    pub(crate) inner: w::GpuQueue,
    submissions: AtomicU64,
}
of!(ZenithQueue, DispatchQueue);

impl ZenithQueue {
    pub(crate) fn new(inner: w::GpuQueue) -> Self {
        Self { inner, submissions: AtomicU64::new(0) }
    }

    #[track_caller]
    pub(crate) fn of_api(q: &wgpu::Queue) -> &Self {
        q.as_custom::<Self>().expect("zenith-wgpu: wgpu::Queue from another wgpu backend")
    }
}

/// `write_buffer_with` staging: a guest slice flushed by
/// `write-buffer-with-copy` in `write_staging_buffer`, which wgpu calls when
/// the `QueueWriteBufferView` drops.
#[derive(Debug)]
pub struct ZenithStagingBuffer(Vec<u8>);

impl QueueWriteBufferInterface for ZenithStagingBuffer {
    fn len(&self) -> usize {
        self.0.len()
    }

    unsafe fn write_slice(&mut self) -> wgpu::WriteOnly<'_, [u8]> {
        wgpu::WriteOnly::from(self.0.as_mut_slice())
    }
}

impl QueueInterface for ZenithQueue {
    fn write_buffer(&self, buffer: &DispatchBuffer, offset: wgpu::BufferAddress, data: &[u8]) {
        if let Err(e) = self.inner.write_buffer_with_copy(&ZenithBuffer::of(buffer).inner, offset, data, None, None) {
            panic!("zenith-wgpu: write-buffer-with-copy: {}", e.message);
        }
    }

    fn create_staging_buffer(&self, size: wgpu::BufferSize) -> Option<DispatchQueueWriteBuffer> {
        Some(DispatchQueueWriteBuffer::custom(ZenithStagingBuffer(vec![0; size.get() as usize])))
    }

    fn validate_write_buffer(
        &self,
        buffer: &DispatchBuffer,
        offset: wgpu::BufferAddress,
        size: wgpu::BufferSize,
    ) -> Option<()> {
        // Checked guest-side as wgpu's WebGPU backend does: a failure answers
        // `None` (no error channel exists for it).
        let buffer = ZenithBuffer::of(buffer);
        let size = size.get();
        let ok = buffer.usage.contains(wgpu::BufferUsages::COPY_DST)
            && size.is_multiple_of(wgpu::COPY_BUFFER_ALIGNMENT)
            && offset.is_multiple_of(wgpu::COPY_BUFFER_ALIGNMENT)
            && offset.checked_add(size).is_some_and(|end| end <= buffer.size);
        ok.then_some(())
    }

    fn write_staging_buffer(
        &self,
        buffer: &DispatchBuffer,
        offset: wgpu::BufferAddress,
        staging_buffer: &DispatchQueueWriteBuffer,
    ) {
        let staging = staging_buffer
            .as_custom::<ZenithStagingBuffer>()
            .expect("zenith-wgpu: staging buffer from another wgpu backend");
        self.write_buffer(buffer, offset, &staging.0);
    }

    fn write_texture(
        &self,
        texture: wgpu::TexelCopyTextureInfo<'_>,
        data: &[u8],
        data_layout: wgpu::TexelCopyBufferLayout,
        size: wgpu::Extent3d,
    ) {
        self.inner.write_texture_with_copy(
            &texel_copy_texture(&texture),
            data,
            convert::texel_copy_buffer_layout(data_layout),
            convert::extent(size),
        );
    }

    // egui-wgpu turns on wgpu's `web` feature, which adds this browser-only
    // entry point to the trait on every wasm32 target; see Cargo.toml.
    #[cfg(feature = "web")]
    fn copy_external_image_to_texture(
        &self,
        _source: &wgpu::CopyExternalImageSourceInfo,
        _dest: wgpu::CopyExternalImageDestInfo<&wgpu::Texture>,
        _size: wgpu::Extent3d,
    ) {
        unsupported!("copy_external_image_to_texture (browser-only)")
    }

    fn submit(&self, command_buffers: &mut dyn Iterator<Item = DispatchCommandBuffer>) -> u64 {
        let owned: Vec<DispatchCommandBuffer> = command_buffers.collect();
        let refs: Vec<&w::GpuCommandBuffer> =
            owned.iter().map(|c| &ZenithCommandBuffer::of(c).0).collect();
        self.inner.submit(&refs);
        self.submissions.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn get_timestamp_period(&self) -> f32 {
        1.0
    }

    fn on_submitted_work_done(&self, _callback: BoxSubmittedWorkDoneCallback) {
        // `on-submitted-work-done` is an `async func` (CannotBlockSyncTask):
        // the callback is dropped uncalled rather than called early. Use an
        // Option-A completion (`read_buffer_to_blob`) to observe GPU progress.
    }

    fn compact_blas(&self, _blas: &DispatchBlas) -> (Option<u64>, DispatchBlas) {
        unsupported!("acceleration structures")
    }

    fn present(&self, _detail: &DispatchSurfaceOutputDetail) {
        unsupported!("surfaces (the host presents after draw())")
    }
}
