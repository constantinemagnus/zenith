//! Command encoders and passes.

use std::ops::Range;

use zenith_sdk::wasi::webgpu::webgpu as w;
use wgpu::custom::*;

use crate::convert::{self, label, unsupported};
use crate::resource::*;

#[derive(Debug)]
pub struct ZenithCommandEncoder(pub(crate) w::GpuCommandEncoder);
of!(ZenithCommandEncoder, DispatchCommandEncoder);

impl CommandEncoderInterface for ZenithCommandEncoder {
    fn copy_buffer_to_buffer(
        &self,
        source: &DispatchBuffer,
        source_offset: wgpu::BufferAddress,
        destination: &DispatchBuffer,
        destination_offset: wgpu::BufferAddress,
        copy_size: Option<wgpu::BufferAddress>,
    ) {
        self.0.copy_buffer_to_buffer(
            &ZenithBuffer::of(source).inner,
            Some(source_offset),
            &ZenithBuffer::of(destination).inner,
            Some(destination_offset),
            copy_size,
        );
    }

    fn copy_buffer_to_texture(
        &self,
        source: wgpu::TexelCopyBufferInfo<'_>,
        destination: wgpu::TexelCopyTextureInfo<'_>,
        copy_size: wgpu::Extent3d,
    ) {
        self.0.copy_buffer_to_texture(
            &texel_copy_buffer(&source),
            &texel_copy_texture(&destination),
            convert::extent(copy_size),
        );
    }

    fn copy_texture_to_buffer(
        &self,
        source: wgpu::TexelCopyTextureInfo<'_>,
        destination: wgpu::TexelCopyBufferInfo<'_>,
        copy_size: wgpu::Extent3d,
    ) {
        self.0.copy_texture_to_buffer(
            &texel_copy_texture(&source),
            &texel_copy_buffer(&destination),
            convert::extent(copy_size),
        );
    }

    fn copy_texture_to_texture(
        &self,
        source: wgpu::TexelCopyTextureInfo<'_>,
        destination: wgpu::TexelCopyTextureInfo<'_>,
        copy_size: wgpu::Extent3d,
    ) {
        self.0.copy_texture_to_texture(
            &texel_copy_texture(&source),
            &texel_copy_texture(&destination),
            convert::extent(copy_size),
        );
    }

    fn begin_compute_pass(&self, desc: &wgpu::ComputePassDescriptor<'_>) -> DispatchComputePass {
        let descriptor = w::GpuComputePassDescriptor {
            timestamp_writes: desc.timestamp_writes.as_ref().map(|t| {
                w::GpuComputePassTimestampWrites {
                    query_set: &ZenithQuerySet::of_api(t.query_set).0,
                    beginning_of_pass_write_index: t.beginning_of_pass_write_index,
                    end_of_pass_write_index: t.end_of_pass_write_index,
                }
            }),
            label: label(desc.label),
        };
        DispatchComputePass::custom(ZenithComputePass(self.0.begin_compute_pass(Some(&descriptor))))
    }

    fn begin_render_pass(&self, desc: &wgpu::RenderPassDescriptor<'_>) -> DispatchRenderPass {
        if let Some(mask) = desc.multiview_mask {
            unsupported!("multiview (mask {mask})");
        }
        let color_attachments = desc
            .color_attachments
            .iter()
            .map(|a| {
                a.as_ref().map(|a| {
                    let (load_op, clear) = convert::load_op(a.ops.load, wgpu::Color::TRANSPARENT);
                    w::GpuRenderPassColorAttachment {
                        view: ZenithTextureView::of_api(a.view).wit(),
                        depth_slice: a.depth_slice,
                        resolve_target: a.resolve_target.map(|v| ZenithTextureView::of_api(v).wit()),
                        clear_value: Some(convert::color(clear)),
                        load_op,
                        store_op: convert::store_op(a.ops.store),
                    }
                })
            })
            .collect();
        let depth_stencil_attachment = desc.depth_stencil_attachment.as_ref().map(|d| {
            let depth = d.depth_ops.map(|o| (convert::load_op(o.load, 0.0), o.store));
            let stencil = d.stencil_ops.map(|o| (convert::load_op(o.load, 0), o.store));
            w::GpuRenderPassDepthStencilAttachment {
                view: ZenithTextureView::of_api(d.view).wit(),
                depth_clear_value: depth.map(|((_, v), _)| v),
                depth_load_op: depth.map(|((op, _), _)| op),
                depth_store_op: depth.map(|(_, s)| convert::store_op(s)),
                depth_read_only: Some(depth.is_none()),
                stencil_clear_value: stencil.map(|((_, v), _)| v),
                stencil_load_op: stencil.map(|((op, _), _)| op),
                stencil_store_op: stencil.map(|(_, s)| convert::store_op(s)),
                stencil_read_only: Some(stencil.is_none()),
            }
        });
        let descriptor = w::GpuRenderPassDescriptor {
            color_attachments,
            depth_stencil_attachment,
            occlusion_query_set: desc.occlusion_query_set.map(|q| &ZenithQuerySet::of_api(q).0),
            timestamp_writes: desc.timestamp_writes.as_ref().map(|t| {
                w::GpuRenderPassTimestampWrites {
                    query_set: &ZenithQuerySet::of_api(t.query_set).0,
                    beginning_of_pass_write_index: t.beginning_of_pass_write_index,
                    end_of_pass_write_index: t.end_of_pass_write_index,
                }
            }),
            max_draw_count: None,
            label: label(desc.label),
        };
        DispatchRenderPass::custom(ZenithRenderPass(self.0.begin_render_pass(&descriptor)))
    }

    fn finish(&mut self) -> DispatchCommandBuffer {
        DispatchCommandBuffer::custom(ZenithCommandBuffer(self.0.finish(None)))
    }

    fn clear_texture(
        &self,
        _texture: &DispatchTexture,
        _subresource_range: &wgpu::ImageSubresourceRange,
    ) {
        unsupported!("CommandEncoder::clear_texture")
    }

    fn clear_buffer(
        &self,
        buffer: &DispatchBuffer,
        offset: wgpu::BufferAddress,
        size: Option<wgpu::BufferAddress>,
    ) {
        self.0.clear_buffer(&ZenithBuffer::of(buffer).inner, Some(offset), size);
    }

    fn insert_debug_marker(&self, label: &str) {
        self.0.insert_debug_marker(label);
    }

    fn push_debug_group(&self, label: &str) {
        self.0.push_debug_group(label);
    }

    fn pop_debug_group(&self) {
        self.0.pop_debug_group();
    }

    fn write_timestamp(&self, _query_set: &DispatchQuerySet, _query_index: u32) {
        unsupported!("CommandEncoder::write_timestamp (use pass timestamp_writes)")
    }

    fn resolve_query_set(
        &self,
        query_set: &DispatchQuerySet,
        first_query: u32,
        query_count: u32,
        destination: &DispatchBuffer,
        destination_offset: wgpu::BufferAddress,
    ) {
        self.0.resolve_query_set(
            &ZenithQuerySet::of(query_set).0,
            first_query,
            query_count,
            &ZenithBuffer::of(destination).inner,
            destination_offset,
        );
    }

    fn mark_acceleration_structures_built<'a>(
        &self,
        _blas: &mut dyn Iterator<Item = &'a wgpu::Blas>,
        _tlas: &mut dyn Iterator<Item = &'a wgpu::Tlas>,
    ) {
        unsupported!("acceleration structures")
    }

    fn build_acceleration_structures<'a>(
        &self,
        _blas: &mut dyn Iterator<Item = &'a wgpu::BlasBuildEntry<'a>>,
        _tlas: &mut dyn Iterator<Item = &'a wgpu::Tlas>,
    ) {
        unsupported!("acceleration structures")
    }

    fn transition_resources<'a>(
        &mut self,
        _buffer_transitions: &mut dyn Iterator<Item = wgpu::wgt::BufferTransition<&'a DispatchBuffer>>,
        _texture_transitions: &mut dyn Iterator<Item = wgpu::wgt::TextureTransition<&'a DispatchTexture>>,
    ) {
        // The host's wgpu-core tracks resource state itself.
    }
}

fn set_bind_group(
    index: u32,
    bind_group: Option<&DispatchBindGroup>,
    offsets: &[wgpu::DynamicOffset],
    f: impl FnOnce(u32, Option<&w::GpuBindGroup>, Option<&[u32]>) -> Result<(), w::SetBindGroupError>,
) {
    let group = bind_group.map(|g| &ZenithBindGroup::of(g).0);
    if let Err(e) = f(index, group, (!offsets.is_empty()).then_some(offsets)) {
        panic!("zenith-wgpu: set-bind-group: {}", e.message);
    }
}

/// Byte stride of `DrawIndirectArgs` / `DrawIndexedIndirectArgs`.
const DRAW_INDIRECT_STRIDE: u64 = 16;
const DRAW_INDEXED_INDIRECT_STRIDE: u64 = 20;

// ------------------------------------------------------------- render pass

/// Ends the WIT pass when wgpu drops it (in wgpu, dropping a pass ends it).
#[derive(Debug)]
pub struct ZenithRenderPass(w::GpuRenderPassEncoder);

impl Drop for ZenithRenderPass {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl RenderPassInterface for ZenithRenderPass {
    fn set_pipeline(&mut self, pipeline: &DispatchRenderPipeline) {
        self.0.set_pipeline(&ZenithRenderPipeline::of(pipeline).0);
    }

    fn set_bind_group(
        &mut self,
        index: u32,
        bind_group: Option<&DispatchBindGroup>,
        offsets: &[wgpu::DynamicOffset],
    ) {
        set_bind_group(index, bind_group, offsets, |i, g, o| self.0.set_bind_group(i, g, o, None, None));
    }

    fn set_index_buffer(
        &mut self,
        buffer: &DispatchBuffer,
        index_format: wgpu::IndexFormat,
        offset: wgpu::BufferAddress,
        size: Option<wgpu::BufferSize>,
    ) {
        self.0.set_index_buffer(
            &ZenithBuffer::of(buffer).inner,
            convert::index_format(index_format),
            Some(offset),
            size.map(u64::from),
        );
    }

    fn set_vertex_buffer(
        &mut self,
        slot: u32,
        buffer: Option<&DispatchBuffer>,
        offset: wgpu::BufferAddress,
        size: Option<wgpu::BufferSize>,
    ) {
        self.0.set_vertex_buffer(
            slot,
            buffer.map(|b| &*ZenithBuffer::of(b).inner),
            Some(offset),
            size.map(u64::from),
        );
    }

    fn set_immediates(&mut self, offset: u32, data: &[u8]) {
        self.0.set_immediates(offset, data, None, None);
    }

    fn set_blend_constant(&mut self, color: wgpu::Color) {
        self.0.set_blend_constant(convert::color(color));
    }

    fn set_scissor_rect(&mut self, x: u32, y: u32, width: u32, height: u32) {
        self.0.set_scissor_rect(x, y, width, height);
    }

    fn set_viewport(
        &mut self,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        min_depth: f32,
        max_depth: f32,
    ) {
        self.0.set_viewport(x, y, width, height, min_depth, max_depth);
    }

    fn set_stencil_reference(&mut self, reference: u32) {
        self.0.set_stencil_reference(reference);
    }

    fn draw(&mut self, vertices: Range<u32>, instances: Range<u32>) {
        self.0.draw(
            vertices.end - vertices.start,
            Some(instances.end - instances.start),
            Some(vertices.start),
            Some(instances.start),
        );
    }

    fn draw_indexed(&mut self, indices: Range<u32>, base_vertex: i32, instances: Range<u32>) {
        self.0.draw_indexed(
            indices.end - indices.start,
            Some(instances.end - instances.start),
            Some(indices.start),
            Some(base_vertex),
            Some(instances.start),
        );
    }

    fn draw_mesh_tasks(&mut self, _x: u32, _y: u32, _z: u32) {
        unsupported!("mesh shaders")
    }

    fn draw_indirect(&mut self, indirect_buffer: &DispatchBuffer, indirect_offset: wgpu::BufferAddress) {
        self.0.draw_indirect(&ZenithBuffer::of(indirect_buffer).inner, indirect_offset);
    }

    fn draw_indexed_indirect(
        &mut self,
        indirect_buffer: &DispatchBuffer,
        indirect_offset: wgpu::BufferAddress,
    ) {
        self.0.draw_indexed_indirect(&ZenithBuffer::of(indirect_buffer).inner, indirect_offset);
    }

    fn draw_mesh_tasks_indirect(&mut self, _b: &DispatchBuffer, _o: wgpu::BufferAddress) {
        unsupported!("mesh shaders")
    }

    fn multi_draw_indirect(
        &mut self,
        indirect_buffer: &DispatchBuffer,
        indirect_offset: wgpu::BufferAddress,
        count: u32,
    ) {
        let buffer = &ZenithBuffer::of(indirect_buffer).inner;
        for i in 0..u64::from(count) {
            self.0.draw_indirect(buffer, indirect_offset + i * DRAW_INDIRECT_STRIDE);
        }
    }

    fn multi_draw_indexed_indirect(
        &mut self,
        indirect_buffer: &DispatchBuffer,
        indirect_offset: wgpu::BufferAddress,
        count: u32,
    ) {
        let buffer = &ZenithBuffer::of(indirect_buffer).inner;
        for i in 0..u64::from(count) {
            self.0.draw_indexed_indirect(buffer, indirect_offset + i * DRAW_INDEXED_INDIRECT_STRIDE);
        }
    }

    fn multi_draw_indirect_count(
        &mut self,
        _b: &DispatchBuffer,
        _o: wgpu::BufferAddress,
        _cb: &DispatchBuffer,
        _co: wgpu::BufferAddress,
        _max: u32,
    ) {
        unsupported!("multi_draw_indirect_count")
    }

    fn multi_draw_mesh_tasks_indirect(&mut self, _b: &DispatchBuffer, _o: wgpu::BufferAddress, _c: u32) {
        unsupported!("mesh shaders")
    }

    fn multi_draw_indexed_indirect_count(
        &mut self,
        _b: &DispatchBuffer,
        _o: wgpu::BufferAddress,
        _cb: &DispatchBuffer,
        _co: wgpu::BufferAddress,
        _max: u32,
    ) {
        unsupported!("multi_draw_indexed_indirect_count")
    }

    fn multi_draw_mesh_tasks_indirect_count(
        &mut self,
        _b: &DispatchBuffer,
        _o: wgpu::BufferAddress,
        _cb: &DispatchBuffer,
        _co: wgpu::BufferAddress,
        _max: u32,
    ) {
        unsupported!("mesh shaders")
    }

    fn insert_debug_marker(&mut self, label: &str) {
        self.0.insert_debug_marker(label);
    }

    fn push_debug_group(&mut self, group_label: &str) {
        self.0.push_debug_group(group_label);
    }

    fn pop_debug_group(&mut self) {
        self.0.pop_debug_group();
    }

    fn write_timestamp(&mut self, _query_set: &DispatchQuerySet, _query_index: u32) {
        unsupported!("RenderPass::write_timestamp (use timestamp_writes)")
    }

    fn begin_occlusion_query(&mut self, query_index: u32) {
        self.0.begin_occlusion_query(query_index);
    }

    fn end_occlusion_query(&mut self) {
        self.0.end_occlusion_query();
    }

    fn begin_pipeline_statistics_query(&mut self, _query_set: &DispatchQuerySet, _query_index: u32) {
        unsupported!("pipeline statistics queries")
    }

    fn end_pipeline_statistics_query(&mut self) {
        unsupported!("pipeline statistics queries")
    }

    fn execute_bundles(&mut self, render_bundles: &mut dyn Iterator<Item = &DispatchRenderBundle>) {
        let bundles: Vec<&w::GpuRenderBundle> =
            render_bundles.map(|b| &ZenithRenderBundle::of(b).0).collect();
        self.0.execute_bundles(&bundles);
    }
}

// ------------------------------------------------------------ compute pass

/// Ends the WIT pass when wgpu drops it (in wgpu, dropping a pass ends it).
#[derive(Debug)]
pub struct ZenithComputePass(w::GpuComputePassEncoder);

impl Drop for ZenithComputePass {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl ComputePassInterface for ZenithComputePass {
    fn set_pipeline(&mut self, pipeline: &DispatchComputePipeline) {
        self.0.set_pipeline(&ZenithComputePipeline::of(pipeline).0);
    }

    fn set_bind_group(
        &mut self,
        index: u32,
        bind_group: Option<&DispatchBindGroup>,
        offsets: &[wgpu::DynamicOffset],
    ) {
        set_bind_group(index, bind_group, offsets, |i, g, o| self.0.set_bind_group(i, g, o, None, None));
    }

    fn set_immediates(&mut self, offset: u32, data: &[u8]) {
        self.0.set_immediates(offset, data, None, None);
    }

    fn insert_debug_marker(&mut self, label: &str) {
        self.0.insert_debug_marker(label);
    }

    fn push_debug_group(&mut self, group_label: &str) {
        self.0.push_debug_group(group_label);
    }

    fn pop_debug_group(&mut self) {
        self.0.pop_debug_group();
    }

    fn write_timestamp(&mut self, _query_set: &DispatchQuerySet, _query_index: u32) {
        unsupported!("ComputePass::write_timestamp (use timestamp_writes)")
    }

    fn begin_pipeline_statistics_query(&mut self, _query_set: &DispatchQuerySet, _query_index: u32) {
        unsupported!("pipeline statistics queries")
    }

    fn end_pipeline_statistics_query(&mut self) {
        unsupported!("pipeline statistics queries")
    }

    fn dispatch_workgroups(&mut self, x: u32, y: u32, z: u32) {
        self.0.dispatch_workgroups(x, Some(y), Some(z));
    }

    fn dispatch_workgroups_indirect(
        &mut self,
        indirect_buffer: &DispatchBuffer,
        indirect_offset: wgpu::BufferAddress,
    ) {
        self.0.dispatch_workgroups_indirect(&ZenithBuffer::of(indirect_buffer).inner, indirect_offset);
    }

    fn transition_resources<'a>(
        &mut self,
        _buffer_transitions: &mut dyn Iterator<Item = wgpu::wgt::BufferTransition<&'a DispatchBuffer>>,
        _texture_transitions: &mut dyn Iterator<
            Item = wgpu::wgt::TextureTransition<&'a DispatchTextureView>,
        >,
    ) {
        // The host's wgpu-core tracks resource state itself.
    }
}

// --------------------------------------------------- render bundle encoder

#[derive(Debug)]
pub struct ZenithRenderBundleEncoder(pub(crate) w::GpuRenderBundleEncoder);

impl RenderBundleEncoderInterface for ZenithRenderBundleEncoder {
    fn set_pipeline(&mut self, pipeline: &DispatchRenderPipeline) {
        self.0.set_pipeline(&ZenithRenderPipeline::of(pipeline).0);
    }

    fn set_bind_group(
        &mut self,
        index: u32,
        bind_group: Option<&DispatchBindGroup>,
        offsets: &[wgpu::DynamicOffset],
    ) {
        set_bind_group(index, bind_group, offsets, |i, g, o| self.0.set_bind_group(i, g, o, None, None));
    }

    fn set_index_buffer(
        &mut self,
        buffer: &DispatchBuffer,
        index_format: wgpu::IndexFormat,
        offset: wgpu::BufferAddress,
        size: Option<wgpu::BufferSize>,
    ) {
        self.0.set_index_buffer(
            &ZenithBuffer::of(buffer).inner,
            convert::index_format(index_format),
            Some(offset),
            size.map(u64::from),
        );
    }

    fn set_vertex_buffer(
        &mut self,
        slot: u32,
        buffer: Option<&DispatchBuffer>,
        offset: wgpu::BufferAddress,
        size: Option<wgpu::BufferSize>,
    ) {
        self.0.set_vertex_buffer(
            slot,
            buffer.map(|b| &*ZenithBuffer::of(b).inner),
            Some(offset),
            size.map(u64::from),
        );
    }

    fn set_immediates(&mut self, offset: u32, data: &[u8]) {
        self.0.set_immediates(offset, data, None, None);
    }

    fn draw(&mut self, vertices: Range<u32>, instances: Range<u32>) {
        self.0.draw(
            vertices.end - vertices.start,
            Some(instances.end - instances.start),
            Some(vertices.start),
            Some(instances.start),
        );
    }

    fn draw_indexed(&mut self, indices: Range<u32>, base_vertex: i32, instances: Range<u32>) {
        self.0.draw_indexed(
            indices.end - indices.start,
            Some(instances.end - instances.start),
            Some(indices.start),
            Some(base_vertex),
            Some(instances.start),
        );
    }

    fn draw_indirect(&mut self, indirect_buffer: &DispatchBuffer, indirect_offset: wgpu::BufferAddress) {
        self.0.draw_indirect(&ZenithBuffer::of(indirect_buffer).inner, indirect_offset);
    }

    fn draw_indexed_indirect(
        &mut self,
        indirect_buffer: &DispatchBuffer,
        indirect_offset: wgpu::BufferAddress,
    ) {
        self.0.draw_indexed_indirect(&ZenithBuffer::of(indirect_buffer).inner, indirect_offset);
    }

    fn finish(self, desc: &wgpu::RenderBundleDescriptor<'_>) -> DispatchRenderBundle
    where
        Self: Sized,
    {
        DispatchRenderBundle::custom(ZenithRenderBundle(
            self.0.finish(Some(&w::GpuRenderBundleDescriptor { label: label(desc.label) })),
        ))
    }

    fn finish_boxed(self: Box<Self>, desc: &wgpu::RenderBundleDescriptor<'_>) -> DispatchRenderBundle {
        (*self).finish(desc)
    }
}
