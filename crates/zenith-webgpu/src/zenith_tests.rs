//! ZENITH-PATCH: tests for zenith's local patches (noop backend).

use std::sync::Arc;

use futures::FutureExt;
use wasmtime::component::{Resource, ResourceTable};
use wgpu_core::global::Global;

use crate::{
    host::{self, HostGpu},
    trait_impls::request_device_error,
    types::{CommandEncoder, Device},
    wasi::webgpu::webgpu,
    Owned, SwapchainLeaks, SwapchainTracker, WasiWebGpuCtx,
};

struct Noop {
    instance: Arc<Global>,
    adapter: wgpu_core::id::AdapterId,
    device: wgpu_core::id::DeviceId,
    queue: wgpu_core::id::QueueId,
}

fn noop() -> Noop {
    let instance = Arc::new(Global::new(
        "zenith-test",
        wgpu_types::InstanceDescriptor {
            backends: wgpu_types::Backends::NOOP,
            backend_options: wgpu_types::BackendOptions {
                noop: wgpu_types::NoopBackendOptions::enabled(),
                ..Default::default()
            },
            ..wgpu_types::InstanceDescriptor::new_without_display_handle()
        },
        None,
    ));
    let adapter = instance
        .request_adapter(
            &wgpu_types::RequestAdapterOptions::default(),
            wgpu_types::Backends::NOOP,
            None,
        )
        .unwrap();
    let (device, queue) = instance
        .adapter_request_device(
            adapter,
            &wgpu_types::DeviceDescriptor::default(),
            None,
            None,
        )
        .unwrap();
    Noop {
        instance,
        adapter,
        device,
        queue,
    }
}

fn hub(instance: &Global) -> wgpu_core::hub::HubReport {
    instance.generate_report().hub
}

#[test]
fn unhandled_request_device_errors_reject_instead_of_trapping() {
    use wgpu_core::{device::DeviceError, instance::RequestDeviceError};

    for err in [
        RequestDeviceError::Device(DeviceError::Lost),
        RequestDeviceError::Device(DeviceError::OutOfMemory),
        RequestDeviceError::ExperimentalFeaturesNotEnabled(wgpu_types::Features::empty()),
    ] {
        let message = err.to_string();
        let mapped = request_device_error(err);
        assert!(
            matches!(mapped.kind, webgpu::RequestDeviceErrorKind::OperationError),
            "{mapped:?}"
        );
        assert_eq!(mapped.message, message);
    }
    let mapped = request_device_error(RequestDeviceError::UnsupportedFeature(
        wgpu_types::Features::SHADER_F64,
    ));
    assert!(matches!(
        mapped.kind,
        webgpu::RequestDeviceErrorKind::TypeError
    ));
}

#[test]
fn borrowed_ids_are_not_released_on_drop() {
    let g = noop();
    let (buffer, err) = g.instance.device_create_buffer(
        g.device,
        &wgpu_types::BufferDescriptor {
            label: None,
            size: 16,
            usage: wgpu_types::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        },
        None,
    );
    assert!(err.is_none(), "{err:?}");

    let borrowed = Owned::borrowed(&g.instance, buffer);
    assert!(!borrowed.is_owned());
    drop(borrowed);
    assert_eq!(hub(&g.instance).buffers.num_allocated, 1);

    // Lending the host device/queue/adapter and dropping every handle keeps them alive.
    let host = HostGpu::new(&g.instance, g.adapter, g.device, g.queue);
    let mut table = ResourceTable::new();
    let device = table.push(host.device()).unwrap();
    let queue = table.push(host.queue()).unwrap();
    table.delete(device).unwrap();
    table.delete(queue).unwrap();
    drop(host);
    let report = hub(&g.instance);
    assert_eq!(report.devices.num_allocated, 1);
    assert_eq!(report.queues.num_allocated, 1);
    assert_eq!(report.adapters.num_allocated, 1);

    let owned = Owned::new(&g.instance, buffer);
    assert!(owned.is_owned());
    drop(owned);
    assert_eq!(hub(&g.instance).buffers.num_allocated, 0);
}

#[test]
fn destroying_the_host_device_is_a_noop() {
    let g = noop();
    let host = HostGpu::new(&g.instance, g.adapter, g.device, g.queue);
    let mut table = ResourceTable::new();
    let device = table.push(host.device()).unwrap();
    let options = Default::default();
    let mut ctx = WasiWebGpuCtx {
        instance: &g.instance,
        poll_notifier: &|_: crate::PollDevicesRequest| {},
        table: &mut table,
        options: &options,
        swapchain: &SwapchainTracker::new(),
    };
    let borrow = || Resource::<Device>::new_borrow(device.rep());

    webgpu::HostGpuDevice::destroy(&mut ctx, borrow()).unwrap();
    g.instance.poll_all_devices(false).unwrap();
    let lost = ctx.table.get(&borrow()).unwrap().lost.clone();
    assert!(
        lost.wait().now_or_never().is_none(),
        "the host device was lost"
    );

    // The device still works.
    let buffer = webgpu::HostGpuDevice::create_buffer(
        &mut ctx,
        borrow(),
        webgpu::GpuBufferDescriptor {
            size: 16,
            usage: webgpu::GpuBufferUsage::COPY_DST,
            mapped_at_creation: None,
            label: None,
        },
    )
    .unwrap();
    let id = **host::buffer_info(ctx.table, &buffer).unwrap().id;
    let queue_id = **host.queue().queue;
    g.instance
        .queue_write_buffer(queue_id, id, 0, &[1, 2, 3, 4])
        .unwrap();
}

/// A guest that leaks a pass, an unfinished encoder, and an unsubmitted command buffer on the
/// swapchain view has them released by `end_frame`; later calls on its handles error instead
/// of panicking, and a well-behaved frame leaks nothing.
#[test]
fn swapchain_tracker_releases_leaked_objects() {
    let g = noop();
    let host = HostGpu::new(&g.instance, g.adapter, g.device, g.queue);
    let (texture, err) = g.instance.device_create_texture(
        g.device,
        &wgpu_types::TextureDescriptor {
            label: None,
            size: wgpu_types::Extent3d {
                width: 4,
                height: 4,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu_types::TextureDimension::D2,
            format: wgpu_types::TextureFormat::Bgra8Unorm,
            usage: wgpu_types::TextureUsages::RENDER_ATTACHMENT,
            view_formats: vec![],
        },
        None,
    );
    assert!(err.is_none(), "{err:?}");
    let (view, err) = g.instance.texture_create_view(
        texture,
        &wgpu_core::resource::TextureViewDescriptor::default(),
        None,
    );
    assert!(err.is_none(), "{err:?}");

    let tracker = SwapchainTracker::new();
    let mut table = ResourceTable::new();
    let device = table.push(host.device()).unwrap();
    let queue = table.push(host.queue()).unwrap();
    let options = Default::default();

    for frame in 0..2 {
        let leak = frame == 0;
        assert_eq!(tracker.begin_frame(view), SwapchainLeaks::default());
        let lent = host::push_borrowed_texture_view(&mut table, &g.instance, view).unwrap();
        let lent_rep = lent.rep();
        let mut ctx = WasiWebGpuCtx {
            instance: &g.instance,
            poll_notifier: &|_: crate::PollDevicesRequest| {},
            table: &mut table,
            options: &options,
            swapchain: &tracker,
        };
        let pass_on = |ctx: &mut WasiWebGpuCtx, encoder: &Resource<CommandEncoder>| {
            webgpu::HostGpuCommandEncoder::begin_render_pass(
                ctx,
                Resource::new_borrow(encoder.rep()),
                webgpu::GpuRenderPassDescriptor {
                    color_attachments: vec![Some(webgpu::GpuRenderPassColorAttachment {
                        view: Resource::new_borrow(lent_rep),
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
            )
            .unwrap()
        };
        let new_encoder = |ctx: &mut WasiWebGpuCtx| {
            webgpu::HostGpuDevice::create_command_encoder(
                ctx,
                Resource::new_borrow(device.rep()),
                None,
            )
            .unwrap()
        };
        let finish = |ctx: &mut WasiWebGpuCtx, encoder: &Resource<CommandEncoder>| {
            webgpu::HostGpuCommandEncoder::finish(ctx, Resource::new_borrow(encoder.rep()), None)
        };

        // Well-behaved: pass ended, encoder finished, command buffer submitted.
        let good_encoder = new_encoder(&mut ctx);
        let good_pass = pass_on(&mut ctx, &good_encoder);
        webgpu::HostGpuRenderPassEncoder::end(&mut ctx, Resource::new_borrow(good_pass.rep()))
            .unwrap();
        let good_cb = finish(&mut ctx, &good_encoder).unwrap();
        webgpu::HostGpuQueue::submit(
            &mut ctx,
            Resource::new_borrow(queue.rep()),
            vec![Resource::new_borrow(good_cb.rep())],
        )
        .unwrap();

        let mut leaked = None;
        if leak {
            // Leaked pass (and so its unfinished encoder).
            let open_encoder = new_encoder(&mut ctx);
            let open_pass = pass_on(&mut ctx, &open_encoder);
            // Unsubmitted command buffer.
            let idle_encoder = new_encoder(&mut ctx);
            let idle_pass = pass_on(&mut ctx, &idle_encoder);
            webgpu::HostGpuRenderPassEncoder::end(&mut ctx, Resource::new_borrow(idle_pass.rep()))
                .unwrap();
            let idle_cb = finish(&mut ctx, &idle_encoder).unwrap();
            leaked = Some((open_encoder, open_pass, idle_encoder, idle_pass, idle_cb));
        }

        let leaks = tracker.end_frame();
        ctx.table.delete(lent).unwrap();
        // The host still owns the view: dropping the guest's handle did not release it.
        assert_eq!(hub(&g.instance).texture_views.num_allocated, 1);

        if let Some((open_encoder, open_pass, idle_encoder, idle_pass, idle_cb)) = leaked {
            assert_eq!(
                leaks,
                SwapchainLeaks {
                    passes: 1,
                    encoders: 1,
                    command_buffers: 1,
                }
            );
            // Later guest calls error (trap) instead of reaching wgpu-core with a released id.
            let err = webgpu::HostGpuRenderPassEncoder::draw(
                &mut ctx,
                Resource::new_borrow(open_pass.rep()),
                3,
                None,
                None,
                None,
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "the encoder has already ended");
            let err = webgpu::HostGpuRenderPassEncoder::end(
                &mut ctx,
                Resource::new_borrow(open_pass.rep()),
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "the encoder has already ended");
            let err = finish(&mut ctx, &open_encoder).unwrap_err();
            assert!(err.to_string().contains("revoked"), "{err}");
            let err = webgpu::HostGpuCommandEncoder::begin_compute_pass(
                &mut ctx,
                Resource::new_borrow(open_encoder.rep()),
                None,
            )
            .unwrap_err();
            assert!(err.to_string().contains("revoked"), "{err}");
            let err = webgpu::HostGpuQueue::submit(
                &mut ctx,
                Resource::new_borrow(queue.rep()),
                vec![Resource::new_borrow(idle_cb.rep())],
            )
            .unwrap_err();
            assert!(err.to_string().contains("revoked"), "{err}");

            // Dropping revoked handles still works.
            webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, open_pass).unwrap();
            webgpu::HostGpuCommandEncoder::drop(&mut ctx, open_encoder).unwrap();
            webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, idle_pass).unwrap();
            webgpu::HostGpuCommandEncoder::drop(&mut ctx, idle_encoder).unwrap();
            webgpu::HostGpuCommandBuffer::drop(&mut ctx, idle_cb).unwrap();
        } else {
            assert_eq!(leaks, SwapchainLeaks::default());
        }
        webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, good_pass).unwrap();
        webgpu::HostGpuCommandEncoder::drop(&mut ctx, good_encoder).unwrap();
        webgpu::HostGpuCommandBuffer::drop(&mut ctx, good_cb).unwrap();
        assert!(tracker.active_view().is_none());

        let report = hub(&g.instance);
        assert_eq!(report.command_encoders.num_allocated, 0, "frame {frame}");
        assert_eq!(report.command_buffers.num_allocated, 0, "frame {frame}");
    }

    // The host can drop the view and texture as `Gpu::frame` does.
    g.instance.texture_view_drop(view);
    g.instance.texture_drop(texture);
    g.instance.poll_all_devices(true).unwrap();
}

#[test]
fn swapchain_tracker_revokes_subsequent_compute_and_offscreen_passes_on_tracked_encoder() {
    let g = noop();
    let host = HostGpu::new(&g.instance, g.adapter, g.device, g.queue);
    let make_view = || {
        let (tex, err) = g.instance.device_create_texture(
            g.device,
            &wgpu_types::TextureDescriptor {
                label: None,
                size: wgpu_types::Extent3d {
                    width: 4,
                    height: 4,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu_types::TextureDimension::D2,
                format: wgpu_types::TextureFormat::Bgra8Unorm,
                usage: wgpu_types::TextureUsages::RENDER_ATTACHMENT,
                view_formats: vec![],
            },
            None,
        );
        assert!(err.is_none(), "{err:?}");
        let (v, err) = g.instance.texture_create_view(
            tex,
            &wgpu_core::resource::TextureViewDescriptor::default(),
            None,
        );
        assert!(err.is_none(), "{err:?}");
        (tex, v)
    };
    let (swap_tex, swap_view) = make_view();
    let (off_tex, off_view) = make_view();

    let tracker = SwapchainTracker::new();
    let mut table = ResourceTable::new();
    let device = table.push(host.device()).unwrap();
    let options = Default::default();

    assert_eq!(tracker.begin_frame(swap_view), SwapchainLeaks::default());
    let lent_swap = host::push_borrowed_texture_view(&mut table, &g.instance, swap_view).unwrap();
    let lent_off = host::push_borrowed_texture_view(&mut table, &g.instance, off_view).unwrap();
    let (swap_rep, off_rep) = (lent_swap.rep(), lent_off.rep());

    let mut ctx = WasiWebGpuCtx {
        instance: &g.instance,
        poll_notifier: &|_: crate::PollDevicesRequest| {},
        table: &mut table,
        options: &options,
        swapchain: &tracker,
    };

    let render_pass_on = |ctx: &mut WasiWebGpuCtx, enc: &Resource<CommandEncoder>, view_rep: u32| {
        webgpu::HostGpuCommandEncoder::begin_render_pass(
            ctx,
            Resource::new_borrow(enc.rep()),
            webgpu::GpuRenderPassDescriptor {
                color_attachments: vec![Some(webgpu::GpuRenderPassColorAttachment {
                    view: Resource::new_borrow(view_rep),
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
        )
        .unwrap()
    };

    // Path 1: swapchain render pass ended, then compute pass leaked on same encoder.
    let enc1 = webgpu::HostGpuDevice::create_command_encoder(
        &mut ctx,
        Resource::new_borrow(device.rep()),
        None,
    )
    .unwrap();
    let p1 = render_pass_on(&mut ctx, &enc1, swap_rep);
    webgpu::HostGpuRenderPassEncoder::end(&mut ctx, Resource::new_borrow(p1.rep())).unwrap();
    let leaked_compute = webgpu::HostGpuCommandEncoder::begin_compute_pass(
        &mut ctx,
        Resource::new_borrow(enc1.rep()),
        None,
    )
    .unwrap();

    // Path 2: swapchain render pass ended, then offscreen render pass leaked on same encoder.
    let enc2 = webgpu::HostGpuDevice::create_command_encoder(
        &mut ctx,
        Resource::new_borrow(device.rep()),
        None,
    )
    .unwrap();
    let p2 = render_pass_on(&mut ctx, &enc2, swap_rep);
    webgpu::HostGpuRenderPassEncoder::end(&mut ctx, Resource::new_borrow(p2.rep())).unwrap();
    let leaked_offscreen = render_pass_on(&mut ctx, &enc2, off_rep);

    let leaks = tracker.end_frame();
    assert_eq!(
        leaks,
        SwapchainLeaks {
            passes: 2,
            encoders: 2,
            command_buffers: 0,
        }
    );

    // Both leaked passes must now behave as ended (error, no panic).
    assert!(
        webgpu::HostGpuComputePassEncoder::end(
            &mut ctx,
            Resource::new_borrow(leaked_compute.rep())
        )
        .is_err()
    );
    assert!(
        webgpu::HostGpuRenderPassEncoder::end(
            &mut ctx,
            Resource::new_borrow(leaked_offscreen.rep())
        )
        .is_err()
    );

    webgpu::HostGpuComputePassEncoder::drop(&mut ctx, leaked_compute).unwrap();
    webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, p1).unwrap();
    webgpu::HostGpuCommandEncoder::drop(&mut ctx, enc1).unwrap();
    webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, leaked_offscreen).unwrap();
    webgpu::HostGpuRenderPassEncoder::drop(&mut ctx, p2).unwrap();
    webgpu::HostGpuCommandEncoder::drop(&mut ctx, enc2).unwrap();
    table.delete(lent_swap).unwrap();
    table.delete(lent_off).unwrap();
    assert_eq!(hub(&g.instance).command_encoders.num_allocated, 0);

    g.instance.texture_view_drop(swap_view);
    g.instance.texture_drop(swap_tex);
    g.instance.texture_view_drop(off_view);
    g.instance.texture_drop(off_tex);
    g.instance.poll_all_devices(true).unwrap();
}

#[test]
fn render_bundle_retains_dropped_resources_until_finish() {
    let g = noop();
    let host = HostGpu::new(&g.instance, g.adapter, g.device, g.queue);
    let mut table = ResourceTable::new();
    let device = table.push(host.device()).unwrap();
    let options = Default::default();
    let tracker = SwapchainTracker::new();
    let mut ctx = WasiWebGpuCtx {
        instance: &g.instance,
        poll_notifier: &|_: crate::PollDevicesRequest| {},
        table: &mut table,
        options: &options,
        swapchain: &tracker,
    };
    let dev = || Resource::new_borrow(device.rep());

    let bgl = webgpu::HostGpuDevice::create_bind_group_layout(
        &mut ctx,
        dev(),
        webgpu::GpuBindGroupLayoutDescriptor {
            entries: vec![],
            label: None,
        },
    )
    .unwrap();
    let bg = webgpu::HostGpuDevice::create_bind_group(
        &mut ctx,
        dev(),
        webgpu::GpuBindGroupDescriptor {
            layout: Resource::new_borrow(bgl.rep()),
            entries: vec![],
            label: None,
        },
    )
    .unwrap();
    let shader = webgpu::HostGpuDevice::create_shader_module(
        &mut ctx,
        dev(),
        webgpu::GpuShaderModuleDescriptor {
            code: "@vertex fn vs() -> @builtin(position) vec4<f32> { return vec4<f32>(0.0); } \
                   @fragment fn fs() -> @location(0) vec4<f32> { return vec4<f32>(1.0); }"
                .into(),
            label: None,
            compilation_hints: None,
        },
    )
    .unwrap();
    let constants = webgpu::HostRecordGpuPipelineConstantValue::new(&mut ctx).unwrap();
    let pipeline = webgpu::HostGpuDevice::create_render_pipeline(
        &mut ctx,
        dev(),
        webgpu::GpuRenderPipelineDescriptor {
            layout: webgpu::GpuLayoutMode::Auto,
            vertex: webgpu::GpuVertexState {
                module: Resource::new_borrow(shader.rep()),
                entry_point: Some("vs".into()),
                constants: Some(constants),
                buffers: None,
            },
            primitive: None,
            depth_stencil: None,
            multisample: None,
            fragment: Some(webgpu::GpuFragmentState {
                module: Resource::new_borrow(shader.rep()),
                entry_point: Some("fs".into()),
                constants: None,
                targets: vec![Some(webgpu::GpuColorTargetState {
                    format: webgpu::GpuTextureFormat::Bgra8unorm,
                    blend: None,
                    write_mask: None,
                })],
            }),
            label: None,
        },
    )
    .unwrap();
    let vbuf = webgpu::HostGpuDevice::create_buffer(
        &mut ctx,
        dev(),
        webgpu::GpuBufferDescriptor {
            size: 64,
            usage: webgpu::GpuBufferUsage::VERTEX | webgpu::GpuBufferUsage::INDEX,
            mapped_at_creation: None,
            label: None,
        },
    )
    .unwrap();

    let bundle_enc = webgpu::HostGpuDevice::create_render_bundle_encoder(
        &mut ctx,
        dev(),
        webgpu::GpuRenderBundleEncoderDescriptor {
            color_formats: vec![Some(webgpu::GpuTextureFormat::Bgra8unorm)],
            depth_stencil_format: None,
            sample_count: None,
            depth_read_only: None,
            stencil_read_only: None,
            label: None,
        },
    )
    .unwrap();
    let benc = || Resource::new_borrow(bundle_enc.rep());
    webgpu::HostGpuRenderBundleEncoder::set_pipeline(&mut ctx, benc(), Resource::new_borrow(pipeline.rep())).unwrap();
    webgpu::HostGpuRenderBundleEncoder::set_bind_group(&mut ctx, benc(), 0, Some(Resource::new_borrow(bg.rep())), None, None, None)
        .unwrap()
        .unwrap();
    webgpu::HostGpuRenderBundleEncoder::set_vertex_buffer(&mut ctx, benc(), 0, Some(Resource::new_borrow(vbuf.rep())), None, None).unwrap();
    webgpu::HostGpuRenderBundleEncoder::set_index_buffer(&mut ctx, benc(), Resource::new_borrow(vbuf.rep()), webgpu::GpuIndexFormat::Uint16, None, None).unwrap();
    webgpu::HostGpuRenderBundleEncoder::draw_indexed(&mut ctx, benc(), 3, None, None, None, None).unwrap();

    // Drop every recorded guest resource BEFORE finishing the bundle.
    webgpu::HostGpuBindGroup::drop(&mut ctx, bg).unwrap();
    webgpu::HostGpuRenderPipeline::drop(&mut ctx, pipeline).unwrap();
    webgpu::HostGpuBuffer::drop(&mut ctx, vbuf).unwrap();

    // Must finish cleanly without panicking in wgpu-core's hub lookup.
    let bundle = webgpu::HostGpuRenderBundleEncoder::finish(&mut ctx, benc(), None).unwrap();
    webgpu::HostGpuRenderBundle::drop(&mut ctx, bundle).unwrap();
    webgpu::HostGpuRenderBundleEncoder::drop(&mut ctx, bundle_enc).unwrap();
    webgpu::HostGpuShaderModule::drop(&mut ctx, shader).unwrap();
    webgpu::HostGpuBindGroupLayout::drop(&mut ctx, bgl).unwrap();
    webgpu::HostGpuDevice::drop(&mut ctx, device).unwrap();

    // Owned `constants` record was deleted by `create_render_pipeline` (D3): table must be empty.
    assert_eq!(table.len(), 0);
}
