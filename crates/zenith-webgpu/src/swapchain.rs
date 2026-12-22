//! ZENITH-PATCH: swapchain-view leak tracker.
//!
//! `zenith-host` lends the current swapchain `gpu-texture-view` to `app::draw` for exactly one
//! call. A guest may leave a render pass open, an encoder unfinished, or a command buffer
//! unsubmitted that still references that view. In wgpu-core those objects hold strong
//! references to the view (and through it the surface texture). The host must release them
//! before it revokes the view handle and before `Gpu::frame` drops the view and presents or
//! discards the surface texture.
//!
//! Lifecycle, driven by `zenith-host`'s runner:
//! 1. [`SwapchainTracker::begin_frame`] with the view id, before `app::draw`.
//! 2. `begin-render-pass` calls whose attachments reference that view are tracked (the pass
//!    and its encoder). `finish` moves a tracked encoder's command buffer into the tracker,
//!    and `submit` drops it from the tracker.
//! 3. [`SwapchainTracker::end_frame`] after `app::draw` returns *or traps*. It releases what is
//!    left, in this order: passes, then unfinished encoders, then unsubmitted command
//!    buffers. The guest keeps its handles: calls on them fail with an error (a trap), never
//!    a host panic, and dropping them still works.
//!
//! A well-behaved frame (pass ended, encoder finished, command buffer submitted) leaves
//! nothing to release.

use std::sync::Mutex;

use wgpu_core::id::{CommandBufferId, CommandEncoderId, TextureViewId};

use crate::{
    owned::Revocable,
    types::{ComputePassEncoder, RenderPassEncoder},
};

/// What [`SwapchainTracker::end_frame`] had to release.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapchainLeaks {
    pub passes: usize,
    pub encoders: usize,
    pub command_buffers: usize,
}

impl SwapchainLeaks {
    pub fn total(&self) -> usize {
        self.passes + self.encoders + self.command_buffers
    }
}

#[derive(Default)]
struct Frame {
    view: Option<TextureViewId>,
    passes: Vec<RenderPassEncoder>,
    compute_passes: Vec<ComputePassEncoder>,
    encoders: Vec<Revocable<CommandEncoderId>>,
    command_buffers: Vec<Revocable<CommandBufferId>>,
}

/// One per store. See the module docs.
#[derive(Default)]
pub struct SwapchainTracker(Mutex<Frame>);

impl SwapchainTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts tracking objects that reference `view`.
    /// Anything a previous frame left tracked (only if its `end_frame` was skipped) is
    /// released first.
    pub fn begin_frame(&self, view: TextureViewId) -> SwapchainLeaks {
        let stale = self.end_frame();
        self.0.lock().unwrap().view = Some(view);
        stale
    }

    /// The swapchain view lent to the current `app::draw`, if any.
    pub fn active_view(&self) -> Option<TextureViewId> {
        self.0.lock().unwrap().view
    }

    /// Stops tracking and releases every pass, unfinished encoder, and unsubmitted command
    /// buffer that still references the view, in that order. Call it whether `app::draw`
    /// returned or trapped, before revoking the view handle.
    pub fn end_frame(&self) -> SwapchainLeaks {
        // Take everything out first, so the releases run without the lock held.
        let frame = std::mem::take(&mut *self.0.lock().unwrap());
        let mut leaks = SwapchainLeaks::default();
        for pass in frame.passes {
            let taken = pass.lock().take();
            if taken.is_some() {
                leaks.passes += 1;
            }
            drop(taken);
        }
        for pass in frame.compute_passes {
            let taken = pass.lock().take();
            if taken.is_some() {
                leaks.passes += 1;
            }
            drop(taken);
        }
        for encoder in frame.encoders {
            if encoder.revoke() {
                leaks.encoders += 1;
            }
        }
        for command_buffer in frame.command_buffers {
            if command_buffer.revoke() {
                leaks.command_buffers += 1;
            }
        }
        leaks
    }

    /// Whether any of `views` is the active swapchain view.
    pub(crate) fn references(&self, mut views: impl Iterator<Item = TextureViewId>) -> bool {
        match self.active_view() {
            Some(active) => views.any(|v| v == active),
            None => false,
        }
    }

    /// Tracks a render pass if it directly references the active swapchain view OR runs on an
    /// encoder already tracked for that view (later passes on the same encoder retain its `Arc`).
    pub(crate) fn track_render_pass(
        &self,
        encoder: &Revocable<CommandEncoderId>,
        pass: &RenderPassEncoder,
        uses_swapchain: bool,
    ) {
        let mut frame = self.0.lock().unwrap();
        if frame.view.is_none() {
            return;
        }
        let encoder_tracked = frame.encoders.iter().any(|e| e.ptr_eq(encoder));
        if !uses_swapchain && !encoder_tracked {
            return;
        }
        frame.passes.push(pass.clone());
        if !encoder_tracked {
            frame.encoders.push(encoder.clone());
        }
    }

    /// Tracks a compute pass if its encoder is already tracked for the active swapchain view
    /// (wgpu-core's `ComputePass` retains `Arc<CommandEncoder>`, keeping earlier attachments alive).
    pub(crate) fn track_compute_pass_if_tracked(
        &self,
        encoder: &Revocable<CommandEncoderId>,
        pass: &ComputePassEncoder,
    ) {
        let mut frame = self.0.lock().unwrap();
        if frame.view.is_none() {
            return;
        }
        if frame.encoders.iter().any(|e| e.ptr_eq(encoder)) {
            frame.compute_passes.push(pass.clone());
        }
    }

    /// `encoder` was finished into `command_buffer`. If the encoder is tracked, the command
    /// buffer now carries its reference to the view.
    pub(crate) fn on_finish(
        &self,
        encoder: &Revocable<CommandEncoderId>,
        command_buffer: &Revocable<CommandBufferId>,
    ) {
        let mut frame = self.0.lock().unwrap();
        let before = frame.encoders.len();
        frame.encoders.retain(|e| !e.ptr_eq(encoder));
        if frame.encoders.len() != before {
            frame.command_buffers.push(command_buffer.clone());
        }
    }

    /// `command_buffers` were submitted, so they no longer need releasing.
    pub(crate) fn on_submit(&self, command_buffers: &[Revocable<CommandBufferId>]) {
        let mut frame = self.0.lock().unwrap();
        frame
            .command_buffers
            .retain(|tracked| !command_buffers.iter().any(|c| c.ptr_eq(tracked)));
    }
}
