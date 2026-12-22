//! `egui 0.38` + `egui-wgpu` glue for zenith guests (`wasm32-wasip3`), over
//! `zenith-wgpu` (no naga, no wgpu-core in the guest).
//!
//! [`EguiShell`] owns the `egui::Context` and the `egui_wgpu::Renderer` and
//! turns `zenith:desktop/shell` input into egui input:
//!
//! ```ignore
//! // ZenithApp::init
//! let (device, queue) = zenith_wgpu::host_device_and_queue();
//! let egui = EguiShell::new(win, &device, &queue);
//!
//! // ZenithApp::update: feed every event; `true` means egui wants a redraw.
//! for s in &events { needs_redraw |= self.egui.on_event(&s.event); }
//!
//! // ZenithApp::draw
//! if generation != self.egui.surface_config().generation {
//!     self.egui.set_surface_config(win.surface_config());
//! }
//! let frame = EguiShell::run_pass_with(self, win, |a| &mut a.egui, Self::ui);
//! self.egui.render(frame, target, |encoder, view| { /* the app's own passes */ });
//! ```
//!
//! What it takes care of:
//! - system fonts (`sans-serif` + `monospace`, each the other's fallback);
//! - no caret blink, so an idle app is not woken by timed repaints;
//! - surface size / scale factor / swapchain format (the renderer is rebuilt
//!   when the format changes), physical → logical pointer and scroll units;
//! - keys (USB HID usage → `egui::Key`), text (control characters and Ctrl
//!   shortcuts filtered out), IME preedit (UTF-8 byte → char cursors) / commit;
//! - `window.set-ime-allowed` whenever egui's need for IME changes;
//! - texture uploads before the egui pass, frees after the frame's submit.

mod fonts;
mod input;

use std::time::{Duration, Instant};

pub use egui;
pub use egui_wgpu;
pub use fonts::load_system_fonts;
pub use input::{egui_modifiers, hid, hid_to_key};

use egui::{Pos2, Rect, ViewportId, vec2};
use zenith_sdk::gpu_bridge::SurfaceConfig;
use zenith_sdk::{GpuTextureView, ImeEvent, InputEvent, KeyEvent, Window};

/// egui repaint requests sooner than this keep [`EguiShell::wants_repaint`] set.
const REPAINT_SOON: Duration = Duration::from_millis(100);

/// egui state for one zenith window: context, renderer, and the input queued
/// for the next pass.
pub struct EguiShell {
    ctx: egui::Context,
    device: wgpu::Device,
    queue: wgpu::Queue,
    renderer: egui_wgpu::Renderer,
    max_texture_side: usize,
    config: SurfaceConfig,
    format: wgpu::TextureFormat,
    start: Instant,
    events: Vec<egui::Event>,
    pointer: Pos2,
    mods: egui::Modifiers,
    focused: bool,
    ime_preedit: bool,
    ime_allowed: bool,
    repaint: bool,
    font_status: String,
}

/// One egui pass, tessellated and with its texture uploads applied, ready for
/// [`EguiShell::render`]. Render every frame you run: the textures egui
/// released in this pass are freed only by `render`.
#[must_use = "pass the frame to EguiShell::render"]
pub struct EguiFrame {
    primitives: Vec<egui::ClippedPrimitive>,
    screen: egui_wgpu::ScreenDescriptor,
    textures_free: Vec<egui::TextureId>,
}

fn new_renderer(device: &wgpu::Device, format: wgpu::TextureFormat) -> egui_wgpu::Renderer {
    egui_wgpu::Renderer::new(device, format, egui_wgpu::RendererOptions::default())
}

impl EguiShell {
    /// Context with system fonts and no caret blink, and a renderer for the
    /// window's current swapchain format. `device` / `queue` are typically
    /// [`zenith_wgpu::host_device_and_queue`].
    pub fn new(win: &Window, device: &wgpu::Device, queue: &wgpu::Queue) -> Self {
        let config = win.surface_config();
        let format = zenith_wgpu::wit_format_to_wgpu(config.format);
        let ctx = egui::Context::default();
        let (fonts, font_status) = load_system_fonts();
        ctx.set_fonts(fonts);
        // A blinking caret would schedule timed repaints while the app is idle.
        ctx.all_styles_mut(|s| s.visuals.text_cursor.blink = false);
        Self {
            ctx,
            device: device.clone(),
            queue: queue.clone(),
            renderer: new_renderer(device, format),
            max_texture_side: device.limits().max_texture_dimension_2d as usize,
            config,
            format,
            start: Instant::now(),
            events: Vec::new(),
            pointer: Pos2::ZERO,
            mods: egui::Modifiers::NONE,
            focused: true,
            ime_preedit: false,
            ime_allowed: false,
            repaint: true,
            font_status,
        }
    }

    // ------------------------------------------------------------ accessors

    pub fn ctx(&self) -> &egui::Context {
        &self.ctx
    }

    /// The surface the next frame renders into (from the latest `resized`
    /// event or [`Self::set_surface_config`]).
    pub fn surface_config(&self) -> &SurfaceConfig {
        &self.config
    }

    /// The swapchain format of [`Self::surface_config`].
    pub fn format(&self) -> wgpu::TextureFormat {
        self.format
    }

    /// Physical pixels per egui point (the surface scale factor, at least 0.25).
    pub fn pixels_per_point(&self) -> f32 {
        (self.config.scale_factor as f32).max(0.25)
    }

    /// Last pointer position, in egui points.
    pub fn pointer_pos(&self) -> Pos2 {
        self.pointer
    }

    pub fn modifiers(&self) -> egui::Modifiers {
        self.mods
    }

    pub fn focused(&self) -> bool {
        self.focused
    }

    /// An IME composition is in progress (keys belong to the IME).
    pub fn ime_preedit(&self) -> bool {
        self.ime_preedit
    }

    /// A widget had keyboard focus in the last pass.
    pub fn wants_keyboard_input(&self) -> bool {
        self.ctx.egui_wants_keyboard_input()
    }

    /// The pointer was over an egui area in the last pass.
    pub fn is_pointer_over_egui(&self) -> bool {
        self.ctx.is_pointer_over_egui()
    }

    /// The last pass asked for another frame soon (an animation is running).
    pub fn wants_repaint(&self) -> bool {
        self.repaint
    }

    /// Which system fonts loaded, e.g. `sans-serif=412KiB, monospace=missing`.
    pub fn font_status(&self) -> &str {
        &self.font_status
    }

    // ---------------------------------------------------------------- input

    /// Adopt a new surface configuration (e.g. `window.surface-config()` when
    /// `draw`'s generation is newer than [`Self::surface_config`]); rebuilds
    /// the renderer if the swapchain format changed.
    pub fn set_surface_config(&mut self, config: SurfaceConfig) {
        let format = zenith_wgpu::wit_format_to_wgpu(config.format);
        if format != self.format {
            self.format = format;
            self.renderer = new_renderer(&self.device, format);
        }
        self.config = config;
    }

    /// Feed one shell event. Returns `true` when it changed egui's input (an
    /// egui event was queued, or the surface changed): the app should redraw.
    /// Events egui does not consume (`close-requested`, completions) return `false`.
    pub fn on_event(&mut self, event: &InputEvent) -> bool {
        match event {
            InputEvent::Resized(config) => {
                self.set_surface_config(*config);
                true
            }
            InputEvent::Focused(f) => {
                self.focused = *f;
                self.push(egui::Event::WindowFocused(*f))
            }
            &InputEvent::PointerMoved((x, y)) => {
                let ppp = self.pixels_per_point();
                self.pointer = Pos2::new(x as f32 / ppp, y as f32 / ppp);
                self.push(egui::Event::PointerMoved(self.pointer))
            }
            &InputEvent::PointerButton((button, pressed, mods)) => {
                self.mods = egui_modifiers(mods);
                let Some(button) = input::pointer_button(button) else {
                    return false;
                };
                self.push(egui::Event::PointerButton { pos: self.pointer, button, pressed, modifiers: self.mods })
            }
            &InputEvent::Scroll((dx, dy, pixels)) => {
                let (unit, delta, source) = if pixels {
                    let ppp = self.pixels_per_point();
                    let d = vec2(dx as f32 / ppp, dy as f32 / ppp);
                    (egui::MouseWheelUnit::Point, d, egui::MouseWheelSource::Unknown)
                } else {
                    let d = vec2(dx as f32, dy as f32);
                    (egui::MouseWheelUnit::Line, d, egui::MouseWheelSource::Wheel)
                };
                self.push(egui::Event::MouseWheel {
                    unit,
                    delta,
                    phase: egui::TouchPhase::Move,
                    source,
                    modifiers: self.mods,
                })
            }
            InputEvent::Key(k) => self.on_key(k),
            InputEvent::Ime(ime) => self.on_ime(ime),
            _ => false,
        }
    }

    fn push(&mut self, event: egui::Event) -> bool {
        self.events.push(event);
        true
    }

    fn on_key(&mut self, k: &KeyEvent) -> bool {
        self.mods = egui_modifiers(k.mods);
        let mut queued = false;
        if let Some(key) = hid_to_key(k.physical_code) {
            queued = self.push(egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: k.pressed,
                repeat: k.repeat,
                modifiers: self.mods,
            });
        }
        let command = self.mods.command;
        if let Some(text) = k.logical_text.as_ref().filter(|t| {
            k.pressed && !command && !t.is_empty() && !t.chars().any(char::is_control)
        }) {
            queued = self.push(egui::Event::Text(text.clone()));
        }
        queued
    }

    fn on_ime(&mut self, ime: &ImeEvent) -> bool {
        match ime {
            ImeEvent::Enabled => false,
            ImeEvent::Preedit((text, cursor)) => {
                self.ime_preedit = !text.is_empty();
                let active_range_chars =
                    cursor.map(|(a, b)| input::char_index(text, a)..input::char_index(text, b));
                self.push(egui::Event::Ime(egui::ImeEvent::Preedit { text: text.clone(), active_range_chars }))
            }
            ImeEvent::Commit(text) => {
                self.ime_preedit = false;
                self.push(egui::Event::Ime(egui::ImeEvent::Commit(text.clone())))
            }
            // Clear a composition the IME abandoned so egui drops the preedit text.
            ImeEvent::Disabled if self.ime_preedit => {
                self.ime_preedit = false;
                self.push(egui::Event::Ime(egui::ImeEvent::Preedit { text: String::new(), active_range_chars: None }))
            }
            ImeEvent::Disabled => false,
        }
    }

    // -------------------------------------------------------------- passes

    /// Run one egui pass over the queued input with `ui`, then prepare it for
    /// [`Self::render`] (see [`Self::run_pass_with`] when `ui` needs the app
    /// that owns this shell).
    pub fn run_pass(&mut self, win: &Window, mut ui: impl FnMut(&egui::Context)) -> EguiFrame {
        let ctx = self.ctx.clone();
        let raw = self.take_raw_input();
        let out = ctx.run_pass(raw, |c| ui(c));
        self.finish_pass(win, out)
    }

    /// [`Self::run_pass`] for a `ui` that takes the whole app owning the
    /// shell: `EguiShell::run_pass_with(self, win, |a| &mut a.egui, Self::ui)`.
    pub fn run_pass_with<A>(
        app: &mut A,
        win: &Window,
        shell: impl Fn(&mut A) -> &mut EguiShell,
        mut ui: impl FnMut(&mut A, &egui::Context),
    ) -> EguiFrame {
        let s = shell(app);
        let ctx = s.ctx.clone();
        let raw = s.take_raw_input();
        let out = ctx.run_pass(raw, |c| ui(app, c));
        shell(app).finish_pass(win, out)
    }

    fn size_in_pixels(&self) -> [u32; 2] {
        [self.config.width.max(1), self.config.height.max(1)]
    }

    fn take_raw_input(&mut self) -> egui::RawInput {
        let ppp = self.pixels_per_point();
        let [w, h] = self.size_in_pixels();
        let mut raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(w as f32 / ppp, h as f32 / ppp))),
            time: Some(self.start.elapsed().as_secs_f64()),
            focused: self.focused,
            max_texture_side: Some(self.max_texture_side),
            events: std::mem::take(&mut self.events),
            ..Default::default()
        };
        if let Some(vp) = raw.viewports.get_mut(&ViewportId::ROOT) {
            vp.native_pixels_per_point = Some(ppp);
            vp.focused = Some(self.focused);
        }
        raw
    }

    fn finish_pass(&mut self, win: &Window, mut out: egui::FullOutput) -> EguiFrame {
        self.repaint = out
            .viewport_output
            .get(&ViewportId::ROOT)
            .is_some_and(|v| v.repaint_delay < REPAINT_SOON);
        let want_ime = out.platform_output.ime.is_some();
        if want_ime != self.ime_allowed {
            self.ime_allowed = want_ime;
            win.set_ime_allowed(want_ime);
        }
        let primitives = self.ctx.tessellate(out.shapes, out.pixels_per_point);
        // Drain the delta (it debug-asserts on drop that every change was handled).
        for (id, deltas) in std::mem::take(&mut out.textures_delta.set) {
            for delta in &deltas {
                self.renderer.update_texture(&self.device, &self.queue, id, delta);
            }
        }
        let textures_free = std::mem::take(&mut out.textures_delta.free).into_iter().collect();
        EguiFrame {
            primitives,
            screen: egui_wgpu::ScreenDescriptor {
                size_in_pixels: self.size_in_pixels(),
                pixels_per_point: out.pixels_per_point,
            },
            textures_free,
        }
    }

    /// Record and submit one frame into `draw`'s borrowed swapchain `target`:
    /// `scene` records the app's own passes into the frame's encoder first
    /// (the first one should clear the view), then the egui pass is drawn over
    /// them (`LoadOp::Load`) on the same view, everything goes to the queue in
    /// one submit, and the textures egui released are freed.
    pub fn render(
        &mut self,
        frame: EguiFrame,
        target: &GpuTextureView,
        scene: impl FnOnce(&mut wgpu::CommandEncoder, &wgpu::TextureView),
    ) {
        let EguiFrame { primitives, screen, textures_free } = frame;
        let Self { device, queue, renderer, config, .. } = self;
        zenith_wgpu::with_borrowed_surface_view(target, config, |view| {
            let mut enc =
                device.create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("zenith-egui-frame") });
            let user_cmds = renderer.update_buffers(device, queue, &mut enc, &primitives, &screen);
            scene(&mut enc, view);
            {
                let pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("egui"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations { load: wgpu::LoadOp::Load, store: wgpu::StoreOp::Store },
                    })],
                    ..Default::default()
                });
                renderer.render(&mut pass.forget_lifetime(), &primitives, &screen);
            }
            queue.submit(user_cmds.into_iter().chain([enc.finish()]));
        });
        for id in &textures_free {
            self.renderer.free_texture(id);
        }
    }
}
