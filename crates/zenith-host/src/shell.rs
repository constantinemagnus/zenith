//! `zenith:desktop/shell`: the `window` resource, winit -> `input-event`
//! translation, and the coalescing input queue.
//!
//! Coalescing: a `pointer-moved` or `resized` sample replaces the *immediately
//! preceding* sample of the same kind; anything discrete in between (keys,
//! buttons, scroll, IME, focus, ...) breaks the run, so ordering is preserved.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wasmtime::component::Resource;
use winit::event::{ElementState, Ime, MouseButton, MouseScrollDelta, WindowEvent};
use winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use winit::window::Window;

use crate::bindings::zenith::desktop::gpu_bridge::SurfaceConfig;
use crate::bindings::zenith::desktop::shell::{
    Host, HostWindow as HostWindowTrait, ImeEvent, InputEvent, KeyEvent, Modifiers, Sample,
};
use crate::state::HostState;

/// Guest-visible window handle (`shell.window`).
#[derive(Debug)]
pub struct HostWindow {
    pub id: u64,
}

pub struct ShellState {
    /// `None` in headless mode.
    pub window: Option<Arc<Window>>,
    pub surface: SurfaceConfig,
    pub title: String,
    pub ime_allowed: bool,
    /// Set by `window.request-redraw`; consumed by the host loop.
    pub redraw_requested: Arc<AtomicBool>,
}

impl ShellState {
    pub fn new(window: Option<Arc<Window>>, surface: SurfaceConfig) -> Self {
        Self {
            window,
            surface,
            title: String::new(),
            ime_allowed: false,
            redraw_requested: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl HostWindowTrait for HostState {
    fn id(&mut self, self_: Resource<HostWindow>) -> wasmtime::Result<u64> {
        Ok(self.table.get(&self_)?.id)
    }

    fn set_title(&mut self, _self_: Resource<HostWindow>, title: String) -> wasmtime::Result<()> {
        if let Some(w) = &self.shell.window {
            w.set_title(&title);
        }
        self.shell.title = title;
        Ok(())
    }

    fn set_ime_allowed(&mut self, _self_: Resource<HostWindow>, allowed: bool) -> wasmtime::Result<()> {
        if let Some(w) = &self.shell.window {
            w.set_ime_allowed(allowed);
            if allowed {
                w.set_ime_cursor_area(
                    winit::dpi::LogicalPosition::new(16.0, 16.0),
                    winit::dpi::LogicalSize::new(200.0, 24.0),
                );
            }
        }
        self.shell.ime_allowed = allowed;
        Ok(())
    }

    fn request_redraw(&mut self, _self_: Resource<HostWindow>) -> wasmtime::Result<()> {
        self.shell.redraw_requested.store(true, Ordering::Release);
        if let Some(w) = &self.shell.window {
            w.request_redraw();
        }
        Ok(())
    }

    fn surface_config(&mut self, _self_: Resource<HostWindow>) -> wasmtime::Result<SurfaceConfig> {
        Ok(self.shell.surface)
    }

    fn drop(&mut self, rep: Resource<HostWindow>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl Host for HostState {}

// ------------------------------------------------------------------ queue

#[derive(Default)]
pub struct InputQueue {
    samples: Vec<Sample>,
    pub coalesced: u64,
    pub pushed: u64,
}

impl InputQueue {
    pub fn push(&mut self, timestamp_ns: u64, event: InputEvent) {
        self.pushed += 1;
        if let Some(last) = self.samples.last_mut() {
            let same_kind = matches!(
                (&last.event, &event),
                (InputEvent::PointerMoved(_), InputEvent::PointerMoved(_))
                    | (InputEvent::Resized(_), InputEvent::Resized(_))
            );
            if same_kind {
                *last = Sample { timestamp_ns, event };
                self.coalesced += 1;
                return;
            }
        }
        self.samples.push(Sample { timestamp_ns, event });
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn take(&mut self) -> Vec<Sample> {
        std::mem::take(&mut self.samples)
    }
}

// ------------------------------------------------------------ translation

#[derive(Default)]
pub struct InputTranslator {
    mods: ModifiersState,
}

pub fn modifiers(m: ModifiersState) -> Modifiers {
    let mut out = Modifiers::empty();
    if m.shift_key() {
        out |= Modifiers::SHIFT;
    }
    if m.control_key() {
        out |= Modifiers::CTRL;
    }
    if m.alt_key() {
        out |= Modifiers::ALT;
    }
    if m.super_key() {
        out |= Modifiers::SUPER;
    }
    out
}

impl InputTranslator {
    /// Translate the subset of window events that become guest input.
    /// `Resized`, `Occluded`, and `RedrawRequested` are handled by the host loop.
    pub fn translate(&mut self, ev: &WindowEvent) -> Option<InputEvent> {
        Some(match ev {
            WindowEvent::ModifiersChanged(m) => {
                self.mods = m.state();
                return None;
            }
            WindowEvent::Focused(f) => InputEvent::Focused(*f),
            WindowEvent::CloseRequested => InputEvent::CloseRequested,
            WindowEvent::CursorMoved { position, .. } => {
                InputEvent::PointerMoved((position.x, position.y))
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let b: u8 = match button {
                    MouseButton::Left => 0,
                    MouseButton::Middle => 1,
                    MouseButton::Right => 2,
                    MouseButton::Back => 3,
                    MouseButton::Forward => 4,
                    MouseButton::Other(n) => (*n).min(255) as u8,
                };
                InputEvent::PointerButton((b, *state == ElementState::Pressed, modifiers(self.mods)))
            }
            WindowEvent::MouseWheel { delta, .. } => match delta {
                MouseScrollDelta::LineDelta(x, y) => InputEvent::Scroll((*x as f64, *y as f64, false)),
                MouseScrollDelta::PixelDelta(p) => InputEvent::Scroll((p.x, p.y, true)),
            },
            WindowEvent::KeyboardInput { event, .. } => {
                let physical_code = match event.physical_key {
                    PhysicalKey::Code(c) => hid_usage(c),
                    PhysicalKey::Unidentified(_) => 0,
                };
                InputEvent::Key(KeyEvent {
                    physical_code,
                    logical_text: event.text.as_ref().map(|t| t.to_string()),
                    pressed: event.state == ElementState::Pressed,
                    repeat: event.repeat,
                    mods: modifiers(self.mods),
                })
            }
            WindowEvent::Ime(ime) => InputEvent::Ime(match ime {
                Ime::Enabled => ImeEvent::Enabled,
                Ime::Preedit(text, cursor) => ImeEvent::Preedit((
                    text.clone(),
                    cursor.map(|(a, b)| (a as u32, b as u32)),
                )),
                Ime::Commit(text) => ImeEvent::Commit(text.clone()),
                Ime::Disabled => ImeEvent::Disabled,
            }),
            _ => return None,
        })
    }
}

/// `physical-code` = USB HID Keyboard/Keypad page (0x07) usage ID, which is
/// layout-independent and portable across OSes. Unmapped keys report 0.
pub fn hid_usage(code: KeyCode) -> u32 {
    use KeyCode::*;
    match code {
        KeyA => 0x04, KeyB => 0x05, KeyC => 0x06, KeyD => 0x07, KeyE => 0x08, KeyF => 0x09,
        KeyG => 0x0A, KeyH => 0x0B, KeyI => 0x0C, KeyJ => 0x0D, KeyK => 0x0E, KeyL => 0x0F,
        KeyM => 0x10, KeyN => 0x11, KeyO => 0x12, KeyP => 0x13, KeyQ => 0x14, KeyR => 0x15,
        KeyS => 0x16, KeyT => 0x17, KeyU => 0x18, KeyV => 0x19, KeyW => 0x1A, KeyX => 0x1B,
        KeyY => 0x1C, KeyZ => 0x1D,
        Digit1 => 0x1E, Digit2 => 0x1F, Digit3 => 0x20, Digit4 => 0x21, Digit5 => 0x22,
        Digit6 => 0x23, Digit7 => 0x24, Digit8 => 0x25, Digit9 => 0x26, Digit0 => 0x27,
        Enter => 0x28, Escape => 0x29, Backspace => 0x2A, Tab => 0x2B, Space => 0x2C,
        Minus => 0x2D, Equal => 0x2E, BracketLeft => 0x2F, BracketRight => 0x30,
        Backslash => 0x31, Semicolon => 0x33, Quote => 0x34, Backquote => 0x35, Comma => 0x36,
        Period => 0x37, Slash => 0x38, CapsLock => 0x39,
        F1 => 0x3A, F2 => 0x3B, F3 => 0x3C, F4 => 0x3D, F5 => 0x3E, F6 => 0x3F, F7 => 0x40,
        F8 => 0x41, F9 => 0x42, F10 => 0x43, F11 => 0x44, F12 => 0x45,
        PrintScreen => 0x46, ScrollLock => 0x47, Pause => 0x48, Insert => 0x49, Home => 0x4A,
        PageUp => 0x4B, Delete => 0x4C, End => 0x4D, PageDown => 0x4E,
        ArrowRight => 0x4F, ArrowLeft => 0x50, ArrowDown => 0x51, ArrowUp => 0x52,
        NumLock => 0x53, NumpadDivide => 0x54, NumpadMultiply => 0x55, NumpadSubtract => 0x56,
        NumpadAdd => 0x57, NumpadEnter => 0x58, Numpad1 => 0x59, Numpad2 => 0x5A,
        Numpad3 => 0x5B, Numpad4 => 0x5C, Numpad5 => 0x5D, Numpad6 => 0x5E, Numpad7 => 0x5F,
        Numpad8 => 0x60, Numpad9 => 0x61, Numpad0 => 0x62, NumpadDecimal => 0x63,
        IntlBackslash => 0x64, ContextMenu => 0x65,
        ControlLeft => 0xE0, ShiftLeft => 0xE1, AltLeft => 0xE2, SuperLeft => 0xE3,
        ControlRight => 0xE4, ShiftRight => 0xE5, AltRight => 0xE6, SuperRight => 0xE7,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_only_adjacent_same_kind() {
        let mut q = InputQueue::default();
        q.push(1, InputEvent::PointerMoved((1.0, 1.0)));
        q.push(2, InputEvent::PointerMoved((2.0, 2.0)));
        q.push(3, InputEvent::Focused(true));
        q.push(4, InputEvent::PointerMoved((3.0, 3.0)));
        q.push(5, InputEvent::PointerMoved((4.0, 4.0)));
        let s = q.take();
        assert_eq!(s.len(), 3);
        assert!(matches!(s[0].event, InputEvent::PointerMoved((x, _)) if x == 2.0));
        assert!(matches!(s[2].event, InputEvent::PointerMoved((x, _)) if x == 4.0));
        assert_eq!(q.coalesced, 2);
    }
}
