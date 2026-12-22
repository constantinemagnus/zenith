//! `zenith:desktop/shell` input → egui input translation tables.

use zenith_sdk::Modifiers;

/// USB HID Keyboard/Keypad usage IDs (zenith `key-event.physical-code`) apps
/// commonly match on directly.
pub mod hid {
    pub const Q: u32 = 0x14;
    pub const ESC: u32 = 0x29;
}

/// zenith modifier flags → egui modifiers (`command` = Ctrl: zenith targets
/// Linux / Windows key conventions).
pub fn egui_modifiers(m: Modifiers) -> egui::Modifiers {
    let ctrl = m.contains(Modifiers::CTRL);
    egui::Modifiers {
        alt: m.contains(Modifiers::ALT),
        ctrl,
        shift: m.contains(Modifiers::SHIFT),
        mac_cmd: false,
        command: ctrl,
    }
}

/// USB HID Keyboard/Keypad usage ID (zenith `physical-code`) → egui key.
pub fn hid_to_key(code: u32) -> Option<egui::Key> {
    use egui::Key as K;
    const LETTERS: [K; 26] = [
        K::A, K::B, K::C, K::D, K::E, K::F, K::G, K::H, K::I, K::J, K::K, K::L, K::M, K::N,
        K::O, K::P, K::Q, K::R, K::S, K::T, K::U, K::V, K::W, K::X, K::Y, K::Z,
    ];
    const DIGITS: [K; 10] =
        [K::Num1, K::Num2, K::Num3, K::Num4, K::Num5, K::Num6, K::Num7, K::Num8, K::Num9, K::Num0];
    const FKEYS: [K; 12] =
        [K::F1, K::F2, K::F3, K::F4, K::F5, K::F6, K::F7, K::F8, K::F9, K::F10, K::F11, K::F12];
    Some(match code {
        0x04..=0x1D => LETTERS[(code - 0x04) as usize],
        0x1E..=0x27 => DIGITS[(code - 0x1E) as usize],
        0x59..=0x62 => DIGITS[(code - 0x59) as usize], // keypad 1..9, 0
        0x3A..=0x45 => FKEYS[(code - 0x3A) as usize],
        0x28 | 0x58 => K::Enter,
        0x29 => K::Escape,
        0x2A => K::Backspace,
        0x2B => K::Tab,
        0x2C => K::Space,
        0x2D | 0x56 => K::Minus,
        0x2E => K::Equals,
        0x2F => K::OpenBracket,
        0x30 => K::CloseBracket,
        0x31 => K::Backslash,
        0x33 => K::Semicolon,
        0x34 => K::Quote,
        0x35 => K::Backtick,
        0x36 => K::Comma,
        0x37 | 0x63 => K::Period,
        0x38 | 0x54 => K::Slash,
        0x57 => K::Plus,
        0x49 => K::Insert,
        0x4A => K::Home,
        0x4B => K::PageUp,
        0x4C => K::Delete,
        0x4D => K::End,
        0x4E => K::PageDown,
        0x4F => K::ArrowRight,
        0x50 => K::ArrowLeft,
        0x51 => K::ArrowDown,
        0x52 => K::ArrowUp,
        _ => return None,
    })
}

/// zenith `pointer-button` index → egui button (`None` for unknown buttons).
pub(crate) fn pointer_button(button: u8) -> Option<egui::PointerButton> {
    Some(match button {
        0 => egui::PointerButton::Primary,
        1 => egui::PointerButton::Middle,
        2 => egui::PointerButton::Secondary,
        3 => egui::PointerButton::Extra1,
        4 => egui::PointerButton::Extra2,
        _ => return None,
    })
}

/// Byte offset → char offset (winit reports IME cursors in UTF-8 bytes, egui
/// wants chars). An offset past the end or inside a code point clamps to the
/// whole text.
pub(crate) fn char_index(text: &str, byte: u32) -> usize {
    text.get(..byte as usize).map_or_else(|| text.chars().count(), |s| s.chars().count())
}
