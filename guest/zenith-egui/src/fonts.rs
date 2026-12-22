//! egui fonts from the host's system fonts (`system.load-system-font`).

use std::sync::Arc;

use zenith_sdk::system;

/// Loads the system `sans-serif` and `monospace` faces (weight 400, upright)
/// as egui's proportional and monospace families. Each family falls back to
/// the other face for missing glyphs (and when its own face is missing).
///
/// Returns the definitions and a status string such as
/// `sans-serif=412KiB, monospace=missing`.
pub fn load_system_fonts() -> (egui::FontDefinitions, String) {
    let mut fonts = egui::FontDefinitions::empty();
    let mut loaded = Vec::new();
    for (name, family) in [("system-sans", "sans-serif"), ("system-mono", "monospace")] {
        if let Some(blob) = system::load_system_font(family, 400, false) {
            let bytes = zenith_sdk::blob_to_vec(&blob, 1 << 20);
            loaded.push(format!("{family}={}KiB", bytes.len() / 1024));
            fonts.font_data.insert(name.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
        } else {
            loaded.push(format!("{family}=missing"));
        }
    }
    let has = |n: &str| fonts.font_data.contains_key(n);
    let order = |first: &str, second: &str| -> Vec<String> {
        [first, second].into_iter().filter(|n| has(n)).map(str::to_owned).collect()
    };
    let prop = order("system-sans", "system-mono");
    let mono = order("system-mono", "system-sans");
    fonts.families.insert(egui::FontFamily::Proportional, prop);
    fonts.families.insert(egui::FontFamily::Monospace, mono);
    (fonts, loaded.join(", "))
}
