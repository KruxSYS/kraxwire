//! Icons: per-executable app icons (extracted on Windows, cached as textures) and the
//! Kraxwire tray/window icon, generated from the SVG masters in `assets/brand/`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions};

enum Entry {
    /// The UI asked for it; the worker has not looked yet.
    Requested,
    /// Extracted, waiting to become a texture on the UI thread.
    Image(ColorImage),
    Texture(TextureHandle),
    /// No icon (not Windows, file missing, monochrome icon): use the letter chip.
    Missing,
}

fn cache() -> &'static Mutex<HashMap<String, Entry>> {
    static C: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Texture for an app key, or `None` (draw the letter chip). Requests extraction on first use.
pub fn texture(ctx: &egui::Context, key: &str) -> Option<TextureHandle> {
    if !kraxwire_core::rules::is_file_key(key) {
        return None;
    }
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    match c.get_mut(key) {
        None => {
            c.insert(key.to_string(), Entry::Requested);
            None
        }
        Some(Entry::Texture(t)) => Some(t.clone()),
        Some(e @ Entry::Image(_)) => {
            let Entry::Image(img) = std::mem::replace(e, Entry::Missing) else {
                unreachable!()
            };
            let t = ctx.load_texture(format!("icon:{key}"), img, TextureOptions::LINEAR);
            *e = Entry::Texture(t.clone());
            Some(t)
        }
        Some(_) => None,
    }
}

/// Worker side: extract up to `max` requested icons. Returns whether anything changed.
pub fn extract_requested(max: usize) -> bool {
    let todo: Vec<String> = {
        let c = cache().lock().unwrap_or_else(|e| e.into_inner());
        c.iter()
            .filter(|(_, e)| matches!(e, Entry::Requested))
            .map(|(k, _)| k.clone())
            .take(max)
            .collect()
    };
    if todo.is_empty() {
        return false;
    }
    for key in todo {
        let entry = match extract(&key) {
            Some(img) => Entry::Image(img),
            None => Entry::Missing,
        };
        cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, entry);
    }
    true
}

#[cfg(windows)]
fn extract(path: &str) -> Option<ColorImage> {
    let (w, h, rgba) = kraxwire_win::icon::exe_icon_rgba(path)?;
    Some(ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        &rgba,
    ))
}

#[cfg(not(windows))]
fn extract(_path: &str) -> Option<ColorImage> {
    None
}

/// What the tray icon shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayState {
    Normal,
    /// Unread important alerts (red LED).
    Unread,
    FirewallOff,
    BlockAll,
    /// "Pause recording" is on (orange pause bars).
    RecordingPaused,
}

/// Generated from `assets/brand/*.svg` by `scripts/brand/make-icons.sh` (raw RGBA).
const WINDOW_64: &[u8] = include_bytes!("../assets/brand/rgba/window-64.rgba");
// The tray icon bytes are only used by the Windows tray (tray.rs `mod imp`); the test below
// still exercises them everywhere, so the data stays compiled on every platform.
#[cfg_attr(not(windows), allow(dead_code))]
const TRAY_NORMAL: &[u8] = include_bytes!("../assets/brand/rgba/tray-normal-32.rgba");
#[cfg_attr(not(windows), allow(dead_code))]
const TRAY_UNREAD: &[u8] = include_bytes!("../assets/brand/rgba/tray-unread-32.rgba");
#[cfg_attr(not(windows), allow(dead_code))]
const TRAY_OFF: &[u8] = include_bytes!("../assets/brand/rgba/tray-off-32.rgba");
#[cfg_attr(not(windows), allow(dead_code))]
const TRAY_BLOCKALL: &[u8] = include_bytes!("../assets/brand/rgba/tray-blockall-32.rgba");
#[cfg_attr(not(windows), allow(dead_code))]
const TRAY_PAUSED: &[u8] = include_bytes!("../assets/brand/rgba/tray-paused-32.rgba");

/// Tray icon size in pixels. The pixel-aligned small mark rendered at 32 scales down to a sharp
/// 16 px at 100 % DPI.
#[cfg_attr(not(windows), allow(dead_code))]
pub const TRAY_SIZE: u32 = 32;

/// Tray icon for a state, RGBA [`TRAY_SIZE`]².
#[cfg_attr(not(windows), allow(dead_code))]
pub fn tray_icon_rgba(state: TrayState) -> Vec<u8> {
    match state {
        TrayState::Normal => TRAY_NORMAL,
        TrayState::Unread => TRAY_UNREAD,
        TrayState::FirewallOff => TRAY_OFF,
        TrayState::BlockAll => TRAY_BLOCKALL,
        TrayState::RecordingPaused => TRAY_PAUSED,
    }
    .to_vec()
}

/// Window icon (taskbar / title bar): the Kraxwire mark at 64 px.
pub fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: WINDOW_64.to_vec(),
        width: 64,
        height: 64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATES: [TrayState; 5] = [
        TrayState::Normal,
        TrayState::Unread,
        TrayState::FirewallOff,
        TrayState::BlockAll,
        TrayState::RecordingPaused,
    ];

    #[test]
    fn tray_icons_differ_per_state_and_are_opaque_tiles() {
        for s in STATES {
            let px = tray_icon_rgba(s);
            assert_eq!(px.len(), (TRAY_SIZE * TRAY_SIZE * 4) as usize, "{s:?}");
            let centre = ((16 * TRAY_SIZE + 16) * 4 + 3) as usize;
            assert_eq!(px[centre], 255, "{s:?}: centre opaque");
        }
        for (i, a) in STATES.iter().enumerate() {
            for b in &STATES[i + 1..] {
                assert_ne!(tray_icon_rgba(*a), tray_icon_rgba(*b), "{a:?} vs {b:?}");
            }
        }
        assert_eq!(window_icon().rgba.len(), 64 * 64 * 4);
    }

    /// The exe icon resource (`assets/kraxwire.ico`, written by scripts/brand/make_icons.py)
    /// has every size the shell asks for, and its 64 px frame is the window icon.
    #[test]
    fn exe_icon_file_matches_the_window_icon() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/kraxwire.ico");
        let ico = std::fs::read(path).expect("assets/kraxwire.ico");
        let u16_at = |o: usize| u16::from_le_bytes([ico[o], ico[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([ico[o], ico[o + 1], ico[o + 2], ico[o + 3]]);
        assert_eq!((u16_at(0), u16_at(2)), (0, 1), "icon header");
        let n = u16_at(4) as usize;
        let sizes: Vec<u32> = (0..n)
            .map(|i| match ico[6 + 16 * i] {
                0 => 256,
                d => d as u32,
            })
            .collect();
        assert_eq!(sizes, [16, 20, 24, 32, 40, 48, 64, 256]);
        let i64 = sizes.iter().position(|&s| s == 64).unwrap();
        let off = u32_at(6 + 16 * i64 + 12) as usize;
        // 40-byte BITMAPINFOHEADER, then bottom-up BGRA rows
        let dib = &ico[off + 40..];
        let want = window_icon().rgba;
        for y in 0..64usize {
            for x in 0..64usize {
                let s = ((63 - y) * 64 + x) * 4;
                let d = (y * 64 + x) * 4;
                assert_eq!(
                    [dib[s + 2], dib[s + 1], dib[s], dib[s + 3]],
                    want[d..d + 4],
                    "pixel {x},{y}: regenerate with scripts/brand/make-icons.sh"
                );
            }
        }
    }
}
