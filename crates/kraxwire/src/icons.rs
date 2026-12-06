//! Icons: per-executable app icons (extracted on Windows, cached as textures) and the
//! procedurally drawn Kraxwire tray/window icon in its four states.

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
    /// Unread important alerts (attention dot).
    Unread,
    FirewallOff,
    BlockAll,
}

/// Kraxwire icon: a rounded square with a traffic line, coloured by state, RGBA `size`².
pub fn app_icon_rgba(state: TrayState, size: u32) -> Vec<u8> {
    let s = size as f32;
    let (bg, line): ([u8; 3], [u8; 3]) = match state {
        TrayState::Normal | TrayState::Unread => ([0x1e, 0x22, 0x2b], [0x6a, 0xd6, 0x8c]),
        TrayState::FirewallOff => ([0x2c, 0x30, 0x38], [0x9a, 0xa0, 0xaa]),
        TrayState::BlockAll => ([0x5a, 0x16, 0x16], [0xff, 0x8a, 0x8a]),
    };
    // polyline of the traffic graph in unit coordinates
    let pts = [
        (0.16, 0.70),
        (0.36, 0.42),
        (0.52, 0.60),
        (0.70, 0.26),
        (0.86, 0.40),
    ];
    let seg_dist = |px: f32, py: f32| -> f32 {
        let mut best = f32::MAX;
        for w in pts.windows(2) {
            let (ax, ay) = (w[0].0 * s, w[0].1 * s);
            let (bx, by) = (w[1].0 * s, w[1].1 * s);
            let (dx, dy) = (bx - ax, by - ay);
            let t = (((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            let (cx, cy) = (ax + t * dx, ay + t * dy);
            best = best.min(((px - cx).powi(2) + (py - cy).powi(2)).sqrt());
        }
        best
    };
    let radius = s * 0.22;
    let thick = (s * 0.075).max(1.2);
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            // rounded-square coverage (1 px antialiasing)
            let qx = (px - s / 2.0).abs() - (s / 2.0 - radius);
            let qy = (py - s / 2.0).abs() - (s / 2.0 - radius);
            let outside =
                (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - radius;
            let a_bg = (0.5 - outside).clamp(0.0, 1.0);
            if a_bg <= 0.0 {
                continue;
            }
            let a_line = (thick / 2.0 + 0.5 - seg_dist(px, py)).clamp(0.0, 1.0);
            let mut c = [0f32; 3];
            for i in 0..3 {
                c[i] = bg[i] as f32 * (1.0 - a_line) + line[i] as f32 * a_line;
            }
            // attention dot (top right) for unread alerts
            if state == TrayState::Unread {
                let d = ((px - s * 0.78).powi(2) + (py - s * 0.22).powi(2)).sqrt();
                let a_dot = (s * 0.17 + 0.5 - d).clamp(0.0, 1.0);
                let dot = [0xf0, 0x5a, 0x5a];
                for i in 0..3 {
                    c[i] = c[i] * (1.0 - a_dot) + dot[i] as f32 * a_dot;
                }
            }
            let o = ((y * size + x) * 4) as usize;
            out[o] = c[0] as u8;
            out[o + 1] = c[1] as u8;
            out[o + 2] = c[2] as u8;
            out[o + 3] = (a_bg * 255.0) as u8;
        }
    }
    out
}

/// Sizes in the exe's icon resource (`assets/kraxwire.ico`): the shell picks per DPI and view.
#[cfg(test)]
const ICO_SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];

/// A Windows `.ico` with the Normal icon at each size, as 32-bit BMP (DIB) images.
/// `build.rs` embeds the committed file into kraxwire.exe; the test below keeps it current.
#[cfg(test)]
pub fn ico_bytes(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes
        .iter()
        .map(|&n| {
            let rgba = app_icon_rgba(TrayState::Normal, n);
            let mask_row = n.div_ceil(32) * 4;
            let mut d = Vec::new();
            // BITMAPINFOHEADER; the height counts the XOR image and the AND mask.
            for v in [40u32, n, 2 * n] {
                d.extend_from_slice(&v.to_le_bytes());
            }
            d.extend_from_slice(&1u16.to_le_bytes()); // planes
            d.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
            d.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
            d.extend_from_slice(&(n * n * 4 + mask_row * n).to_le_bytes());
            d.extend_from_slice(&[0u8; 16]); // resolution, palette counts
            for y in (0..n).rev() {
                for x in 0..n {
                    let o = ((y * n + x) * 4) as usize;
                    d.extend_from_slice(&[rgba[o + 2], rgba[o + 1], rgba[o], rgba[o + 3]]);
                }
            }
            for y in (0..n).rev() {
                let mut row = vec![0u8; mask_row as usize];
                for x in 0..n {
                    if rgba[((y * n + x) * 4 + 3) as usize] == 0 {
                        row[(x / 8) as usize] |= 0x80 >> (x % 8);
                    }
                }
                d.extend_from_slice(&row);
            }
            d
        })
        .collect();
    let mut out = Vec::new();
    for v in [0u16, 1, sizes.len() as u16] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (&n, img) in sizes.iter().zip(&images) {
        let dim = if n >= 256 { 0 } else { n as u8 };
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(img.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend_from_slice(&img);
    }
    out
}

/// Window icon (taskbar / title bar).
pub fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: app_icon_rgba(TrayState::Normal, 64),
        width: 64,
        height: 64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icons_differ_per_state_and_have_transparent_corners() {
        let n = app_icon_rgba(TrayState::Normal, 32);
        assert_eq!(n.len(), 32 * 32 * 4);
        assert_eq!(n[3], 0, "corner pixel transparent");
        let centre = ((16 * 32 + 16) * 4 + 3) as usize;
        assert_eq!(n[centre], 255, "centre opaque");
        let states = [
            TrayState::Normal,
            TrayState::Unread,
            TrayState::FirewallOff,
            TrayState::BlockAll,
        ];
        for (i, a) in states.iter().enumerate() {
            for b in &states[i + 1..] {
                assert_ne!(
                    app_icon_rgba(*a, 32),
                    app_icon_rgba(*b, 32),
                    "{a:?} vs {b:?}"
                );
            }
        }
    }

    /// The exe icon resource must be the same drawing as the window and tray icons.
    /// Regenerate with `KRAXWIRE_WRITE_ICO=1 cargo test -p kraxwire exe_icon`.
    #[test]
    fn exe_icon_file_matches_the_drawn_icon() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/kraxwire.ico");
        let want = ico_bytes(&ICO_SIZES);
        if std::env::var_os("KRAXWIRE_WRITE_ICO").is_some() {
            std::fs::write(path, &want).unwrap();
        }
        let have = std::fs::read(path).expect("assets/kraxwire.ico (see the doc comment)");
        assert!(have == want, "assets/kraxwire.ico is stale; regenerate it");
        // header: reserved 0, type 1 (icon), one entry per size; the 256 px entry says 0
        assert_eq!(&have[..6], &[0, 0, 1, 0, ICO_SIZES.len() as u8, 0]);
        assert_eq!(have[6 + 16 * 7], 0);
    }
}
