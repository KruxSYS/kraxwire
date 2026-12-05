//! Executable icons for the GUI (Ask popup, app lists): `ExtractIconExW` → RGBA.

use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
};
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

/// The first (large, usually 32×32) icon of an executable as `(width, height, RGBA)`.
pub fn exe_icon_rgba(path: &str) -> Option<(u32, u32, Vec<u8>)> {
    let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut large = HICON::default();
    let n = unsafe { ExtractIconExW(PCWSTR(w.as_ptr()), 0, Some(&mut large), None, 1) };
    if n == 0 || large.is_invalid() {
        return None;
    }
    let out = icon_rgba(large);
    unsafe {
        let _ = DestroyIcon(large);
    }
    out
}

fn icon_rgba(icon: HICON) -> Option<(u32, u32, Vec<u8>)> {
    unsafe {
        let mut info = ICONINFO::default();
        GetIconInfo(icon, &mut info).ok()?;
        let cleanup = |info: &ICONINFO| {
            if !info.hbmColor.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(info.hbmColor.0));
            }
            if !info.hbmMask.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(info.hbmMask.0));
            }
        };
        if info.hbmColor.is_invalid() {
            cleanup(&info);
            return None; // monochrome icon: the letter chip is a better fallback
        }
        let mut bm = BITMAP::default();
        let got = GetObjectW(
            HGDIOBJ(info.hbmColor.0),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bm as *mut BITMAP as *mut _),
        );
        let (wd, ht) = (bm.bmWidth, bm.bmHeight);
        if got == 0 || wd <= 0 || ht <= 0 || wd > 256 || ht > 256 {
            cleanup(&info);
            return None;
        }
        let mut bi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: wd,
                biHeight: -ht, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut buf = vec![0u8; (wd * ht * 4) as usize];
        let dc = CreateCompatibleDC(None);
        let lines = GetDIBits(
            dc,
            info.hbmColor,
            0,
            ht as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut bi,
            DIB_RGB_COLORS,
        );
        let _ = DeleteDC(dc);
        cleanup(&info);
        if lines == 0 {
            return None;
        }
        let has_alpha = buf.as_chunks::<4>().0.iter().any(|p| p[3] != 0);
        for p in buf.as_chunks_mut::<4>().0 {
            p.swap(0, 2); // BGRA → RGBA
            if !has_alpha {
                // Old icons without an alpha channel: opaque where there is colour.
                p[3] = if p[0] | p[1] | p[2] != 0 { 255 } else { 0 };
            }
        }
        Some((wd as u32, ht as u32, buf))
    }
}
