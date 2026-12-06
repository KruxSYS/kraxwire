//! Desktop geometry for the GUI's first window size.

use windows::Win32::Foundation::RECT;
use windows::Win32::UI::WindowsAndMessaging::{
    SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
};

/// The primary monitor's work area (the screen minus the taskbar): `(left, top, width, height)`.
///
/// Call it before the GUI makes the process DPI aware: a DPI-unaware process gets the work
/// area in 96-DPI logical pixels, which is what egui's points are at the default scale.
pub fn work_area() -> Option<[f32; 4]> {
    let mut r = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT to the pointer, which points at `r`.
    unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut r as *mut RECT as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .ok()?;
    let (w, h) = ((r.right - r.left) as f32, (r.bottom - r.top) as f32);
    (w > 0.0 && h > 0.0).then_some([r.left as f32, r.top as f32, w, h])
}
