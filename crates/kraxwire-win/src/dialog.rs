//! The native "Open" dialog for picking an executable (1.2.0 Settings → essentials
//! "Browse…"). `IFileOpenDialog` from ole32/shell32, both on the build-dist import allow-list.

use windows::core::{w, HSTRING};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, SIGDN_FILESYSPATH,
};

/// Show the dialog (modal to nothing; call it off the UI thread) and return the chosen
/// `.exe` path, or `None` when cancelled.
pub fn pick_exe(title: &str) -> Result<Option<String>, String> {
    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        let result = (|| -> Result<Option<String>, String> {
            let dlg: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("file dialog: {e}"))?;
            let filters = [
                COMDLG_FILTERSPEC {
                    pszName: w!("Programs (*.exe)"),
                    pszSpec: w!("*.exe"),
                },
                COMDLG_FILTERSPEC {
                    pszName: w!("All files (*.*)"),
                    pszSpec: w!("*.*"),
                },
            ];
            dlg.SetFileTypes(&filters).map_err(|e| e.to_string())?;
            dlg.SetTitle(&HSTRING::from(title))
                .map_err(|e| e.to_string())?;
            let opts = dlg.GetOptions().map_err(|e| e.to_string())?;
            dlg.SetOptions(opts | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM)
                .map_err(|e| e.to_string())?;
            if dlg.Show(None).is_err() {
                return Ok(None); // cancelled
            }
            let item = dlg.GetResult().map_err(|e| e.to_string())?;
            let p = item
                .GetDisplayName(SIGDN_FILESYSPATH)
                .map_err(|e| e.to_string())?;
            let path = p.to_string().map_err(|e| e.to_string());
            CoTaskMemFree(Some(p.0 as _));
            path.map(Some)
        })();
        if init.is_ok() {
            CoUninitialize();
        }
        result
    }
}
