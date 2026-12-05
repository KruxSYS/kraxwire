//! PID → image path, process start time, file version, signer and SHA-256.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;

use kraxwire_core::model::{app_file_name, app_key, ResolvedProc};
use sha2::{Digest, Sha256};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, HWND};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Milliseconds between the Windows epoch (1601-01-01) and the Unix epoch.
const WINDOWS_EPOCH_OFFSET_S: i64 = 11_644_473_600;

fn filetime_to_unix(ft: FILETIME) -> i64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    (ticks / 10_000_000) as i64 - WINDOWS_EPOCH_OFFSET_S
}

/// Resolve a PID to its image path and creation time.
pub fn resolve_pid(pid: u32) -> Option<ResolvedProc> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        let path =
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let times = GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user);
        let _ = CloseHandle(h);
        path.ok()?;
        times.ok()?;
        let path = OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned();
        Some(ResolvedProc {
            app: app_key(&path),
            name: app_file_name(&app_key(&path)).to_string(),
            start_time: filetime_to_unix(created),
        })
    }
}

/// App keys of running processes whose file name is one of `names` (lower-case file names).
/// The snapshot only gives file names, so only candidates are resolved to full paths.
pub fn running_apps(names: &[&str]) -> std::collections::HashSet<String> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut out = std::collections::HashSet::new();
    if names.is_empty() {
        return out;
    }
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut e = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let end = e
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(e.szExeFile.len());
            let exe = String::from_utf16_lossy(&e.szExeFile[..end]).to_lowercase();
            if names.contains(&exe.as_str()) {
                if let Some(p) = resolve_pid(e.th32ProcessID) {
                    out.insert(p.app);
                }
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// Current drive-letter → NT device mapping.
pub fn dos_drives() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe {
            windows::Win32::Storage::FileSystem::QueryDosDeviceW(
                PCWSTR(name.as_ptr()),
                Some(&mut buf),
            )
        } as usize;
        if n == 0 {
            continue;
        }
        // The buffer holds a multi-string; the first entry is the current target.
        let end = buf[..n].iter().position(|w| *w == 0).unwrap_or(n);
        if end > 0 {
            out.push((drive, String::from_utf16_lossy(&buf[..end])));
        }
    }
    out
}

/// `kraxwire_core::capture::ProcResolver` backed by the live process list.
#[derive(Debug, Default)]
pub struct WindowsResolver;

impl kraxwire_core::capture::ProcResolver for WindowsResolver {
    fn resolve(&mut self, pid: u32) -> Option<ResolvedProc> {
        resolve_pid(pid)
    }
}

/// Static information about an executable for the DB (nothing here is captured per packet).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileInfo {
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
}

/// SHA-256 of a file (hex, lower case).
pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h).ok()?;
    let d = h.finalize();
    Some(d.iter().map(|b| format!("{b:02x}")).collect())
}

/// File size and modification time.
pub fn file_stat(path: &Path) -> (Option<u64>, Option<i64>) {
    match std::fs::metadata(path) {
        Ok(m) => {
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            (Some(m.len()), mtime)
        }
        Err(_) => (None, None),
    }
}

/// "a.b.c.d" from the file's VS_FIXEDFILEINFO.
pub fn file_version(path: &Path) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let wide = HSTRING::from(path.as_os_str());
    unsafe {
        let size = GetFileVersionInfoSizeW(&wide, None);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        GetFileVersionInfoW(&wide, Some(0), size, buf.as_mut_ptr() as *mut _).ok()?;
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = VerQueryValueW(
            buf.as_ptr() as *const _,
            &HSTRING::from("\\"),
            &mut ptr,
            &mut len,
        );
        if !ok.as_bool() {
            return None;
        }
        if ptr.is_null() || len < 16 {
            return None;
        }
        let b = std::slice::from_raw_parts(ptr as *const u8, len as usize);
        let ms = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        let ls = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        Some(format!(
            "{}.{}.{}.{}",
            ms >> 16,
            ms & 0xffff,
            ls >> 16,
            ls & 0xffff
        ))
    }
}

/// Signer CN when the file has a valid Authenticode signature.
pub fn signer_cn(path: &Path) -> Option<String> {
    let wide = HSTRING::from(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut core::ffi::c_void,
        );
        let mut out = None;
        if status == 0 {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                if !signer.is_null() {
                    let cert = WTHelperGetProvCertFromChain(signer, 0);
                    if !cert.is_null() {
                        let ctx = (*cert).pCert;
                        if !ctx.is_null() {
                            let n = CertGetNameStringW(
                                ctx,
                                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                0,
                                None,
                                None,
                            );
                            if n > 1 {
                                let mut buf = vec![0u16; n as usize];
                                let n2 = CertGetNameStringW(
                                    ctx,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    0,
                                    None,
                                    Some(&mut buf),
                                );
                                if n2 > 1 {
                                    out = Some(
                                        String::from_utf16_lossy(&buf[..n2 as usize - 1])
                                            .trim()
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // Release Wintrust's state data.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut core::ffi::c_void,
        );
        out
    }
}

/// Everything needed to insert an app row on first sight or after a change.
pub fn collect(path: &Path, hash: bool) -> FileInfo {
    let (size, mtime) = file_stat(path);
    FileInfo {
        version: file_version(path),
        publisher: signer_cn(path),
        sha256: if hash { sha256_file(path) } else { None },
        size,
        mtime,
    }
}

#[cfg(test)]
mod tests {
    // These run only in the Windows test binary (the whole crate is `cfg(windows)`).
}
