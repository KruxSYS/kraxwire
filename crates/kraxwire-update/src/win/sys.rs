//! Windows system helpers: folders, registry, mutexes, ACLs, the service and its version.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use windows::Win32::System::Threading::{CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};

use crate::sddl;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_SHARE_READ: u32 = 0x1;
pub const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Kraxwire";
pub const SETUP_MUTEX: &str = r"Global\KraxwireSetup";
pub const UPDATE_MUTEX: &str = r"Global\KraxwireUpdate";

/// `%ProgramData%\Kraxwire`.
pub fn data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Kraxwire")
}

/// The install folder: the Apps & features entry's InstallLocation, else this exe's folder.
pub fn install_dir() -> PathBuf {
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(UNINSTALL_KEY),
            &HSTRING::from("InstallLocation"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut len),
        )
    };
    if rc.is_ok() {
        let n = (len as usize / 2).saturating_sub(1);
        let s = String::from_utf16_lossy(&buf[..n]);
        let s = s.trim().trim_matches('"');
        if !s.is_empty() {
            return PathBuf::from(s);
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Kraxwire"))
}

/// `kraxwire-service.exe --version` of the installed copy ("kraxwire-service 1.1.0").
pub fn installed_version(dir: &Path) -> Result<String, String> {
    let exe = dir.join("kraxwire-service.exe");
    if !exe.is_file() {
        return Err(format!(
            "Kraxwire is not installed ({} is missing)",
            exe.display()
        ));
    }
    let out = Command::new(&exe)
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("run {}: {e}", exe.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .strip_prefix("kraxwire-service ")
        .map(|v| v.trim().to_string())
        .filter(|v| crate::version::Version::parse(v).is_some())
        .ok_or_else(|| {
            format!(
                "unexpected version output of {}: {:?}",
                exe.display(),
                text.trim()
            )
        })
}

/// The service's state, `None` when it is not installed.
pub fn service_state() -> Option<windows_service::service::ServiceState> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let svc = mgr
        .open_service(kraxwire_core::SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .ok()?;
    svc.query_status().ok().map(|s| s.current_state)
}

/// The version the running service reports in the IPC handshake (read-only View pipe).
pub fn running_version() -> Result<String, String> {
    use kraxwire_core::ipc::{Client, PipeKind};
    let pipe = kraxwire_win::pipe::connect(PipeKind::View.pipe_name())
        .map_err(|e| format!("connect to the service: {e}"))?;
    let c = Client::handshake(pipe, "kraxwire-update", kraxwire_core::VERSION)
        .map_err(|e| format!("service handshake: {e}"))?;
    Ok(c.service_version)
}

/// Wait up to `timeout` for the service to run `want`; returns what was seen last.
pub fn wait_for_service(want: &str, timeout: Duration) -> Result<String, String> {
    let t0 = std::time::Instant::now();
    loop {
        let last = match service_state() {
            Some(windows_service::service::ServiceState::Running) => match running_version() {
                Ok(v) if v == want => return Ok(v),
                Ok(v) => format!("service running version {v}"),
                Err(e) => e,
            },
            Some(s) => format!("service state {s:?}"),
            None => "the service is not installed".to_string(),
        };
        if t0.elapsed() > timeout {
            return Err(last);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A named mutex held for the life of the value.
pub struct NamedMutex(HANDLE);

impl Drop for NamedMutex {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Create (and own) `name`; `Ok(None)` when another process already has it.
pub fn take_mutex(name: &str) -> Result<Option<NamedMutex>, String> {
    unsafe {
        let h = CreateMutexW(None, true, &HSTRING::from(name))
            .map_err(|e| format!("create mutex {name}: {e}"))?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return Ok(None);
        }
        Ok(Some(NamedMutex(h)))
    }
}

/// Whether some process holds a mutex called `name` (a running setup).
pub fn mutex_exists(name: &str) -> bool {
    unsafe {
        match OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, &HSTRING::from(name)) {
            Ok(h) => {
                let _ = CloseHandle(h);
                true
            }
            Err(_) => false,
        }
    }
}

pub fn is_reparse_point(p: &Path) -> bool {
    fs::symlink_metadata(p)
        .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(false)
}

/// Owner and DACL of a file or folder as SDDL.
pub fn sddl_of(p: &Path) -> Result<String, String> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetNamedSecurityInfoW(
            &HSTRING::from(p.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        );
        if rc.is_err() {
            return Err(format!("read the ACL of {}: error {}", p.display(), rc.0));
        }
        let mut s = PWSTR::null();
        let r = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut s,
            None,
        );
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        r.map_err(|e| format!("read the ACL of {}: {e}", p.display()))?;
        let out = s.to_string().unwrap_or_default();
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        Ok(out)
    }
}

/// `Ok(())` when only SYSTEM/Administrators can change `p` (see [`sddl::admin_only`]).
pub fn check_admin_only(p: &Path) -> Result<(), String> {
    if is_reparse_point(p) {
        return Err(format!("{} is a link (reparse point)", p.display()));
    }
    sddl::admin_only(&sddl_of(p)?).map_err(|why| format!("{}: {why}", p.display()))
}

/// Create `dir` if needed and give it the protected admin-only ACL (owner Administrators; SYSTEM and
/// Administrators full control, Users read). A link in its place is removed first: the updater must
/// never write through a junction a user planted.
pub fn secure_dir(dir: &Path) -> Result<(), String> {
    if is_reparse_point(dir) {
        fs::remove_dir(dir)
            .or_else(|_| fs::remove_file(dir))
            .map_err(|e| format!("remove the link {}: {e}", dir.display()))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl::SECURE_DIR_SDDL),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("build the folder ACL: {e}"))?;
        let mut present = windows::core::BOOL::default();
        let mut defaulted = windows::core::BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner = PSID::default();
        let r1 = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let r2 = GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted);
        let rc = if r1.is_ok() && r2.is_ok() {
            SetNamedSecurityInfoW(
                &HSTRING::from(dir.as_os_str()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(owner),
                None,
                Some(dacl),
                None,
            )
        } else {
            windows::Win32::Foundation::WIN32_ERROR(1)
        };
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        if rc.is_err() {
            return Err(format!("secure {}: error {}", dir.display(), rc.0));
        }
    }
    check_admin_only(dir)
}

/// Open `p` for reading while denying every other writer (share mode read only): from the
/// last hash to the end of the setup, nobody can replace the file.
pub fn open_locked(p: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(p)
        .map_err(|e| format!("open {}: {e}", p.display()))
}

/// Delete `*.old-kraxwire` files the setup moved aside (in-use files of an earlier version).
pub fn remove_moved_aside(dir: &Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            if name.to_string_lossy().ends_with(".old-kraxwire")
                && fs::remove_file(e.path()).is_ok()
            {
                n += 1;
            }
        }
    }
    n
}
