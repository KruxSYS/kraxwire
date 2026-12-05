//! Named pipes with an explicit security descriptor (server) and a hardened client connect.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PeekNamedPipe, WaitNamedPipeW,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};

/// Access requested by clients: FILE_GENERIC_READ | FILE_WRITE_DATA. Exactly what the view
/// pipe grants to non-admins; asking for GENERIC_WRITE would also request FILE_WRITE_ATTRIBUTES,
/// FILE_WRITE_EA and FILE_APPEND_DATA (= create pipe instance) and be denied.
pub const CLIENT_ACCESS: u32 = 0x0012_008b;

/// `SECURITY_IDENTIFICATION` impersonation level for the client's SQOS: the server may learn
/// who we are but can never impersonate us.
const SECURITY_IDENTIFICATION: u32 = 1 << 16;

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A self-relative security descriptor built from SDDL. Kept alive for the server's lifetime.
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// The descriptor is immutable after creation.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = wide(sddl);
        let mut psd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(w.as_ptr()),
                SDDL_REVISION_1,
                &mut psd,
                None,
            )
        }
        .map_err(win_to_io)?;
        Ok(SecurityDescriptor(psd))
    }
}

pub(crate) fn win_to_io(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

/// Server side of one pipe name. Each `accept` creates a fresh instance and blocks until a
/// client connects.
pub struct PipeServer {
    name: Vec<u16>,
    sd: SecurityDescriptor,
    first: bool,
}

/// A connected server-side instance.
pub struct ServerConn {
    pub file: File,
    pub client_pid: u32,
}

impl PipeServer {
    pub fn new(name: &str, sddl: &str) -> io::Result<Self> {
        Ok(PipeServer {
            name: wide(name),
            sd: SecurityDescriptor::from_sddl(sddl)?,
            first: true,
        })
    }

    fn create_instance(&mut self) -> io::Result<HANDLE> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0 .0,
            bInheritHandle: false.into(),
        };
        // The very first instance refuses to start if somebody already owns the name
        // (pipe-squatting protection).
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if self.first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR(self.name.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        if h.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        self.first = false;
        Ok(h)
    }

    /// Block until a client connects; returns the connection.
    pub fn accept(&mut self) -> io::Result<ServerConn> {
        let h = self.create_instance()?;
        // Own the handle immediately so it is closed on every path.
        let file = unsafe { File::from_raw_handle(h.0 as RawHandle) };
        if let Err(e) = unsafe { ConnectNamedPipe(h, None) } {
            if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                return Err(win_to_io(e));
            }
        }
        let mut pid = 0u32;
        let _ = unsafe { GetNamedPipeClientProcessId(h, &mut pid) };
        Ok(ServerConn {
            file,
            client_pid: pid,
        })
    }
}

/// Connect to a pipe as a client, waiting up to ~5 s while all instances are busy.
pub fn connect(name: &str) -> io::Result<File> {
    let w = wide(name);
    for _ in 0..5 {
        match OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => return Ok(f),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => {
                let _ = unsafe { WaitNamedPipeW(PCWSTR(w.as_ptr()), 1000) };
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY.0 as i32))
}

/// Peek at the pipe without consuming anything: `(bytes available, first 4 bytes)`.
///
/// The service must not keep a blocking `ReadFile` pending between frames: a synchronous
/// (non-overlapped) pipe handle serialises I/O on the file object, so a waiting read makes the
/// session's event-writer thread block in `WriteFile` and both sides deadlock.
pub fn peek(h: &File) -> io::Result<(u32, [u8; 4])> {
    let mut buf = [0u8; 4];
    let mut read = 0u32;
    let mut avail = 0u32;
    unsafe {
        PeekNamedPipe(
            HANDLE(h.as_raw_handle()),
            Some(buf.as_mut_ptr() as *mut _),
            buf.len() as u32,
            Some(&mut read),
            Some(&mut avail),
            None,
        )
    }
    .map_err(win_to_io)?;
    Ok((avail, buf))
}

/// True when the error means the other end of the pipe has gone away.
pub fn is_disconnected(e: &io::Error) -> bool {
    // ERROR_BROKEN_PIPE / ERROR_PIPE_NOT_CONNECTED / ERROR_NO_DATA
    matches!(e.raw_os_error(), Some(109 | 233 | 232))
}
