//! Minimal HTTP GET over WinHTTP: the system's proxy settings and TLS stack, no extra DLLs
//! (winhttp.dll is on the import allow-list of scripts/build-dist.sh).

use std::ffi::c_void;
use std::ptr::null_mut;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::site::Site;

struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

/// A readable message for the WinHTTP errors people actually meet.
fn describe(code: i32) -> String {
    let what = match code {
        12002 => "timed out",
        12007 => "the server name could not be resolved",
        12029 | 12030 => "could not connect to the server",
        12038 | 12044 | 12045 | 12175 => "the server's TLS certificate was not accepted",
        12152 => "the server sent an invalid response",
        _ => "",
    };
    let os = std::io::Error::from_raw_os_error(code);
    if what.is_empty() {
        format!("{os} (error {code})")
    } else {
        format!("{what} (WinHTTP error {code})")
    }
}

fn err(step: &str, e: windows::core::Error) -> String {
    // HRESULT_FROM_WIN32: the low 16 bits are the Win32 code.
    let code = (e.code().0 as u32 & 0xffff) as i32;
    format!("{step}: {}", describe(code))
}

fn last(step: &str) -> String {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    format!("{step}: {}", describe(code))
}

/// GET `path` from `site`. The body goes to `sink` only for a 200; returns the status code.
pub fn get(
    site: &Site,
    path: &str,
    user_agent: &str,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u16, String> {
    unsafe {
        let session = Handle(WinHttpOpen(
            &HSTRING::from(user_agent),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(last("WinHttpOpen"));
        }
        WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, 60_000)
            .map_err(|e| err("WinHttpSetTimeouts", e))?;
        let conn = Handle(WinHttpConnect(
            session.0,
            &HSTRING::from(site.connect_host()),
            site.port,
            0,
        ));
        if conn.0.is_null() {
            return Err(last(&format!("connect to {}", site.url())));
        }
        let flags = if site.https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let req = Handle(WinHttpOpenRequest(
            conn.0,
            w!("GET"),
            &HSTRING::from(path),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        ));
        if req.0.is_null() {
            return Err(last("WinHttpOpenRequest"));
        }
        let url = format!("{}{}", site.origin(), path);
        WinHttpSendRequest(req.0, None, None, 0, 0, 0)
            .map_err(|e| err(&format!("GET {url}"), e))?;
        WinHttpReceiveResponse(req.0, null_mut()).map_err(|e| err(&format!("GET {url}"), e))?;
        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut len,
            null_mut(),
        )
        .map_err(|e| err("read the status code", e))?;
        if status != 200 {
            return Ok(status as u16);
        }
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let mut n = 0u32;
            WinHttpReadData(
                req.0,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut n,
            )
            .map_err(|e| err(&format!("download {url}"), e))?;
            if n == 0 {
                break;
            }
            sink(&buf[..n as usize])?;
        }
        Ok(200)
    }
}
