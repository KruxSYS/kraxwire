//! A small HTTPS client over WinHTTP for the GUI (1.2.0 "Check for updates" and VirusTotal):
//! the system's proxy settings and TLS stack, any method, request headers and body, and the
//! response body for every status (VirusTotal explains 401/404/429 in JSON). winhttp.dll is on
//! the import allow-list of scripts/build-dist.sh.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

/// Where a request goes (see `split_url` in the GUI for parsing a URL into this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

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

fn describe(code: i32) -> String {
    let what = match code {
        12002 => "timed out",
        12007 => "the server name could not be resolved",
        12029 | 12030 => "could not connect to the server",
        12038 | 12044 | 12045 | 12175 => "the server's TLS certificate was not accepted",
        12152 => "the server sent an invalid response",
        _ => "",
    };
    if what.is_empty() {
        format!("{} (error {code})", std::io::Error::from_raw_os_error(code))
    } else {
        format!("{what} (WinHTTP error {code})")
    }
}

fn err(step: &str, e: windows::core::Error) -> String {
    let code = (e.code().0 as u32 & 0xffff) as i32;
    format!("{step}: {}", describe(code))
}

fn last(step: &str) -> String {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    format!("{step}: {}", describe(code))
}

/// Send one request and read the whole response (at most `max_body` bytes).
/// `headers` are `Name: value` lines. Header values are never logged here.
pub fn request(
    method: &str,
    t: &Target,
    headers: &[String],
    body: Option<&[u8]>,
    user_agent: &str,
    max_body: usize,
) -> Result<Response, String> {
    let url = format!(
        "{}://{}{}",
        if t.https { "https" } else { "http" },
        t.host,
        t.path.split('?').next().unwrap_or("")
    );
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
        // Uploads to VirusTotal can take a while: generous send/receive timeouts.
        WinHttpSetTimeouts(session.0, 15_000, 15_000, 120_000, 120_000)
            .map_err(|e| err("WinHttpSetTimeouts", e))?;
        let conn = Handle(WinHttpConnect(
            session.0,
            &HSTRING::from(t.host.as_str()),
            t.port,
            0,
        ));
        if conn.0.is_null() {
            return Err(last(&format!("connect to {}", t.host)));
        }
        let flags = if t.https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let req = Handle(WinHttpOpenRequest(
            conn.0,
            &HSTRING::from(method),
            &HSTRING::from(t.path.as_str()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        ));
        if req.0.is_null() {
            return Err(last("WinHttpOpenRequest"));
        }
        let head: Vec<u16> = headers.join("\r\n").encode_utf16().collect();
        let (ptr, len) = match body {
            Some(b) => (Some(b.as_ptr() as *const c_void), b.len() as u32),
            None => (None, 0),
        };
        WinHttpSendRequest(
            req.0,
            (!head.is_empty()).then_some(head.as_slice()),
            ptr,
            len,
            len,
            0,
        )
        .map_err(|e| err(&format!("{method} {url}"), e))?;
        WinHttpReceiveResponse(req.0, null_mut())
            .map_err(|e| err(&format!("{method} {url}"), e))?;
        let mut status: u32 = 0;
        let mut slen = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut slen,
            null_mut(),
        )
        .map_err(|e| err("read the status code", e))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let mut n = 0u32;
            WinHttpReadData(
                req.0,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut n,
            )
            .map_err(|e| err(&format!("read {url}"), e))?;
            if n == 0 {
                break;
            }
            if out.len() + n as usize > max_body {
                return Err(format!("{url}: response larger than {max_body} bytes"));
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        Ok(Response {
            status: status as u16,
            body: out,
        })
    }
}
