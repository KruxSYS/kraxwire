//! The VirusTotal API key at rest (1.2.0): DPAPI-encrypted for the current Windows user and
//! stored as hex in `Settings::vt_key_dpapi`. Other OSes (the demo) keep it hex-encoded only.

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Encrypt a key for the settings store.
pub fn protect(key: &str) -> Result<String, String> {
    #[cfg(windows)]
    let blob = kraxwire_win::dpapi::protect(key.as_bytes())?;
    #[cfg(not(windows))]
    let blob = key.as_bytes().to_vec();
    Ok(hex(&blob))
}

/// Decrypt a stored key; `None` when it is missing, damaged or another user's.
pub fn unprotect(stored: &str) -> Option<String> {
    let blob = unhex(stored)?;
    #[cfg(windows)]
    let plain = kraxwire_win::dpapi::unprotect(&blob).ok()?;
    #[cfg(not(windows))]
    let plain = blob;
    String::from_utf8(plain).ok().filter(|k| !k.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_round_trip() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(),
            vec![0, 1, 0xab, 0xff]
        );
        assert!(unhex("abc").is_none() && unhex("zz").is_none());
        #[cfg(not(windows))]
        assert_eq!(unprotect(&protect("k3y").unwrap()).as_deref(), Some("k3y"));
    }
}
