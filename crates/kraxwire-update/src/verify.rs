//! SHA-256 and size checks of the downloaded setup.

use std::io::Read;

use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Streaming hasher that also counts bytes and refuses more than `limit`.
pub struct Hasher {
    sha: Sha256,
    pub len: u64,
    limit: u64,
}

impl Hasher {
    pub fn new(limit: u64) -> Hasher {
        Hasher {
            sha: Sha256::new(),
            len: 0,
            limit,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.len += chunk.len() as u64;
        if self.len > self.limit {
            return Err(format!(
                "the download is larger than the manifest's {} bytes",
                self.limit
            ));
        }
        self.sha.update(chunk);
        Ok(())
    }

    pub fn finish(self) -> (String, u64) {
        (hex(&self.sha.finalize()), self.len)
    }
}

/// Hash everything `r` yields.
pub fn hash_reader(mut r: impl Read, limit: u64) -> Result<(String, u64), String> {
    let mut h = Hasher::new(limit);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n])?;
    }
    Ok(h.finish())
}

/// Compare a measured (sha, size) with the manifest's.
pub fn check(sha: &str, size: u64, want_sha: &str, want_size: u64) -> Result<(), String> {
    if size != want_size {
        return Err(format!(
            "size mismatch: downloaded {size} bytes, the manifest says {want_size}"
        ));
    }
    if !sha.eq_ignore_ascii_case(want_sha) {
        return Err(format!(
            "SHA-256 mismatch: downloaded {sha}, the manifest says {want_sha}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_checks() {
        let (sha, n) = hash_reader(&b"abc"[..], 10).unwrap();
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(n, 3);
        assert!(check(&sha, 3, &sha.to_uppercase(), 3).is_ok());
        assert!(check(&sha, 3, &"0".repeat(64), 3)
            .unwrap_err()
            .contains("SHA-256 mismatch"));
        assert!(check(&sha, 2, &sha, 3)
            .unwrap_err()
            .contains("size mismatch"));
        assert!(
            hash_reader(&b"abcd"[..], 3).is_err(),
            "more than the manifest's size"
        );
    }
}
