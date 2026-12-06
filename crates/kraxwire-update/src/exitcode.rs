//! Exit codes of `kraxwire-update` (documented in `--help`, the README and the docs page).

/// Up to date, or updated.
pub const OK: i32 = 0;
/// Usage or configuration error (also: not installed, not elevated).
pub const USAGE: i32 = 1;
/// The release server could not be reached, or its manifest is invalid.
pub const NETWORK: i32 = 2;
/// The download does not match the manifest's size or SHA-256.
pub const VERIFY: i32 = 3;
/// The setup failed; the installed version is unchanged.
pub const SETUP_FAILED: i32 = 4;
/// The setup finished, but the service is not running the new version.
pub const POST_CHECK: i32 = 5;
/// Another update or setup is running.
pub const BUSY: i32 = 6;
/// The setup is still running after the wait; it was left to finish.
pub const SETUP_TIMEOUT: i32 = 7;
/// `--check`: a newer version is available.
pub const UPDATE_AVAILABLE: i32 = 10;
/// `--check`: nothing is published for this channel.
pub const NOTHING_PUBLISHED: i32 = 11;

pub const TABLE: &str = "exit codes:
   0  up to date, or updated
  10  (--check) an update is available
  11  (--check) nothing is published for this channel
   1  usage or configuration error (not installed, not elevated)
   2  network or manifest error
   3  the download failed its size or SHA-256 check
   4  the setup failed; the installed version is unchanged
   5  the setup finished but the service is not running the new version
   6  another update or setup is running
   7  the setup was still running after 10 minutes; it was left to finish";
