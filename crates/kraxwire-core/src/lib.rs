//! Platform-independent core of Kraxwire.
//!
//! Everything here builds and is unit-tested on Linux; the Windows-specific glue lives in
//! `kraxwire-win` and the binaries.

pub mod ipc;

/// Name of the Windows service.
pub const SERVICE_NAME: &str = "KraxwireSvc";
/// Display name of the Windows service.
pub const SERVICE_DISPLAY_NAME: &str = "Kraxwire Network Monitor";
/// Product version (shared by all binaries).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
