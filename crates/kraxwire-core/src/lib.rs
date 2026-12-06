//! Platform-independent core of Kraxwire.
//!
//! Everything here builds and is unit-tested on Linux; the Windows-specific glue lives in
//! `kraxwire-win` and the binaries. All time handling goes through [`clock::Clock`] (engines)
//! or explicit `now` arguments (pure functions), so tests are deterministic.

pub mod aggregate;
pub mod alerts;
pub mod ask;
pub mod capture;
pub mod clock;
pub mod dataplan;
pub mod db;
pub mod dnsdiag;
pub mod ipc;
pub mod model;
pub mod monitors;
pub mod netclass;
pub mod retention;
pub mod rules;
pub mod settings;
pub mod traffic_type;

/// Name of the Windows service.
pub const SERVICE_NAME: &str = "KraxwireSvc";
/// Display name of the Windows service.
pub const SERVICE_DISPLAY_NAME: &str = "Kraxwire Network Monitor";
/// Product version (shared by all binaries).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
