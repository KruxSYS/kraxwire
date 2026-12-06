//! Kraxwire updater: checks the release server for a newer `Kraxwire-<ver>-setup.exe`, verifies
//! it against the manifest and runs it silently. The decision logic is platform-neutral and
//! tested everywhere; [`win`] does the Windows work (WinHTTP, ACLs, the service).

pub mod cli;
pub mod config;
pub mod exitcode;
pub mod log;
pub mod manifest;
pub mod plan;
pub mod sddl;
pub mod site;
pub mod verify;
pub mod version;

#[cfg(windows)]
pub mod win;
