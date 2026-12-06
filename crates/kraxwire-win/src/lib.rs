//! Windows-specific building blocks. The whole crate is empty on other platforms so the
//! workspace still builds (and the core tests run) on Linux.
#![cfg(windows)]

pub mod dialog;
pub mod display;
pub mod dpapi;
pub mod etw;
pub mod http;
pub mod icon;
pub mod monitors;
pub mod netinfo;
pub mod pipe;
pub mod procinfo;
pub mod security;
pub mod wfp;
