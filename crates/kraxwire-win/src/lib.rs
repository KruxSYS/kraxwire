//! Windows-specific building blocks. The whole crate is empty on other platforms so the
//! workspace still builds (and the core tests run) on Linux.
#![cfg(windows)]

pub mod pipe;
pub mod security;
