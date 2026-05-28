// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! # secrdp-core
//!
//! Platform-agnostic core library for the secrdp secure RDP client.
//!
//! ## Modules
//!
//! * [`auth`]     – MFA: TOTP (RFC 6238) and smartcard (PC/SC / PIV)
//! * [`config`]   – connection profiles and application settings
//! * [`rdp`]      – async RDP connector and session abstraction
//! * [`security`] – security policy (screenshot / audio guards)
//! * [`error`]    – shared error types

pub mod auth;
pub mod config;
pub mod error;
pub mod rdp;
pub mod security;

pub use error::{Error, Result};
