// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

use thiserror::Error;

/// Top-level error type for secrdp-core.
#[derive(Debug, Error)]
pub enum Error {
    #[error("authentication error: {0}")]
    Auth(String),

    #[error("TOTP verification failed: {0}")]
    Totp(String),

    #[error("smartcard error: {0}")]
    Smartcard(String),

    #[error("RDP connection error: {0}")]
    RdpConnect(String),

    #[error("RDP session error: {0}")]
    RdpSession(String),

    #[error("security policy violation: {0}")]
    SecurityPolicy(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
