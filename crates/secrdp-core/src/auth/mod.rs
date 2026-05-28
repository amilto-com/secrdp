// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Multi-factor authentication: TOTP and smartcard.

pub mod smartcard;
pub mod totp;

pub use totp::TotpAuthenticator;
pub use smartcard::SmartcardAuthenticator;

/// Unified MFA verification result.
#[derive(Debug, Clone)]
pub struct MfaVerification {
    /// The method used.
    pub method: crate::config::MfaMethod,
    /// Display identity of the principal (e.g. card CN or TOTP issuer).
    pub identity: String,
}
