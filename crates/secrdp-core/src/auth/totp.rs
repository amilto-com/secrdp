// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! TOTP (RFC 6238) authentication.
//!
//! The secret is stored as a [`secrecy::SecretString`] and cleared from memory
//! immediately after use via `zeroize`.

use secrecy::{ExposeSecret, SecretString};
use totp_rs::{Algorithm, Secret, TOTP};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Validates TOTP codes against a shared secret.
pub struct TotpAuthenticator {
    totp: TOTP,
    issuer: String,
}

impl TotpAuthenticator {
    /// Create a new authenticator from a Base32-encoded secret string.
    ///
    /// # Arguments
    /// * `secret_b32` – Base32 (RFC 4648) encoded shared secret, kept in
    ///   zeroed memory.
    /// * `issuer`     – Human-readable issuer shown in the UI and QR code.
    /// * `account`    – Account name (usually `username@host`).
    pub fn new(
        secret_b32: &SecretString,
        issuer: impl Into<String>,
        account: impl Into<String>,
    ) -> Result<Self> {
        let issuer = issuer.into();
        let account = account.into();

        // Decode the secret, zeroing the intermediate allocation on drop.
        let secret_bytes = Zeroizing::new(
            Secret::Encoded(secret_b32.expose_secret().to_uppercase())
                .to_bytes()
                .map_err(|e| Error::Totp(format!("invalid secret: {e}")))?,
        );

        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,     // digits
            1,     // step multiplier
            30,    // period (seconds)
            secret_bytes.to_vec(),
            Some(issuer.clone()),
            account,
        );

        Ok(Self { totp, issuer })
    }

    /// Returns the current TOTP code (useful for testing / display).
    pub fn current_code(&self) -> Result<String> {
        self.totp
            .generate_current()
            .map_err(|e| Error::Totp(e.to_string()))
    }

    /// Verify a user-supplied 6-digit code against the current window.
    ///
    /// Accepts codes that are valid in `[-1, 0, +1]` 30-second steps to
    /// account for clock skew (±30 s).
    pub fn verify(&self, code: &str) -> Result<super::MfaVerification> {
        let code = code.trim();
        if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::Totp("code must be exactly 6 digits".into()));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Totp(e.to_string()))?
            .as_secs();

        // Check current step and one step either side (±30 s skew tolerance).
        let period = self.totp.step;
        for delta in [-1i64, 0, 1] {
            let t = now.saturating_add_signed(delta * period as i64);
            let expected = self.totp.generate(t);
            if constant_time_eq(code.as_bytes(), expected.as_bytes()) {
                return Ok(super::MfaVerification {
                    method: crate::config::MfaMethod::Totp,
                    identity: self.issuer.clone(),
                });
            }
        }

        Err(Error::Totp("invalid or expired code".into()))
    }

    /// Generate an `otpauth://` URI suitable for QR-code enrolment.
    pub fn otpauth_uri(&self) -> String {
        self.totp.get_url()
    }
}

/// Constant-time byte slice comparison to prevent timing attacks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    /// RFC 6238 test vector – secret "12345678901234567890" in Base32.
    const TEST_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn make_auth() -> TotpAuthenticator {
        TotpAuthenticator::new(
            &SecretString::new(TEST_SECRET_B32.into()),
            "secrdp-test",
            "test@localhost",
        )
        .expect("valid test secret")
    }

    #[test]
    fn current_code_is_six_digits() {
        let auth = make_auth();
        let code = auth.current_code().expect("should generate code");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn wrong_code_is_rejected() {
        let auth = make_auth();
        assert!(auth.verify("000000").is_err());
    }

    #[test]
    fn correct_code_is_accepted() {
        let auth = make_auth();
        let code = auth.current_code().expect("code");
        // The self-generated code must pass verification.
        assert!(auth.verify(&code).is_ok());
    }

    #[test]
    fn rejects_non_digit_code() {
        let auth = make_auth();
        assert!(auth.verify("abc123").is_err());
    }
}
