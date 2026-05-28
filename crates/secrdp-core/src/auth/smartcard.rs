// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Smartcard / PIV authentication via PC/SC.
//!
//! This module wraps the `pcsc` crate to enumerate readers, select an
//! appropriate card application (PIV / OpenPGP) and verify the PIN.
//! Full PKCS#11 integration for certificate-based NLA would be layered on top.

use pcsc::{Card, Context, Protocols, Scope, ShareMode};
use secrecy::{ExposeSecret, SecretString};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Represents an active smartcard session.
pub struct SmartcardAuthenticator {
    _ctx: Context,
    card: Card,
    reader_name: String,
}

impl SmartcardAuthenticator {
    /// Connect to the first available smartcard reader (or the reader whose
    /// name contains `reader_filter` if provided).
    pub fn connect(reader_filter: Option<&str>) -> Result<Self> {
        let ctx = Context::establish(Scope::User)
            .map_err(|e| Error::Smartcard(format!("PC/SC context: {e}")))?;

        let reader_names = ctx
            .list_readers_owned()
            .map_err(|e| Error::Smartcard(format!("list readers: {e}")))?;

        if reader_names.is_empty() {
            return Err(Error::Smartcard("no PC/SC readers found".into()));
        }

        let chosen = match reader_filter {
            Some(filter) => reader_names
                .iter()
                .find(|n| n.to_string_lossy().contains(filter))
                .ok_or_else(|| {
                    Error::Smartcard(format!("no reader matching '{filter}'"))
                })?,
            None => reader_names.first().unwrap(),
        };

        let reader_name = chosen.to_string_lossy().to_string();
        info!("Connecting to smartcard reader: {}", reader_name);

        let card = ctx
            .connect(chosen, ShareMode::Shared, Protocols::ANY)
            .map_err(|e| Error::Smartcard(format!("connect to card: {e}")))?;

        Ok(Self {
            _ctx: ctx,
            card,
            reader_name,
        })
    }

    /// Return the name of the connected reader.
    pub fn reader_name(&self) -> &str {
        &self.reader_name
    }

    /// Return the ATR (Answer To Reset) bytes of the inserted card.
    pub fn atr(&self) -> Result<Vec<u8>> {
        let status = self
            .card
            .status2_owned()
            .map_err(|e| Error::Smartcard(format!("card status: {e}")))?;
        Ok(status.atr().to_vec())
    }

    /// Select the PIV application on the card (AID: A0 00 00 03 08 00 00 10 00 01 00).
    pub fn select_piv(&mut self) -> Result<()> {
        const PIV_AID: &[u8] = &[
            0x00, 0xA4, 0x04, 0x00, 0x0B, // SELECT, AID length
            0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
        ];
        let mut response = [0u8; 256];
        let response = self
            .card
            .transmit(PIV_AID, &mut response)
            .map_err(|e| Error::Smartcard(format!("SELECT PIV: {e}")))?;

        let sw = sw_bytes(response);
        if sw != 0x9000 {
            return Err(Error::Smartcard(format!(
                "SELECT PIV failed: SW={sw:#06x}"
            )));
        }
        debug!("PIV application selected");
        Ok(())
    }

    /// Verify the PIV card-holder PIN (slot 0x80).
    ///
    /// The PIN is zero-padded / truncated to 8 bytes as required by the PIV spec.
    /// The `SecretString` is zeroed after use.
    pub fn verify_pin(&mut self, pin: &SecretString) -> Result<super::MfaVerification> {
        self.select_piv()?;

        let raw = pin.expose_secret();
        if raw.len() < 4 || raw.len() > 8 {
            return Err(Error::Smartcard("PIN must be 4–8 characters".into()));
        }

        // Build padded PIN buffer (0xFF padding, as per NIST SP 800-73).
        let mut pin_buf = Zeroizing::new([0xFFu8; 8]);
        for (i, b) in raw.as_bytes().iter().enumerate() {
            pin_buf[i] = *b;
        }

        let apdu: Vec<u8> = {
            let mut v = vec![0x00, 0x20, 0x00, 0x80, 0x08]; // VERIFY, P2=80 (PIV PIN)
            v.extend_from_slice(pin_buf.as_ref());
            v
        };

        let mut response = [0u8; 16];
        let response = self
            .card
            .transmit(&apdu, &mut response)
            .map_err(|e| Error::Smartcard(format!("VERIFY PIN transmit: {e}")))?;

        let sw = sw_bytes(response);
        match sw {
            0x9000 => {
                info!("Smartcard PIN verified successfully");
                Ok(super::MfaVerification {
                    method: crate::config::MfaMethod::Smartcard,
                    identity: self.reader_name.clone(),
                })
            }
            0x6983 => Err(Error::Smartcard("card blocked – too many wrong PINs".into())),
            sw if (sw & 0xFFF0) == 0x63C0 => {
                let remaining = sw & 0x000F;
                warn!("Wrong PIN: {} attempts remaining", remaining);
                Err(Error::Smartcard(format!(
                    "wrong PIN ({remaining} attempt(s) remaining)"
                )))
            }
            other => Err(Error::Smartcard(format!(
                "VERIFY PIN failed: SW={other:#06x}"
            ))),
        }
    }

    /// List all PC/SC readers available on this system.
    pub fn list_readers() -> Result<Vec<String>> {
        let ctx = Context::establish(Scope::User)
            .map_err(|e| Error::Smartcard(format!("PC/SC context: {e}")))?;
        let names = ctx
            .list_readers_owned()
            .map_err(|e| Error::Smartcard(format!("list readers: {e}")))?;
        Ok(names
            .iter()
            .map(|n| n.to_string_lossy().to_string())
            .collect())
    }
}

/// Extract the 2-byte status word from an APDU response.
fn sw_bytes(response: &[u8]) -> u16 {
    if response.len() < 2 {
        return 0x0000;
    }
    let n = response.len();
    (u16::from(response[n - 2]) << 8) | u16::from(response[n - 1])
}
