// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Connection profiles and application settings.

use serde::{Deserialize, Serialize};
use secrecy::SecretString;
use std::path::PathBuf;

/// How the user must authenticate before every session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    /// RFC 6238 TOTP — user provides a 6-digit code from an authenticator app.
    Totp,
    /// PC/SC smartcard or USB token (PIV / PKCS#11).
    Smartcard,
}

impl Default for MfaMethod {
    fn default() -> Self {
        MfaMethod::Totp
    }
}

/// A single saved connection profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionProfile {
    /// Human-readable name shown in the UI.
    pub name: String,
    /// RDP server hostname or IP.
    pub host: String,
    /// RDP port (default: 3389).
    #[serde(default = "default_port")]
    pub port: u16,
    /// Windows domain (optional).
    pub domain: Option<String>,
    /// Username.
    pub username: String,
    /// MFA method required for this profile.
    #[serde(default)]
    pub mfa_method: MfaMethod,
    /// Base32-encoded TOTP secret (stored only when the user explicitly saves it).
    /// In production this should be encrypted at rest; here it is marked
    /// `skip_serializing` to avoid accidental plain-text persistence.
    #[serde(skip)]
    pub totp_secret: Option<SecretString>,
    /// Smartcard reader name filter (empty = use first available reader).
    pub smartcard_reader: Option<String>,
    /// Desired remote desktop width (0 = full screen).
    #[serde(default)]
    pub width: u32,
    /// Desired remote desktop height (0 = full screen).
    #[serde(default)]
    pub height: u32,
}

fn default_port() -> u16 {
    3389
}

impl ConnectionProfile {
    /// Create a new profile with required fields only.
    pub fn new(name: impl Into<String>, host: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
            port: default_port(),
            domain: None,
            username: username.into(),
            mfa_method: MfaMethod::default(),
            totp_secret: None,
            smartcard_reader: None,
            width: 0,
            height: 0,
        }
    }

    /// Returns the `host:port` address string.
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Application-wide settings persisted in `settings.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    /// List of saved connection profiles.
    #[serde(default)]
    pub profiles: Vec<ConnectionProfile>,
    /// Directory where session logs are stored (if logging is enabled).
    pub log_dir: Option<PathBuf>,
    /// Enable verbose tracing output.
    #[serde(default)]
    pub verbose: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            log_dir: None,
            verbose: false,
        }
    }
}

impl AppSettings {
    /// Load settings from a TOML file, returning defaults if the file does not exist.
    pub fn load(path: &std::path::Path) -> crate::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| crate::Error::Config(e.to_string()))?;
        toml::from_str(&text)
            .map_err(|e| crate::Error::Config(e.to_string()))
    }

    /// Persist settings to a TOML file.
    pub fn save(&self, path: &std::path::Path) -> crate::Result<()> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| crate::Error::Config(e.to_string()))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| crate::Error::Config(e.to_string()))?;
        }
        std::fs::write(path, text)
            .map_err(|e| crate::Error::Config(e.to_string()))
    }
}
