// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Security policy enforcement.
//!
//! `SecurityPolicy` is passed to the connector and enforced at multiple levels:
//!
//! * **Audio** – RDP audio-redirection capability is set to `AudioMode::None`
//!   so the host cannot capture audio from the remote session.
//! * **Screenshot** – On Windows the session window calls
//!   `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so the OS excludes it
//!   from all screen-capture APIs (screenshots, video capture, remote-desktop
//!   mirroring).  On Android `FLAG_SECURE` is set on the view.
//! * **Clipboard** – Clipboard direction can be restricted to receive-only or
//!   disabled entirely.
//! * **Printing** – RDP print redirection is disabled by default.

use serde::{Deserialize, Serialize};

/// Clipboard redirection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPolicy {
    /// Clipboard is fully disabled.
    #[default]
    Disabled,
    /// The user can paste text *into* the remote session only.
    ReceiveOnly,
    /// Bidirectional clipboard (not recommended for high-security environments).
    Bidirectional,
}

/// Drive / device redirection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DriveRedirectPolicy {
    /// No drives are redirected (default).
    #[default]
    Disabled,
    /// Only read-only access to selected drives.
    ReadOnly,
    /// Full drive redirection (not recommended).
    ReadWrite,
}

/// The complete security policy applied to every session.
///
/// The defaults are the most restrictive settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    /// Prevent OS-level screen capture of the session window.
    #[serde(default = "yes")]
    pub prevent_screenshot: bool,

    /// Disable RDP audio output redirection (prevents host recording).
    #[serde(default = "yes")]
    pub disable_audio: bool,

    /// Clipboard policy.
    #[serde(default)]
    pub clipboard: ClipboardPolicy,

    /// Drive / device redirection policy.
    #[serde(default)]
    pub drive_redirect: DriveRedirectPolicy,

    /// Disable RDP printer redirection.
    #[serde(default = "yes")]
    pub disable_printing: bool,

    /// Require TLS 1.2 or higher; reject connections with weak ciphers.
    #[serde(default = "yes")]
    pub require_strong_tls: bool,
}

fn yes() -> bool {
    true
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            prevent_screenshot: true,
            disable_audio: true,
            clipboard: ClipboardPolicy::Disabled,
            drive_redirect: DriveRedirectPolicy::Disabled,
            disable_printing: true,
            require_strong_tls: true,
        }
    }
}

impl SecurityPolicy {
    /// Strictest possible policy – suitable for high-security environments.
    pub fn strict() -> Self {
        Self::default()
    }

    /// Permissive policy – for development / testing only.
    #[cfg(debug_assertions)]
    pub fn permissive() -> Self {
        Self {
            prevent_screenshot: false,
            disable_audio: false,
            clipboard: ClipboardPolicy::Bidirectional,
            drive_redirect: DriveRedirectPolicy::ReadWrite,
            disable_printing: false,
            require_strong_tls: false,
        }
    }

    /// Returns `true` if the policy forbids any local screen capture.
    pub fn blocks_screenshot(&self) -> bool {
        self.prevent_screenshot
    }

    /// Returns `true` if the policy forbids audio from reaching the host.
    pub fn blocks_audio(&self) -> bool {
        self.disable_audio
    }
}
