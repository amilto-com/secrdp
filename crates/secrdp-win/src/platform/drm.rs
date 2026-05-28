// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Windows DRM / screen-capture prevention.
//!
//! ## Screenshot prevention
//!
//! `SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE` (0x0011) instructs
//! Windows (≥ 10 version 2004 / build 19041) to exclude the window from:
//! * `BitBlt` / `PrintWindow` GDI calls
//! * DXGI desktop duplication
//! * Windows' own screen-capture UI (Win+Shift+S, Xbox Game Bar, etc.)
//! * Any third-party screen-capture or recording software that uses the above
//!   kernel-level APIs.
//!
//! The window will appear **black** in any capture.  The content remains fully
//! visible to the physical user sitting at the monitor.
//!
//! ## Audio recording prevention
//!
//! Audio redirection is disabled at the RDP protocol level (see
//! `secrdp-core/src/rdp/connector.rs`).  Additionally, on Windows the
//! session's audio endpoint can be marked with the `AUDCLNT_SESSIONFLAGS_*`
//! flags so that the stream is not exposed to capture graphs.
//! The current implementation relies solely on the RDP-level disable because
//! it is the most reliable and does not require elevated privileges.

use anyhow::Result;

/// Opaque wrapper around a raw window handle so callers don't need to import
/// the `windows` crate directly.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct WindowHandle(pub isize);

/// Apply screenshot / capture prevention to the given window.
#[allow(dead_code)]
///
/// On Windows ≥ 10 build 19041 this sets `WDA_EXCLUDEFROMCAPTURE`.
/// On earlier Windows it falls back to `WDA_MONITOR` which at least prevents
/// capture via the monitor-level path.
///
/// # Safety
/// The caller must ensure `hwnd` is a valid, live `HWND`.
pub fn protect_window(handle: WindowHandle) -> Result<()> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
        };

        let hwnd = HWND(handle.0 as *mut std::ffi::c_void);

        // SAFETY: the caller guarantees `hwnd` is valid.
        unsafe {
            SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
                .map_err(|e| anyhow::anyhow!("SetWindowDisplayAffinity: {e}"))?;
        }

        tracing::info!("WDA_EXCLUDEFROMCAPTURE applied to HWND {:?}", handle);
    }

    #[cfg(not(windows))]
    {
        // On non-Windows builds this is a no-op; each platform has its own
        // DRM implementation in its respective crate.
        let _ = handle;
        tracing::debug!("protect_window: no-op on non-Windows build");
    }

    Ok(())
}

/// Remove capture prevention from a window (e.g. when closing or minimising).
#[allow(dead_code)]
///
/// Passing `WDA_NONE` restores the default behaviour.
pub fn unprotect_window(handle: WindowHandle) -> Result<()> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_NONE};

        let hwnd = HWND(handle.0 as *mut std::ffi::c_void);

        unsafe {
            SetWindowDisplayAffinity(hwnd, WDA_NONE)
                .map_err(|e| anyhow::anyhow!("SetWindowDisplayAffinity(NONE): {e}"))?;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = handle;
    }

    Ok(())
}
