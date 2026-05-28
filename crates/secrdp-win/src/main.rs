// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! secrdp – Windows entry point.
//!
//! Initialises tracing, applies DRM protections and launches the egui window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod platform;
mod rdp_session;
mod ui;

use tracing_subscriber::{EnvFilter, fmt};

fn main() -> anyhow::Result<()> {
    // ── Logging ──────────────────────────────────────────────────────────────
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("secrdp=info,warn")),
        )
        .init();

    tracing::info!("secrdp {}", env!("CARGO_PKG_VERSION"));

    // ── Launch the egui application ──────────────────────────────────────────
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("secrdp")
            .with_inner_size([900.0, 640.0])
            .with_min_inner_size([640.0, 480.0]),
        ..Default::default()
    };

    eframe::run_native(
        "secrdp",
        options,
        Box::new(|cc| Box::new(ui::SecRdpApp::new(cc))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    Ok(())
}
