// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Bridge between the egui UI and the async RDP session.
//!
//! `RdpSessionHandle` owns the Tokio runtime and spawns the connection task.
//! The UI thread communicates with it via channels.

use secrecy::SecretString;
use tokio::runtime::Runtime;

use secrdp_core::rdp::{
    connector::{ConnectParams, RdpConnector},
    InputEvent, SessionEvent,
};
use secrdp_core::security::SecurityPolicy;

/// Parameters collected by the login wizard, passed here after MFA success.
pub struct SessionParams {
    pub host: String,
    pub port: u16,
    pub domain: Option<String>,
    pub username: String,
    pub password: SecretString,
    pub policy: SecurityPolicy,
}

/// Handle to the background RDP session (owned by the UI thread).
pub struct RdpSessionHandle {
    session: secrdp_core::rdp::RdpSession,
    /// We keep the runtime alive so the async task keeps running.
    _rt: Runtime,
}

impl RdpSessionHandle {
    /// Start a new RDP session in a background Tokio runtime.
    pub fn start(params: SessionParams, _ctx: eframe::egui::Context) -> anyhow::Result<Self> {
        let rt = Runtime::new()?;

        let profile = secrdp_core::config::ConnectionProfile::new(
            "session",
            params.host.clone(),
            params.username.clone(),
        );

        let connect_params = rt.block_on(async {
            ConnectParams::from_profile(&profile, params.password, params.policy)
        })?;

        let session = rt.block_on(async { RdpConnector::connect(connect_params).await })?;

        Ok(Self { session, _rt: rt })
    }

    /// Non-blocking poll for the next session event.
    pub fn try_recv(&mut self) -> Option<SessionEvent> {
        self.session.try_recv()
    }

    /// Send an input event to the remote desktop.
    pub fn send_input(&self, event: InputEvent) -> anyhow::Result<()> {
        self.session
            .send_input(event)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}
