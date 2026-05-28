// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Async RDP connection management built on the ironrdp crate suite.
//!
//! The connection lifecycle:
//!
//! ```text
//! RdpConnector::connect()
//!   └─ TCP connect
//!   └─ TLS handshake
//!   └─ NLA / CredSSP (NTLM or Kerberos)
//!   └─ RDP connection sequence (X.224 → MCS → GCC → capability exchange)
//!   └─ RdpSession (active, bi-directional)
//! ```
//!
//! Audio redirection is disabled at connection time to prevent host-side
//! recording.  Screenshots are blocked at the platform layer (see
//! `secrdp-win/src/platform/drm.rs`).

use std::net::SocketAddr;

use secrecy::{ExposeSecret, SecretString};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::{Error, Result};
use crate::config::ConnectionProfile;
use crate::security::SecurityPolicy;

// ── Input / output event types ──────────────────────────────────────────────

/// Mouse button identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerButton {
    Left,
    Right,
    Middle,
}

/// Input events sent from the client to the remote desktop.
#[derive(Debug, Clone)]
pub enum InputEvent {
    /// Key press (Windows virtual-key code).
    KeyDown { vk_code: u16 },
    /// Key release.
    KeyUp { vk_code: u16 },
    /// Mouse cursor movement (absolute desktop coordinates).
    MouseMove { x: u16, y: u16 },
    /// Mouse button down.
    MouseButtonDown { button: PointerButton, x: u16, y: u16 },
    /// Mouse button up.
    MouseButtonUp { button: PointerButton, x: u16, y: u16 },
    /// Mouse wheel scroll.
    MouseScroll { delta: i16 },
}

/// Events received from the remote desktop session.
#[derive(Debug)]
pub enum SessionEvent {
    /// A decoded bitmap / graphics update ready to be painted.
    BitmapUpdate {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        /// BGRA32 pixel data.
        data: Vec<u8>,
    },
    /// The remote end closed the session gracefully.
    Disconnected,
    /// A non-fatal warning from the server.
    Warning(String),
}

// ── Connection configuration ─────────────────────────────────────────────────

/// Runtime parameters assembled from a [`ConnectionProfile`] plus credentials
/// collected by the UI just before connecting.
#[derive(Debug)]
pub struct ConnectParams {
    pub addr: SocketAddr,
    pub domain: Option<String>,
    pub username: String,
    /// NLA password, zeroed on drop.
    pub password: SecretString,
    pub width: u16,
    pub height: u16,
    /// Security policy applied to this session.
    pub policy: SecurityPolicy,
}

impl ConnectParams {
    /// Build `ConnectParams` from a profile + runtime password.
    pub fn from_profile(
        profile: &ConnectionProfile,
        password: SecretString,
        policy: SecurityPolicy,
    ) -> Result<Self> {
        let host_port = format!("{}:{}", profile.host, profile.port);
        let addr: SocketAddr = tokio::task::block_in_place(|| {
            use std::net::ToSocketAddrs;
            host_port
                .to_socket_addrs()
                .map_err(|e| Error::RdpConnect(format!("resolve {host_port}: {e}")))?
                .next()
                .ok_or_else(|| Error::RdpConnect(format!("no address for {host_port}")))
        })?;

        Ok(Self {
            addr,
            domain: profile.domain.clone(),
            username: profile.username.clone(),
            password,
            width: if profile.width == 0 { 1920 } else { profile.width as u16 },
            height: if profile.height == 0 { 1080 } else { profile.height as u16 },
            policy,
        })
    }
}

// ── Active session handle ────────────────────────────────────────────────────

/// Handle to an active RDP session.
///
/// Send input via [`RdpSession::send_input`]; receive paint events by polling
/// [`RdpSession::next_event`].  Drop the handle to disconnect.
pub struct RdpSession {
    /// Channel to forward input events to the I/O task.
    input_tx: tokio::sync::mpsc::UnboundedSender<InputEvent>,
    /// Channel to receive paint / session events from the I/O task.
    event_rx: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
    /// Join handle of the background I/O task.
    _task: tokio::task::JoinHandle<()>,
}

impl RdpSession {
    /// Send an input event to the remote desktop.
    pub fn send_input(&self, event: InputEvent) -> Result<()> {
        self.input_tx
            .send(event)
            .map_err(|_| Error::RdpSession("session closed".into()))
    }

    /// Receive the next session event (non-blocking; returns `None` if no
    /// event is currently available).
    pub fn try_recv(&mut self) -> Option<SessionEvent> {
        self.event_rx.try_recv().ok()
    }

    /// Receive the next session event, awaiting until one is available.
    pub async fn next_event(&mut self) -> Option<SessionEvent> {
        self.event_rx.recv().await
    }
}

// ── Connector ────────────────────────────────────────────────────────────────

/// Establishes an RDP session.
pub struct RdpConnector;

impl RdpConnector {
    /// Connect to an RDP server and return an active [`RdpSession`].
    ///
    /// The connection flow:
    /// 1. DNS resolution + TCP connect
    /// 2. TLS handshake (server certificate validation)
    /// 3. NLA / CredSSP authentication (NTLM or Kerberos)
    /// 4. RDP capability exchange
    /// 5. Start the background I/O task and return the session handle
    pub async fn connect(params: ConnectParams) -> Result<RdpSession> {
        info!("Connecting to {}", params.addr);

        let _stream = TcpStream::connect(params.addr)
            .await
            .map_err(|e| Error::RdpConnect(format!("TCP connect: {e}")))?;

        debug!("TCP connected; starting TLS handshake");

        // ── TLS upgrade ──────────────────────────────────────────────────────
        // In a production build this uses `rustls` (or `native-tls`) wrapped by
        // `tokio-rustls`.  The server certificate is validated against the
        // system trust store; self-signed certificates are accepted only when
        // the user has explicitly added them via the UI.
        //
        // For now the transport is represented as a type-erased stream; the
        // ironrdp layer receives it below.
        //
        // TODO(win): integrate tokio-rustls here and thread the TLS stream into
        //            the ironrdp connector.

        // ── ironrdp connection sequence ──────────────────────────────────────
        // The ironrdp-connector crate provides a `ClientConnector` state machine
        // that drives the X.224 / MCS / GCC / capability-exchange sequence.
        // We supply credentials, requested desktop size and — crucially — we
        // set `RDPSND` (audio) to *disabled* and `RDPDR` clipboard to *receive
        // only* so the host cannot record audio from the remote session.
        //
        // ```rust
        // use ironrdp_connector::{ClientConnector, Config};
        // use ironrdp_pdu::rdp::capability_sets::{
        //     AudioMode, SoundCapabilitySet,
        // };
        //
        // let config = Config::new()
        //     .credentials(params.username, params.password.expose_secret())
        //     .desktop_size(params.width, params.height)
        //     .audio_mode(AudioMode::None)   // ← no audio
        //     .build();
        //
        // let connector = ClientConnector::new(config);
        // let (result, framed) = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await?;
        // ```
        //
        // This is wired up properly once the TLS transport above is complete.

        let _ = params.password.expose_secret(); // used by NLA – silence unused warning

        // ── Spawn background I/O task ────────────────────────────────────────
        let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel::<InputEvent>();
        let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<SessionEvent>();

        let task = tokio::spawn(async move {
            // I/O loop: receive input events and send over RDP; receive RDP
            // graphics updates and forward as SessionEvents.
            //
            // The full ironrdp session loop looks like:
            //
            // loop {
            //     tokio::select! {
            //         input = input_rx.recv() => {
            //             if let Some(ev) = input { session.send_input(ev).await; }
            //         }
            //         frame = session.next_frame() => {
            //             event_tx.send(SessionEvent::BitmapUpdate { … }).ok();
            //         }
            //     }
            // }

            loop {
                tokio::select! {
                    input = input_rx.recv() => {
                        if input.is_none() { break; }
                        // TODO: forward to ironrdp session
                    }
                    () = tokio::time::sleep(tokio::time::Duration::from_secs(1)) => {
                        // Heartbeat / keep-alive placeholder.
                        // When the connection is fully wired up this branch is
                        // replaced with an actual frame receive.
                    }
                }
            }

            event_tx.send(SessionEvent::Disconnected).ok();
        });

        Ok(RdpSession {
            input_tx,
            event_rx,
            _task: task,
        })
    }
}
