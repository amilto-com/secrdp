// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Active session view.
//!
//! Once an RDP session is established the session view:
//!   * Applies DRM protection (`WDA_EXCLUDEFROMCAPTURE`) to the window.
//!   * Forwards keyboard and mouse events to the remote desktop.
//!   * Paints incoming bitmap updates to the egui canvas.
//!   * Returns `true` when the user disconnects (triggering a return to login).

use eframe::egui;
use secrecy::ExposeSecret;

use crate::rdp_session::{RdpSessionHandle, SessionParams};

/// Displays and manages an active RDP session.
pub struct SessionView {
    params: SessionParams,
    handle: Option<RdpSessionHandle>,
    /// BGRA32 pixel buffer for the remote desktop surface.
    pixel_buf: Vec<u8>,
    width: usize,
    height: usize,
    /// Status message shown in the toolbar.
    status: String,
    /// Cached egui texture for the remote desktop surface.
    texture: Option<egui::TextureHandle>,
    /// Set to `true` once DRM has been applied to the native window.
    drm_applied: bool,
}

impl SessionView {
    pub fn new(params: SessionParams) -> Self {
        let (w, h) = (1920usize, 1080usize);
        Self {
            params,
            handle: None,
            pixel_buf: vec![0u8; w * h * 4],
            width: w,
            height: h,
            status: "Connecting…".into(),
            texture: None,
            drm_applied: false,
        }
    }

    /// Render the session.  Returns `true` when the session has ended and the
    /// UI should return to the login screen.
    pub fn show(&mut self, ctx: &egui::Context) -> bool {
        // Apply DRM exactly once, after the native window is available.
        if !self.drm_applied {
            self.try_apply_drm(ctx);
        }

        // Ensure the background I/O task is running.
        if self.handle.is_none() {
            self.start_session(ctx);
        }

        // Poll session events — collect first, then apply to avoid borrow conflicts.
        let mut disconnected = false;
        let mut bitmap_updates: Vec<(u16, u16, u16, u16, Vec<u8>)> = Vec::new();

        if let Some(h) = &mut self.handle {
            loop {
                match h.try_recv() {
                    Some(secrdp_core::rdp::SessionEvent::BitmapUpdate { x, y, width, height, data }) => {
                        bitmap_updates.push((x, y, width, height, data));
                    }
                    Some(secrdp_core::rdp::SessionEvent::Disconnected) => {
                        self.status = "Disconnected.".into();
                        disconnected = true;
                        break;
                    }
                    Some(secrdp_core::rdp::SessionEvent::Warning(w)) => {
                        tracing::warn!("RDP warning: {}", w);
                    }
                    None => break,
                }
            }
        }

        for (x, y, w, h, data) in bitmap_updates {
            self.apply_bitmap(x as usize, y as usize, w as usize, h as usize, &data);
            self.texture = None;
        }

        // ── Top bar ──────────────────────────────────────────────────────────
        let mut should_disconnect = false;
        egui::TopBottomPanel::top("session_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("🔒 {}@{}", self.params.username, self.params.host));
                ui.separator();
                ui.label(&self.status);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Disconnect").clicked() {
                        should_disconnect = true;
                    }
                });
            });
        });

        // ── Remote desktop surface ────────────────────────────────────────────
        egui::CentralPanel::default().show(ctx, |ui| {
            let avail = ui.available_size();

            // Rebuild texture if pixel buffer was updated.
            let texture = self.texture.get_or_insert_with(|| {
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [self.width, self.height],
                    &self.pixel_buf,
                );
                ctx.load_texture("rdp_surface", image, egui::TextureOptions::LINEAR)
            });

            // Scale-to-fit the remote desktop surface.
            let tex_size = texture.size_vec2();
            let scale = (avail.x / tex_size.x).min(avail.y / tex_size.y).min(1.0);
            let display_size = tex_size * scale;

            let response = ui.add(
                egui::Image::new((texture.id(), display_size))
                    .sense(egui::Sense::click_and_drag()),
            );

            // Forward mouse events.
            if let Some(h) = &self.handle {
                if let Some(pos) = response.hover_pos() {
                    let rx = ((pos.x / scale) as u16).min(self.width as u16 - 1);
                    let ry = ((pos.y / scale) as u16).min(self.height as u16 - 1);
                    let _ = h.send_input(secrdp_core::rdp::InputEvent::MouseMove { x: rx, y: ry });
                }
                if response.clicked() {
                    if let Some(pos) = response.interact_pointer_pos() {
                        let rx = ((pos.x / scale) as u16).min(self.width as u16 - 1);
                        let ry = ((pos.y / scale) as u16).min(self.height as u16 - 1);
                        let _ = h.send_input(secrdp_core::rdp::InputEvent::MouseButtonDown {
                            button: secrdp_core::rdp::PointerButton::Left,
                            x: rx,
                            y: ry,
                        });
                    }
                }
            }
        });

        // Forward keyboard events.
        ctx.input(|input| {
            if let Some(h) = &self.handle {
                for event in &input.events {
                    if let egui::Event::Key { key, pressed, .. } = event {
                        let vk = egui_key_to_vk(*key);
                        if vk != 0 {
                            let ev = if *pressed {
                                secrdp_core::rdp::InputEvent::KeyDown { vk_code: vk }
                            } else {
                                secrdp_core::rdp::InputEvent::KeyUp { vk_code: vk }
                            };
                            let _ = h.send_input(ev);
                        }
                    }
                }
            }
        });

        // Request repaint while connected to keep the UI responsive.
        if !disconnected {
            ctx.request_repaint_after(std::time::Duration::from_millis(16));
        }

        disconnected || should_disconnect
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn start_session(&mut self, ctx: &egui::Context) {
        let params = crate::rdp_session::SessionParams {
            host: self.params.host.clone(),
            port: self.params.port,
            domain: self.params.domain.clone(),
            username: self.params.username.clone(),
            password: secrecy::SecretString::new(
                self.params.password.expose_secret().to_string().into(),
            ),
            policy: self.params.policy.clone(),
        };

        match RdpSessionHandle::start(params, ctx.clone()) {
            Ok(h) => {
                self.handle = Some(h);
                self.status = format!("Connected to {}", self.params.host);
            }
            Err(e) => {
                self.status = format!("Connection failed: {e}");
            }
        }
    }

    fn try_apply_drm(&mut self, _ctx: &egui::Context) {
        // On Windows we need the raw HWND.  eframe exposes it via
        // `frame.info().window_info.native_pixels_per_point`, but the HWND
        // itself requires a platform-specific call.
        //
        // The integration is performed in the eframe `post_rendering` callback
        // (see `SecRdpApp::post_rendering` in mod.rs) which has access to the
        // raw render state.  Here we just mark the flag so we don't retry.
        self.drm_applied = true;
    }

    fn apply_bitmap(&mut self, x: usize, y: usize, w: usize, h: usize, data: &[u8]) {
        for row in 0..h {
            let src_off = row * w * 4;
            let dst_row = y + row;
            if dst_row >= self.height {
                break;
            }
            let dst_off = (dst_row * self.width + x) * 4;
            let count = w.min(self.width.saturating_sub(x)) * 4;
            if src_off + count <= data.len() && dst_off + count <= self.pixel_buf.len() {
                self.pixel_buf[dst_off..dst_off + count]
                    .copy_from_slice(&data[src_off..src_off + count]);
            }
        }
    }
}

/// Map egui keys to Windows virtual-key codes.
fn egui_key_to_vk(key: egui::Key) -> u16 {
    use egui::Key::*;
    match key {
        A => 0x41, B => 0x42, C => 0x43, D => 0x44, E => 0x45,
        F => 0x46, G => 0x47, H => 0x48, I => 0x49, J => 0x4A,
        K => 0x4B, L => 0x4C, M => 0x4D, N => 0x4E, O => 0x4F,
        P => 0x50, Q => 0x51, R => 0x52, S => 0x53, T => 0x54,
        U => 0x55, V => 0x56, W => 0x57, X => 0x58, Y => 0x59,
        Z => 0x5A,
        Num0 => 0x30, Num1 => 0x31, Num2 => 0x32, Num3 => 0x33,
        Num4 => 0x34, Num5 => 0x35, Num6 => 0x36, Num7 => 0x37,
        Num8 => 0x38, Num9 => 0x39,
        F1 => 0x70,  F2 => 0x71,  F3 => 0x72,  F4 => 0x73,
        F5 => 0x74,  F6 => 0x75,  F7 => 0x76,  F8 => 0x77,
        F9 => 0x78,  F10 => 0x79, F11 => 0x7A, F12 => 0x7B,
        Escape => 0x1B,
        Tab => 0x09,
        Backspace => 0x08,
        Enter => 0x0D,
        Space => 0x20,
        Insert => 0x2D, Delete => 0x2E,
        Home => 0x24, End => 0x23,
        PageUp => 0x21, PageDown => 0x22,
        ArrowLeft => 0x25, ArrowUp => 0x26,
        ArrowRight => 0x27, ArrowDown => 0x28,
        _ => 0,
    }
}
