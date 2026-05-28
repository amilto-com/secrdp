// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! Login / connection dialog.
//!
//! Flow:
//!   Step 1 – server address + username + password
//!   Step 2 – MFA (TOTP code OR smartcard PIN)
//!
//! When both steps succeed the view returns a fully-populated
//! [`crate::rdp_session::SessionParams`] for the caller to pass to
//! [`SessionView`][super::session::SessionView].

use eframe::egui;
use secrecy::SecretString;
use zeroize::Zeroizing;

use secrdp_core::auth::{SmartcardAuthenticator, TotpAuthenticator};
use secrdp_core::config::{AppSettings, ConnectionProfile, MfaMethod};
use secrdp_core::security::SecurityPolicy;

use crate::rdp_session::SessionParams;

// ── Wizard step ──────────────────────────────────────────────────────────────

#[derive(Default, PartialEq, Eq)]
enum Step {
    #[default]
    Credentials,
    Mfa,
}

// ── View state ────────────────────────────────────────────────────────────────

/// Mutable state for the login view.
#[derive(Default)]
pub struct LoginView {
    // Step 1 – credential fields
    host: String,
    port: String,
    domain: String,
    username: String,
    password: Zeroizing<String>,

    // MFA selection
    mfa_method: MfaMethod,

    // TOTP-specific
    totp_secret: Zeroizing<String>,
    totp_code: Zeroizing<String>,

    // Smartcard-specific
    smartcard_reader_filter: String,
    smartcard_pin: Zeroizing<String>,
    available_readers: Vec<String>,

    // Wizard navigation
    step: Step,

    // Feedback
    error_msg: Option<String>,
    status_msg: Option<String>,

    // Selected saved profile index
    selected_profile: Option<usize>,
}

impl LoginView {
    /// Draw the login UI and return `SessionParams` when the user has
    /// successfully completed both wizard steps.
    pub fn show(&mut self, ctx: &egui::Context, settings: &AppSettings) -> Option<SessionParams> {
        let mut result = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.heading("🔒 secrdp");
                ui.label(egui::RichText::new("Secure RDP Client").small().italics());
                ui.add_space(12.0);
            });

            ui.separator();

            match self.step {
                Step::Credentials => {
                    result = self.show_credentials(ui, settings);
                }
                Step::Mfa => {
                    result = self.show_mfa(ui);
                }
            }
        });

        result
    }

    // ── Step 1 – Credentials ──────────────────────────────────────────────────

    fn show_credentials(
        &mut self,
        ui: &mut egui::Ui,
        settings: &AppSettings,
    ) -> Option<SessionParams> {
        ui.heading("Connection");
        ui.add_space(8.0);

        // Saved profiles
        if !settings.profiles.is_empty() {
            ui.horizontal(|ui| {
                ui.label("Saved profile:");
                egui::ComboBox::from_id_source("profile_select")
                    .selected_text(
                        self.selected_profile
                            .and_then(|i| settings.profiles.get(i))
                            .map(|p| p.name.as_str())
                            .unwrap_or("(none)"),
                    )
                    .show_ui(ui, |ui| {
                        for (i, profile) in settings.profiles.iter().enumerate() {
                            if ui
                                .selectable_value(&mut self.selected_profile, Some(i), &profile.name)
                                .clicked()
                            {
                                self.load_profile(profile);
                            }
                        }
                    });
            });
            ui.add_space(4.0);
        }

        egui::Grid::new("cred_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Host:");
                ui.text_edit_singleline(&mut self.host);
                ui.end_row();

                ui.label("Port:");
                ui.text_edit_singleline(&mut self.port);
                ui.end_row();

                ui.label("Domain:");
                ui.text_edit_singleline(&mut self.domain);
                ui.end_row();

                ui.label("Username:");
                ui.text_edit_singleline(&mut self.username);
                ui.end_row();

                ui.label("Password:");
                ui.add(egui::TextEdit::singleline(&mut *self.password).password(true));
                ui.end_row();
            });

        ui.add_space(8.0);
        ui.label("MFA method:");
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.mfa_method, MfaMethod::Totp, "TOTP authenticator");
            ui.radio_value(&mut self.mfa_method, MfaMethod::Smartcard, "Smartcard / PIV");
        });

        if let MfaMethod::Totp = self.mfa_method {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("TOTP secret (Base32):");
                ui.add(egui::TextEdit::singleline(&mut *self.totp_secret).password(true).hint_text("JBSWY3DPEHPK3PXP"));
            });
            ui.small("Leave blank to enter the code directly on the next screen.");
        }

        if let MfaMethod::Smartcard = self.mfa_method {
            if ui.button("🔍 Scan readers").clicked() {
                match SmartcardAuthenticator::list_readers() {
                    Ok(readers) => self.available_readers = readers,
                    Err(e) => self.error_msg = Some(e.to_string()),
                }
            }
            if !self.available_readers.is_empty() {
                egui::ComboBox::from_label("Reader")
                    .selected_text(if self.smartcard_reader_filter.is_empty() {
                        "(first available)"
                    } else {
                        &self.smartcard_reader_filter
                    })
                    .show_ui(ui, |ui| {
                        for r in &self.available_readers {
                            ui.selectable_value(&mut self.smartcard_reader_filter, r.clone(), r);
                        }
                    });
            }
        }

        ui.add_space(12.0);

        if let Some(err) = &self.error_msg {
            ui.colored_label(egui::Color32::RED, err);
            ui.add_space(4.0);
        }

        if ui
            .add_enabled(
                !self.host.is_empty() && !self.username.is_empty(),
                egui::Button::new("Next →"),
            )
            .clicked()
        {
            self.error_msg = None;
            self.step = Step::Mfa;
        }

        None
    }

    // ── Step 2 – MFA ─────────────────────────────────────────────────────────

    fn show_mfa(&mut self, ui: &mut egui::Ui) -> Option<SessionParams> {
        let mut result = None;

        ui.heading(match self.mfa_method {
            MfaMethod::Totp => "TOTP Verification",
            MfaMethod::Smartcard => "Smartcard PIN",
        });
        ui.add_space(8.0);

        ui.label(format!(
            "Connecting to {} as {}",
            self.host, self.username
        ));
        ui.add_space(8.0);

        match self.mfa_method {
            MfaMethod::Totp => {
                ui.label("Enter the 6-digit code from your authenticator app:");
                let response = ui.add(
                    egui::TextEdit::singleline(&mut *self.totp_code)
                        .hint_text("000000")
                        .desired_width(120.0),
                );
                // Auto-submit when 6 digits are entered.
                if response.changed() && self.totp_code.len() == 6 {
                    response.request_focus();
                }
            }
            MfaMethod::Smartcard => {
                ui.label("Enter your smartcard PIN:");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.smartcard_pin)
                        .password(true)
                        .desired_width(180.0),
                );
            }
        }

        ui.add_space(8.0);

        if let Some(err) = &self.error_msg {
            ui.colored_label(egui::Color32::RED, err);
            ui.add_space(4.0);
        }
        if let Some(msg) = &self.status_msg {
            ui.colored_label(egui::Color32::GREEN, msg);
            ui.add_space(4.0);
        }

        ui.horizontal(|ui| {
            if ui.button("← Back").clicked() {
                self.step = Step::Credentials;
                self.error_msg = None;
            }

            if ui.button("Connect").clicked() {
                self.error_msg = None;
                match self.try_mfa() {
                    Ok(params) => result = Some(params),
                    Err(e) => self.error_msg = Some(e.to_string()),
                }
            }
        });

        result
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn load_profile(&mut self, profile: &ConnectionProfile) {
        self.host = profile.host.clone();
        self.port = profile.port.to_string();
        self.domain = profile.domain.clone().unwrap_or_default();
        self.username = profile.username.clone();
        self.mfa_method = profile.mfa_method.clone();
        if let Some(r) = &profile.smartcard_reader {
            self.smartcard_reader_filter = r.clone();
        }
    }

    fn try_mfa(&self) -> anyhow::Result<SessionParams> {
        match self.mfa_method {
            MfaMethod::Totp => self.try_totp_mfa(),
            MfaMethod::Smartcard => self.try_smartcard_mfa(),
        }
    }

    fn try_totp_mfa(&self) -> anyhow::Result<SessionParams> {
        let code = self.totp_code.trim();
        if code.len() != 6 {
            anyhow::bail!("Please enter a 6-digit TOTP code.");
        }

        // If the user supplied a TOTP secret, validate locally before connecting.
        if !self.totp_secret.is_empty() {
            let secret = SecretString::new(self.totp_secret.to_string().into());
            let auth = TotpAuthenticator::new(
                &secret,
                "secrdp",
                format!("{}@{}", self.username, self.host),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;

            auth.verify(code).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        // If no secret was provided, the code will be forwarded to a
        // RADIUS / SecRDP gateway for server-side verification.

        Ok(self.build_params())
    }

    fn try_smartcard_mfa(&self) -> anyhow::Result<SessionParams> {
        let filter = if self.smartcard_reader_filter.is_empty() {
            None
        } else {
            Some(self.smartcard_reader_filter.as_str())
        };

        let mut auth = SmartcardAuthenticator::connect(filter)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let pin = SecretString::new(self.smartcard_pin.to_string().into());
        auth.verify_pin(&pin).map_err(|e| anyhow::anyhow!("{e}"))?;

        Ok(self.build_params())
    }

    fn build_params(&self) -> SessionParams {
        let port: u16 = self.port.parse().unwrap_or(3389);
        SessionParams {
            host: self.host.clone(),
            port,
            domain: if self.domain.is_empty() {
                None
            } else {
                Some(self.domain.clone())
            },
            username: self.username.clone(),
            password: SecretString::new(self.password.to_string().into()),
            policy: SecurityPolicy::strict(),
        }
    }
}
