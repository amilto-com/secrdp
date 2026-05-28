// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! egui application shell.

mod login;
mod session;

use eframe::egui;
use secrdp_core::config::AppSettings;

use login::LoginView;
use session::SessionView;

/// Top-level application state.
pub struct SecRdpApp {
    settings: AppSettings,
    view: AppView,
}

enum AppView {
    Login(LoginView),
    Session(SessionView),
}

impl SecRdpApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let settings = AppSettings::load(
            &dirs_next::config_dir()
                .unwrap_or_default()
                .join("secrdp")
                .join("settings.toml"),
        )
        .unwrap_or_default();

        Self {
            settings,
            view: AppView::Login(LoginView::default()),
        }
    }
}

impl eframe::App for SecRdpApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        match &mut self.view {
            AppView::Login(login) => {
                if let Some(params) = login.show(ctx, &self.settings) {
                    let sv = SessionView::new(params);
                    self.view = AppView::Session(sv);
                }
            }
            AppView::Session(sess) => {
                if sess.show(ctx) {
                    // User disconnected; return to login.
                    self.view = AppView::Login(LoginView::default());
                }
            }
        }
    }
}
