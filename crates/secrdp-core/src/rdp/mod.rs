// SPDX-License-Identifier: EUPL-1.2
// Copyright © 2026 AMILTO SARL

//! RDP connector and session abstraction.

pub mod connector;

pub use connector::{RdpConnector, RdpSession, SessionEvent, InputEvent, PointerButton};
