// Copyright 2026 Wolfgang Preier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! SeDat — Sovereign European Application Platform.
//!
//! High-security reverse-proxy edge; companion to [Seda](https://github.com/WPreier/seda).
//!
//! Manufacturer: Ing. Wolfgang Preier (Penguin Power Communication,
//! <https://ppc.at>, <preier@ppc.at>). Co-author: Cursor (Auto / Composer).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod acme;
pub mod admin;
pub mod audit;
pub mod config;
pub mod embed;
pub mod hardening;
pub mod limits;
pub mod logging;
pub mod proxy;
pub mod tls;

/// HTTP/3 experimental module (feature `http3`).
pub mod http3;

/// Crate version from Cargo.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded default 404 HTML body.
pub const DEFAULT_404_HTML: &str = include_str!("../assets/404.html");

/// Embedded default configuration TOML.
pub const DEFAULT_CONFIG_TOML: &str = include_str!("../assets/default_config.toml");
