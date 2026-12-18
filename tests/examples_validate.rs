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
//! Verify that all shipped default and example TOML configurations stay in sync
//! with the parser and validator.

use std::fs;
use std::path::PathBuf;

use sedat::config::parse_toml;

fn repo_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[test]
fn shipped_valid_configs_parse_cleanly() {
    for rel in [
        "assets/default_config.toml",
        "examples/config/good.toml",
        "examples/config/full.example.toml",
        "examples/acme_staging/sedat.toml",
        "examples/lab_ppc_at/config/sedat.toml",
        "examples/passthrough-fleet-telemetry.toml",
    ] {
        let text = repo_file(rel);
        parse_toml(&text).unwrap_or_else(|e| panic!("{rel} failed validation: {e}"));
    }
}

#[test]
fn shipped_invalid_example_fails_closed() {
    let text = repo_file("examples/config/bad_line_12.toml");
    assert!(
        parse_toml(&text).is_err(),
        "examples/config/bad_line_12.toml must fail validation"
    );
}
