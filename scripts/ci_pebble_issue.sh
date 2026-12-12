#!/usr/bin/env bash
# Copyright 2026 Wolfgang Preier
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# Run only in the authorized, isolated CA/DNS laboratory.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
: "${SEDAT_TEST_CONFIG:?explicit lab config required}"
: "${SEDAT_TEST_NEGATIVE_DOMAIN:?fresh unpublished .test name required}"
: "${SEDAT_TEST_ISSUER_CA_BUNDLE:?explicit issuer roots required}"
cargo test --locked --test pebble_issue -- --ignored --nocapture
