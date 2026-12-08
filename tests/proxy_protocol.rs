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
//! Phase 5: PROXY protocol encoding tests.

use std::net::SocketAddr;

use sedat::proxy::{encode_proxy_v1, encode_proxy_v2};

#[test]
fn proxy_v2_haproxy_compatible_shape() {
    let c: SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let s: SocketAddr = "198.51.100.2:9080".parse().unwrap();
    let b = encode_proxy_v2(c, s);
    assert_eq!(&b[0..12], b"\r\n\r\n\0\r\nQUIT\n");
    assert_eq!(b[12], 0x21);
    assert_eq!(b[13], 0x11);
}

#[test]
fn proxy_v1_line() {
    let c: SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let s: SocketAddr = "198.51.100.2:9080".parse().unwrap();
    let line = String::from_utf8(encode_proxy_v1(c, s)).unwrap();
    assert_eq!(line, "PROXY TCP4 192.0.2.1 198.51.100.2 12345 9080\r\n");
}
