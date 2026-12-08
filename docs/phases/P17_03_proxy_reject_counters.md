<!--
Copyright 2026 Wolfgang Preier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->
# P17.3 – Prometheus `sedat_proxy_reject_total`

*SeDat — Sovereign European Application Platform*

## Summary

Pre-HTTP inbound PROXY rejects already emit JSONL `proxy_reject` (T1/T12).
Scrapers need counters without log parsing.

**Fix:** `AuditSink::emit_proxy_reject` always increments fixed-cardinality
`sedat_proxy_reject_total{reason,stage}` (even when JSONL is off).

```text
# TYPE sedat_proxy_reject_total counter
sedat_proxy_reject_total{reason="untrusted_or_disabled",stage="plaintext"} 0
…
```

Unknown reason/stage map to `other`.

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- proxy_reject_counters metrics_expose_proxy_reject --nocapture"
```
