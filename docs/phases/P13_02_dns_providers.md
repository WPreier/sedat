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
# P13.2 – Multiple ACME DNS-01 providers

*SeDat — Sovereign European Application Platform*

## Summary

Extend the existing `DnsProvider` trait with a working **Cloudflare** API
implementation and a generic **webhook** provider. Default remains
`dns_provider = "file"` (staging / Pebble safe).

| Provider | Config | Secrets |
|----------|--------|---------|
| `file` | `acme.dns_file` | none |
| `cloudflare` | optional `acme.cloudflare_zone_id` | `SEDAT_CLOUDFLARE_API_TOKEN` or `acme.cloudflare_api_token` |
| `webhook` | `acme.dns_webhook_url` (required) | optional `SEDAT_DNS_WEBHOOK_BEARER` / `acme.dns_webhook_bearer` |

## Design

- Shared `DnsHttpTransport` for API calls; Hyper in production, mocks in unit tests.
- Cloudflare: walk domain labels to resolve zone → replace TXT at
  `_acme-challenge.<domain>` → cleanup deletes matching TXT ids.
- Webhook: `POST` JSON `{action, domain, fqdn, token?}`; expect 2xx.
- Validation fail-closed: cloudflare needs a token; webhook needs a URL.
- ACME directory default stays **`staging`**.

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib acme::dns -- --nocapture"
```
