# ACME trust profiles and test parity

Development candidate, not qualified for release. Local and public ACME endpoints use identical certificate chain, hostname and TLS signature verification. Native trust roots are used only when no exclusive bundle is configured. Private trust bundles must be explicitly configured and provisioned independently; never distribute private CA keys in the application or commit them. DNS webhooks use verified HTTPS and separate trust roots.

## Test environment requirements

- Independent isolated private PKI with offline roots, separate issuing intermediates, controlled trust distribution, revocation and rotation; separate identities and synthetic data, no production secrets.
- The same ACME order, DNS-01 validation, renewal and HTTPS transport as production. Actual authoritative DNS and authenticated webhook; never force challenge success. Use fresh .test names and isolated DNS; no production requests.
- Exact CA image/provider/version and configuration are to be independently qualified. No CA product or image is selected by this change.
- Set SEDAT_TEST_CONFIG to a reviewed lab configuration, SEDAT_TEST_NEGATIVE_DOMAIN to a fresh distinct unpublished .test name, and SEDAT_TEST_ISSUER_CA_BUNDLE to the trusted issuer bundle. Run scripts/ci_pebble_issue.sh locally after resource preflight. It executes a negative DNS challenge and a positive issuance plus verified TLS handshake. It does not prove complete production equivalence.
- The old automated convenience test is removed from hosted CI; an explicitly executed integration gate remains mandatory. No successful test may be inferred from its omission.

## Algorithm profile matrix

RSA and ECDSA classical interoperability, Ed25519/Ed448 where supported; ML-DSA-44/65/87 and all twelve standardized SLH-DSA variants for X.509 signature capability; ML-KEM-512/768/1024 key encapsulation (not certificate signature). Hybrid/composite profiles only with finalized applicable standards and verified interoperability. FN-DSA/HQC and other research profiles tracked separately, never auto-enabled. Distinguish CA issuer, leaf keys, CSR proof of possession, ACME account/JWS, TLS KEX, TLS certificate/handshake authentication, DNS and trust chain. Current rustls and instant-acme/rcgen capabilities are not equivalent to CA capability. In particular full PQ authentication and PQ ACME account/CSR support are unqualified. tls.require_pq_kex enforces a candidate KEX policy only, not full PQC. Existing classical compatibility must not be used as evidence for a protected production profile.

## Required further tests

Wrong CA, hostname, certificate signature, expiry, revoked chain (where applicable), HTTP refusal, missing/empty/invalid bundles, actual positive and negative DNS challenges, account and order/ARI renewal, exact negotiated KEX, peer signature profile and trust chain, no fallback, QUIC/TCP active and resumed connections before/after rotation, rollback rejection. Record exact binaries, toolchain, inputs, UTC, output and failures. No release qualification from unit tests or static checks.
