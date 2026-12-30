# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.16] - 2026-12-29

### Changed

- **Test, Coverage & Mutation Runner Standardization (`cargo-nextest`)**:
  - Added `.config/nextest.toml` (`default` retry/fail-fast profile and `mutants` zero-retry profile) and `.cargo/mutants.toml` (`test_tool = "nextest"`).
  - Switched CI test (`--all-features` and default `[]`), coverage (`cargo llvm-cov nextest`), and weekly `cargo-mutants` sweep workflows to `cargo-nextest` via prebuilt binaries (`taiki-e/install-action`), while keeping `cargo test --doc --all-features`.
  - Updated `AGENTS.md` verification checklist to match the `cargo-nextest` pipeline.
- **Dependency & Actions Updates**:
  - Includes updated Rust dependencies (`rand 0.10.5`, `serde 1.0.230`, `tokio 1.54.2`, `ahash 0.8.17`, `actix-web 4.23.1`, `jsonschema 0.66.1`) and updated GitHub Actions pins from `main`.

## [0.3.15] - 2026-12-10

### Changed

- **Dependency & Security Updates**:
  - Upgraded `serde_json` to `1.0.157` (resolving `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, and `RUSTSEC-2026-0659`), `actix-web` to `4.21.0`, `http` to `1.6.0`, `sha2` to `0.11.3`, `rand` to `0.10.4`, `zeroize` to `1.9.2`, `ahash` to `0.8.16`, `rustls-webpki` to `0.103.17`, `webpki-roots` to `1.0.12`, `rustls-pki-types` to `1.16.0`, and dev-dependency `jsonschema` to `0.64.1`.
  - Updated GitHub Actions workflow dependencies.

## [0.3.14] - 2026-11-28

### Added

- **`SealedBox` Key Generation, Hex Export & Strict AAD Decryption** (`src/sealed.rs`):
  - Added `SealedBox::generate` (fills a fresh 256-bit AES-GCM key using `rand::rng().fill_bytes`) and `SealedBox::to_hex` (exports the key as a 64-character lowercase hex string wrapped in `zeroize::Zeroizing<String>`).
  - Added `SealedBox::open_strict_with_aad` and `SealedBox::open_string_strict_with_aad`, returning `zeroize::Zeroizing` plaintexts while keeping `open_with_aad` and `open_string_with_aad` intact for legacy migration callers.
- **Dedicated SSRF-Safe HTTP Client Builder** (`src/ssrf.rs`):
  - Added `SsrfFilter::build_http_client(&self, connect_timeout, timeout) -> Result<reqwest::Client, SsrfError>`, constructing a `reqwest::Client` pinned to `SsrfDnsResolver` with `Policy::none()`, `.no_proxy()`, `.use_rustls_tls()`, and explicit connect and request timeouts.

### Fixed

- **Clippy Lint Compatibility on Newer Rust Toolchains** (`src/kernels/nsid_bytes.rs`):
  - Simplified the trailing boolean return in `is_valid_nsid` to satisfy `clippy::needless_bool` on `rustc 1.100.0`.

### Security

- **`SealedBox` Memory Zeroization & Strict Envelope Enforcement** (`src/sealed.rs`):
  - Derived `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop` on `SealedBox` so key material is wiped on drop and on explicit zeroization.
  - Enforced the `enc:v1:` envelope prefix (`CryptoError::InvalidEnvelope` on missing prefix) and exact AAD verification without empty-AAD fallback in `open_strict_with_aad` and `open_string_strict_with_aad`, preventing unsealed plaintext passthrough and AAD downgrade attacks.
- **Dependency Security Advisories & Minimum Floors** (`Cargo.toml`, `Cargo.lock`):
  - Bumped minimum dependency floors in `Cargo.toml` for `tokio` to `1.53.3` (`RUSTSEC-2026-0386`) and `url` to `2.5.9` (`RUSTSEC-2026-0592`), and updated `Cargo.lock` (`url`, `actix-http`, `quinn-udp`) to remediate `RUSTSEC-2026-0552`, `RUSTSEC-2026-0553`, `RUSTSEC-2026-0554`, and `RUSTSEC-2026-0538`.

## [0.3.13] - 2026-11-10

### Fixed

- **Formal Verification & Clock-Skew Leeway Direction in Access JWT Validation** (`src/kernels/service_auth_bytes.rs`, `src/verification/verus_kernels.rs`, `src/integrations/validator.rs`):
  - Added dual-representation Verus/rustc kernel `is_access_jwt_exp_valid`, specification `spec_is_access_jwt_exp_valid`, and deductive proof `theorem_access_jwt_exp_window_strict`.
  - Fixed inverted clock-skew leeway arithmetic in `OAuthRequestValidator::verify_access_jwt_parts` (`now_secs >= exp + leeway` instead of `now_secs - leeway >= exp`).
- **Service Auth Claim & DID Syntax Enforcement** (`src/service_auth.rs`, `src/identity.rs`):
  - Required `iss`, `exp`, and `aud` (when `expected_audiences` is non-empty) in `verify_service_jwt_claims`.
  - Tightened `is_valid_service_did` and `IdentityResolver::validate_did_syntax` to reject extra colons in `did:plc:`, allow `%3A`/`%3a` ports in `did:web:`, reject `"."`/`".."` and empty path segments, and trim whitespace in `resolve_did_plc` and `resolve_did_web`.
- **IPv6 Literal SSRF Enforcement** (`src/ssrf.rs`):
  - Matched `url::Host::Ipv4` and `url::Host::Ipv6` in `SsrfFilter::validate_url`, `resolve_and_pin`, and `build_pinned_client` so bracketed IPv6 literals (`[::1]`, `[::ffff:169.254.169.254]`, `[fc00::1]`) are validated directly.
- **DPoP Clock Override, Canonical Base64url JWK Decoding, Pruner Lifecycle & Single-Flight Locks** (`src/dpop.rs`, `src/client.rs`):
  - Respected `now_override` when computing `expires_at` for replay cache admission in `DPoPVerifier::verify_proof` and `verify_proof_deferred`, and enforced canonical base64url encoding in `JwkEc::to_verifying_key`.
  - Used `Arc::downgrade` (`Weak`) in `AtprotoOAuthClientBuilder::build` so the background state-store pruner task terminates when the client drops, and pruned only idle entries (`Arc::strong_count == 1`) in `RefreshSingleFlight::lock_for`.

## [0.3.12] - 2026-11-03

### Added

- **Connection-Pooled SSRF-Safe DNS Resolver (`SsrfDnsResolver`)** (`src/ssrf.rs`):
  - Implemented `reqwest::dns::Resolve` on `SsrfDnsResolver` with bounded (`MAX_PINNED_HOSTS = 1024`) host-to-IP pinning and in-resolver Verus `ip_filter` validation.
  - Added `SsrfFilter::pooled_client` and `SsrfFilter::dns_resolver`, and updated `SsrfFilter::build_pinned_client` to reuse shared connection-pooled `reqwest::Client` instances (`STRICT_POOLED_CLIENT` / `LOCALHOST_POOLED_CLIENT`) instead of initializing a new TLS config and connection pool per HTTP request.
- **CI Workflow Upgrade** (`.github/workflows/codeql.yml`): Upgraded `github/codeql-action` from `v3` (Node 20) to `v4.39.2` (Node 24).

## [0.3.11] - 2026-11-03

### Added

- **Formal Verification of ATProto Service Auth Multikey & Curve-to-JOSE-Alg Binding Kernels** (`src/kernels/service_auth_bytes.rs`, `src/verification/verus_kernels.rs`, `src/verification/kani_harnesses.rs`, `src/service_auth.rs`):
  - Extracted dual-representation Verus/rustc kernel `kernels::service_auth_bytes` (`is_compressed_sec1_tag`, `classify_multikey_header`, `multikey_sec1_offset`, `is_alg_bound_to_curve`, `is_service_jwt_exp_valid`, `classify_multikey_bytes`, `alg_id_from_str`) and wired `ServiceAuthVerifier` directly through the verified kernel.
  - Added 7 deductive Verus theorems (`theorem_multikey_varint_secp256k1_accepted`, `theorem_multikey_legacy_secp256k1_accepted`, `theorem_multikey_varint_p256_accepted`, `theorem_multikey_prefix_disambiguation_partition`, `theorem_multikey_wrong_len_rejected`, `theorem_no_cross_curve_alg_confusion`, `theorem_service_jwt_exp_window_monotonic`) verified over the shipped kernel (`60 verified, 0 errors`).
  - Added Kani bounded model-checking proof harness #9 (`proof_service_auth_multikey_and_curve_binding`) with 6 anti-vacuity reachability cover points (`63` total enforced cover tags).
- **Expanded Service Auth Test Suite & 90% CI Coverage Gate** (`src/service_auth.rs`, `.github/workflows/ci.yml`): Raised CI `cargo llvm-cov` gate from `80%` to `90%` line coverage and added exhaustive unit tests for `ServiceAuthVerifier`, `DidKeyCache` per-shard eviction, `P-256` (`ES256`) and cross-curve rejection, and `extract_bearer_token` bare-scheme rejection.

## [0.3.10] - 2026-11-03

### Added

- **ATProto Service Auth (`com.atproto.server.getServiceAuth`) Verification Engine** (`src/service_auth.rs`, `src/lib.rs`): Added `ServiceAuthVerifier`, `DidKeyCache` (64-shard bounded TTL cache with automatic invalidation on signature failure), `AtprotoVerifyingKey`, `ServiceJwtHeader`, `ServiceJwtClaims`, `is_valid_service_did`, `decode_multikey`, `encode_multikey_secp256k1`, `encode_multikey_p256`, `extract_bearer_token`, and `parse_service_jwt_claims_unverified` supporting both `ES256K` (`secp256k1`, 2-byte unsigned varint `[0xe7, 0x01]` and legacy 1-byte `0xe7`) and `ES256` (`P-256`, 2-byte unsigned varint `[0x80, 0x24]`) `#atproto` verification methods.
- **Coalesced Shared-Session Refresh (`AtprotoOAuthClient::refresh_shared_session`)** (`src/client.rs`): Added `refresh_shared_session(&tokio::sync::RwLock<OAuthSession>)` with double-checked single-flight rotation coalescing so concurrent tasks sharing an `OAuthSession` adopt the first caller's rotated credentials without replaying the consumed `refresh_token`, and bounded `RefreshSingleFlight` subject tracking to `4,096` entries.

## [0.3.9] - 2026-10-28

### Added

- **Confidential Client `private_key_jwt` Authentication** (`src/dpop.rs`, `src/client.rs`, `src/par.rs`, `src/integrations/axum.rs`, `src/integrations/actix.rs`): Implemented full RFC 7523 / ATProto OAuth profile `private_key_jwt` confidential-client authentication so server-side applications receive long-lived renewable refresh tokens instead of 14-day public-client grants.
  - Added `DPoPKey::public_client_jwk` and `DPoPKey::create_client_assertion` to mint ES256-signed `client_assertion` JWTs (`iss = sub = client_id`, `aud = issuer`, unique `jti`, 60s `exp`, and `kid` bound to the RFC 7638 JWK thumbprint).
  - Added `OAuthClientMetadata::with_client_key`, `OAuthClientMetadata::is_confidential`, and `OAuthClientMetadata::to_json_value` so Axum and Actix client-metadata endpoints automatically advertise `"token_endpoint_auth_method": "private_key_jwt"`, `"token_endpoint_auth_signing_alg": "ES256"`, and inline `"jwks"` when a client key is configured (falling back to `"none"` for public clients).
  - Wired `execute_par_request_with_client_key`, `AtprotoOAuthClient::initiate_login_with_scope`, `AtprotoOAuthClient::exchange_code`, and `AtprotoOAuthClient::refresh_session` to automatically attach `client_assertion_type` and a freshly signed `client_assertion` on PAR, code exchange, and refresh requests (including minting a fresh `jti` on `use_dpop_nonce` challenge retries).

## [0.3.8] - 2026-10-26

### Security

- **Transitive Cryptographic & Runtime Advisory Remediation** (`Cargo.toml`, `Cargo.lock`, `deny.toml`): Upgraded `crypto-bigint` to `0.7.10` (`RUSTSEC-2026-0387`), `ctutils` to `0.4.6` (`RUSTSEC-2026-0385`), `quinn-proto` to `0.11.19` (`RUSTSEC-2026-0338`, `RUSTSEC-2026-0340`, `RUSTSEC-2026-0343`), and `tokio` to `1.54.1` (`RUSTSEC-2026-0386`), and banned vulnerable prior releases in `deny.toml`.

## [0.3.7] - 2026-10-21

### Security

- **eMudhra Intermediate CA Compromise Mitigation** (`Cargo.toml`, `Cargo.lock`, `deny.toml`, `tests/emudhra_tls_distrust_tests.rs`): Enforced minimum versions `rustls-webpki >= 0.103.16` and `webpki-roots >= 1.0.10` in `[dependencies]` and banned vulnerable older releases (`rustls-webpki@<0.103.16`, `webpki-roots@<1.0.10`) in `deny.toml`. Ensures all outbound HTTPS connections (DID resolution, PDS discovery, PAR, token exchange, and DPoP requests) explicitly distrust the 8 compromised eMudhra intermediate CA SubjectPublicKeyInfos (`Error::CertDistrusted`) across both `emSign` and Sectigo `AAA Certificate Services` cross-signed chains, and removes `emSign ECC Root CA - G3` from bundled roots.

## [0.3.6] - 2026-10-18

### Added

- **Bare Handle `.bsky.social` Completion** (`src/identity.rs`): Added `DEFAULT_HANDLE_DOMAIN` (`"bsky.social"`), `normalize_handle_with_default_domain`, and `normalize_user_handle` so single-label handles (e.g. `alice` or `@alice`) automatically normalize to `alice.bsky.social` while preserving strict rejection of reserved single-label names (`localhost`, `local`, etc.), numeric literals, and invalid DNS label syntax. Also added `DidDocument::extract_primary_handle` to recover the primary claimed `at://` handle when resolving by DID.
- **Pre-Flight Login & Provider Preview** (`src/discovery.rs`, `src/client.rs`): Added `DiscoveredAuthEndpoints::pds_host()`, `DiscoveredAuthEndpoints::auth_server_host()`, `OAuthLoginPreview`, and `AtprotoOAuthClient::preview_login` to resolve a user's DID, handle, Personal Data Server (PDS) host, and OAuth Authorization Server host prior to PAR initiation for "Is this you? Continue to `<provider>`" confirmation flows.

## [0.3.5] - 2026-10-14

### Changed

- **Dependencies**: Upgraded `p256` (`0.14`), `sha2` (`0.11`), `hmac` (`0.13`), `base64` (`0.23`), `rand` (`0.10`), `url` (`2.5`), `reqwest` (`0.13`), `axum` (`0.8`), `http` (`1.4`), `tower` (`0.5`), `criterion` (`0.8`), and `proptest` (`1.11`), and updated MSRV to Rust `1.89`.

## [0.3.4] - 2026-10-10

### Changed

- **Dependabot Configuration**: Added `.github/dependabot.yml` configured with weekly checks and grouped PR updates for `cargo` and `github-actions` dependencies.

## [0.3.3] - 2026-10-07

Release cut so downstream crates (`skybase`, `skybouncer`) can consume the
pulled-up cryptographic primitives from crates.io rather than only from path
dependencies.

### Added

- **`sealed::SealedBox` authenticated-encryption primitive** (`src/sealed.rs`, #17):
  an authenticated-encryption helper consolidating the AEAD construction
  previously duplicated across downstream crates. Adds an optional `aes-gcm`
  dependency where the AES-GCM backend is selected.
- **`CryptoError` seal/open variants** (`src/error.rs`, #17): `Seal`, `Open`,
  `InvalidEnvelope`, and `Utf8` variants for the new primitive.
- **Security/test fixes**: pinned `kani-version` to `0.67.0` and cleared CodeQL
  alerts in `par.rs`, `sealed.rs`, and `crypto.rs`.

### Changed

- No breaking API changes: additive modules only.

## [0.3.2] - 2026-09-08

Mutation-sweep remediation release (the 2026-09-07 first scheduled sweep failed
two shards). The mutation-killer test effort itself surfaced **two latent
production bugs**, now fixed; plus test-suite hardening and the mutation
workflow fixes that made the sweep actionable.

### Fixed

- **Case-Sensitive Authorization Scheme in Axum/Actix Extractors** (mutation-sweep finding, **production bug**): `AuthenticatedUser` extractors accepted only exact `DPoP ` or exact `dpop ` prefixes — a `DpOp <token>` header (legal per RFC 7235 § 2.1: the auth-scheme token is case-insensitive, and the Tower middleware already handles it correctly) was rejected as an invalid scheme. Both extractors now parse the scheme token and compare `eq_ignore_ascii_case("DPoP")`. Killer tests present lowercase and mixed-case schemes in both frameworks.
- **`default_htu_from_uri` Did Not Canonicalize Default Ports on Absolute-Form URIs** (mutation-sweep finding, **production bug**): the absolute-form branch formatted `authority.as_str()` verbatim, retaining an explicit `:443`/`:80` — contradicting the function's own RFC 9449 § 4.2 contract (and its origin-form branch, which strips them). Benign for verification (the DPoP verifier re-normalizes both sides) but inconsistent for logs, proxies, and deployment hooks. The authority is now canonicalized (default ports stripped) on both branches; pinned by port-stripping killer tests for `https :443`, `http :80`, `:443`-on-http (custom, preserved), and custom ports.
- **Mutation Sweep `integrations` Shard Found Zero Mutants**: the shard filter was `--file src/integrations` — a *directory* — and cargo-mutants `--file` matches whole paths/globs, not directories (measured: `No mutants found under the active filters`, `mutants.json == []`, the kill-rate gate then crashed on the missing report). The filter is now the recursive glob `--file 'src/integrations/*.rs'` (176 mutants discovered), and the shard activates `--features axum,actix,tower` — without them the feature-gated framework modules' mutations are unviable-by-build and `mod.rs`/`validator.rs` mutants lose their killers (the framework test binaries never compile).
- **Mutation Gate Survivor Line Numbers**: the kill-rate gate printed `survivor: src/dpop.rs:None` because it read a top-level `line` field that does not exist in the cargo-mutants `Mutant` schema (line/column live under `.span.start`); the printer now reads the span so triage output names real locations.

### Added

- **Mutation-Killer Regression Tests (44 tests across `dpop.rs` + `integrations/`)**: the dpop shard measured a **60.7% kill rate** (53 surviving mutants) and the integrations shard — once its config was fixed — **33.3%** (86 survivors). Every survivor mapped to a genuine untested behavior; each is now pinned by a dedicated killer test:
  - `dpop.rs` (13 tests): `DPoPKey` equality semantics + scalar export round-trips (`to_bytes`/`to_bytes_b64` must round-trip the real private scalar); verifier builder effects (`with_max_clock_skew`, `with_max_proof_age` configured values actually observed, shared `with_replay_cache` visibility across verifiers, `with_replay_prevention` toggles, `replay_cache()`); exact temporal boundaries (`iat` at/beyond `now+skew`, proof age at/beyond `max_age`, `exp` at/beyond `now-skew`); two-phase replay admission (`ReplayAdmission` Display renders the bounded `jkt` prefix; `commit_replay_admission` double-commit is a detected replay); replay-cache sharding determinism, strict-`>` expiry boundary, `prune_expired`/`len`/`is_empty`/`clear` semantics; `Arc` nonce-source forwarding; nonce-source TTL/prune boundaries.
  - `integrations/` (31 tests): `AuthenticatedUser` borrowed + owned accessors, `with_scope`, zeroize-on-drop hygiene; `OAuthCallbackQuery` builder paths; `CnfClaim::jkt` accessor; `JwtAccessTokenValidator` kid routing (unknown kid with populated map does not fall back; kid-less token with multiple trusted keys fails), `with_expected_subject` enforcement, strict `nbf`/`exp` boundaries, array-audience matching in both directions, non-string audience rejection, required-scope enforcement; `InMemoryTokenValidator` full lifecycle (register/validate/revoke/prune/len/is_empty, `register_session` binds the session's real thumbprint, `expires_at == now` is expired); Tower `default_htu_from_uri` port canonicalization, non-HTTP(S) scheme rejection, success-response DPoP-Nonce attachment (full challenge handshake), service Debug impl; axum/actix lowercase + mixed-case scheme acceptance.

### Changed

- **Mutation Workflow Per-Shard Features**: `mutation.yml` shards now carry a `features` matrix field (empty for core shards, `--features axum,actix,tower` for integrations), keeping each shard's build matching the code it mutates.

## [0.3.1] - 2026-09-07

Documentation-truth audit release. No library code changes — every public claim
was re-verified against reality (all gates re-run and green), and every
stale claim corrected. See the audit notes per item below.

### Fixed

- **Documentation Drift (full audit, 7 findings)**: TEST_READY.md was stale wholesale (825 → 848 tests, 797 → 848 passed, 16 → 15 doc-tests with 1 intentionally `ignore`d, 87.95% → 87.98% coverage, "21 Verus obligations" → 69, "4/4 Kani harnesses" → 8/8, "7 symbolic harnesses" → 8, Tier 2: 126 → 127, suite arithmetic corrected to 353 tiers + 334 integration across 20 binaries + 161 unit = 848). TEST_INFRA.md tier counts corrected (125 → 127, 65 → 66). All figures re-measured from `cargo test`/`cargo llvm-cov` output.
- **README Quick-Start Version Pin**: `skyauth = "0.2"` → `"0.3"` (0.3.0 is published on crates.io, verified via the crates.io API); Kani harness count 7 → 8 with the complete harness list.
- **PRD Architecture Tree Omitted `src/kernels/`**: the 0.3.0 headline dual-representation kernel module was missing from the §4.1 tree; added, along with the kernel-bound Verus layer in the verification line.
- **PRD Milestone 7 & Roadmap Staleness**: v0.2.0 was listed as "hardening release in progress" (published 2026-08-30); §7.1/§7.3 named 0.3.0 as the target for `private_key_jwt` and client pooling — both shipped in 0.3.0 without those features; re-targeted to a future release and the publication record completed (0.1.0 / 0.2.0 / 0.3.0 dates).
- **CHANGELOG `private_key_jwt` Staleness**: the 0.3.0 "Removed" entry still claimed the feature was "planned for 0.3.0"; corrected to a future milestone (see PRD §7.3).

### Added

- **CI Default-Features Test Leg**: the 0.3.0 changelog entry "CI gained a default-features test leg" described a leg that did not exist in `ci.yml`. Added it now: `cargo test --all-targets` (no features) runs in the `test` job, protecting the `default = []` packaging contract (review L6) — the leg fails if a framework integration ever becomes a default dependency or a feature-gated test cfg breaks.
- **Feature-Matrix Clean Compile Under `-D warnings`**: the new leg immediately exposed a latent hygiene issue — `tests/framework_integration_tests.rs` and `tests/m4_adversarial_challenge_tests.rs` kept framework imports and mock helpers at the top level while all uses lived in feature-gated modules, producing dead-code/unused-import errors under any non-full feature combination with `-D warnings` (CI's global `RUSTFLAGS`). Both files now scope imports module-locally (each gated module imports exactly what it uses; mock helpers are `#[cfg(any(feature = "axum", feature = "actix"))]`), verified clean across the full matrix: no features, `axum`, `actix`, `tower`, and all-features — 848/848 tests pass on all combinations.
- **Audit Verification Record**: Kani anti-vacuity was re-verified with the exact CI gate command (`cargo kani -Z source-coverage --harness proof_ --coverage`): 8/8 harnesses verified, **31/31 cover properties SATISFIED, 0 UNSATISFIABLE** — no vacuous proofs. All 11 `kani::assume` sites audited as honest domain-bounds (each paired with bidirectional false-accept/false-reject parity assertions); both Verus `assume_specification` bindings confirmed postcondition-free, with the adapter≡core equivalence instead proven by the Kani refinement harnesses.

## [0.3.0] - 2026-09-05

### Added

- **Kernel-Bound Verus Verification Layer (48 obligations)**: new `src/kernels/` module extracts the pure security cores (IP restricted-range classification, constant-time equality, byte-level PKCE validation, HTU component assembly, NSID grammar) into dual-representation single-source files — plain rustc for shipping, `verus!`-wrapped with `ensures` contracts for verification (cfg-gated). `src/verification/verus_kernels.rs` `#[path]`-includes the shipped kernel source so deductive proofs bind to production code: 48 obligations verified (IPv4 full-range coverage theorems, IPv6 family theorems including mapped↔IPv4 reduction parity and 6to4 embedded-IPv4 parity, public non-vacuity witnesses). `scripts/run_verus.sh` now verifies both layers (21 standalone + 48 kernel-bound = 69 obligations).
- **Three New Kani Refinement Harnesses (7 total, up from 4)**: `proof_pkce_validator_refinement` (shipped byte-level PKCE validator ≡ formal spec over a bounded symbolic domain, including one-byte-violation position accuracy), `proof_ipv6_adapter_refinement` (std `Ipv6Addr` adapter ≡ segment core over the full symbolic 16-bit segment space — the IPv6 classifier previously had only concrete-vector tests), and `proof_jti_admission_bound` (the shipped `MAX_JTI_LENGTH` bound: empty reject, over-cap reject, at-cap admit).
- **Anti-Vacuity Tag Inventory Meta-Test** (`tests/verification_tag_inventory_tests.rs`): parses the harness sources at test time and enforces a bidirectional exact match between cover-tag literals in proofs and the tags enforced by the m6 `assert_all_covered` lists (57 tags as of this change). Tag counts are now generated and machine-checked — they cannot drift from the docs.
- **CI Kani Cover Gate**: measured that unsatisfied `kani::cover!` properties do NOT fail plain `cargo kani` (exit 0 on UNSATISFIABLE). The CI Kani job now runs with `--coverage` and a fail-closed gate step errors on any UNSATISFIABLE cover or missing summary.
- **MSRV CI Job**: `rust-version` raised honestly from 1.81 to 1.88 after measurement (`zeroize 1.9.0` requires Edition-2024 cargo, unreachable from 1.81; `actix-web 4.15` / `icu 2.3` require rustc ≥ 1.88). New CI job pins `cargo +1.88.0 check --locked --lib --all-features` and gates publish.

### Changed

- **Empty Default Feature Set + Slim Tokio** (review L6, **packaging**): `default = []` — CLI/library consumers no longer compile axum + actix-web + tower unconditionally; `tokio` is now minimal (`rt-multi-thread`, `net`, `time`, `sync`, `macros`) instead of `full`. Framework integrations are opt-in via their existing features; CI gained a default-features test leg.
- **DoH Resolver Hardened** (review L5): the standard resolver reuses a pooled client (`OnceLock`, previously a new client + TLS handshake per query), bounds the response body (64 KiB, the last unbounded network read), and treats non-2xx DoH responses as **resolver failures** instead of conflating them with "no records" (which previously masked upstream outages as negative answers).

### Removed

- **Dead Error Variants** (review L11): `TokenError::MissingCnf` (the `cnf` claim is structurally mandatory — a token without it fails deserialization) and `TokenError::UseDPoPNonce` (nonce challenges are handled transparently by the auto-retry paths).
- **Static `client_secret` Confidential-Client Mode** (review H1, **Breaking**): ATProto OAuth has no shared client secret — confidential clients authenticate with `private_key_jwt` (ES256 client assertions). The previous `OAuthClientMetadata::with_client_secret` path sent the static secret to a **user-selected** authorization server in the first PAR request, an unconditional credential-disclosure path for any malicious identity. `client_secret` is removed from `OAuthClientMetadata`, `with_client_secret`/`execute_par_request_with_credentials` are gone, and generated framework metadata now advertises `token_endpoint_auth_method: "none"` exclusively. `private_key_jwt` support remains a future milestone (see PRD §7.3).

### Fixed

- **`TokenResponse` Secret Hygiene** (review L8): the token-endpoint response struct previously derived unrestricted `Debug` (printing live access/refresh tokens in logs) with no zeroization; `Debug` now redacts credentials and the struct zeroizes on drop, with E0509-safe `into_parts()` owned accessors mirroring the `AuthenticatedUser` pattern.
- **PAR Error Extraction Deduplicated** (review L12): the identical OAuth error-field extraction block appeared three times in `par.rs`; factored into `parse_par_error_fields`.
- **RFC 9068 Access-Token Claims Completed + Stricter Validation** (review M5): `JwtAccessTokenClaims` now carries the RFC 9068 § 2.2 mandatory `client_id` (exposed to downstream policy), and mandatory `iat`/`jti` as non-optional fields — a wire token missing any of them is rejected at deserialization. The `iss` comparison is now **exact** (trailing-slash normalization previously accepted a differently-spelled issuer), and a token at exactly `now == exp` (+leeway) is expired (previously `now > exp` accepted the boundary instant).
- **Generated Client Metadata Omits Absent Optionals** (review M7): the axum/actix metadata helpers serialized `client_name: null` when unset — schema-invalid; absent optional fields are now omitted.
- **Specification-Drift Verification Hardened** (review M4): a successful upstream HTTP response with a **non-JSON payload** (proxy error page) now counts as unverified and fails strict verification (previously a `warn`); manifest coverage is **one-to-one** — every managed file must have a checksum entry (removing a manifest line no longer silently excludes a file); the success message accurately states that only the 3 ATProto lexicons have upstreams (RFC schemas are project-authored).
- **Publish Job Polls Check-Runs API** (review M8): the CodeQL wait previously polled the commit-status endpoint, which CodeQL (a check-runs workflow) never populates — an unpublished version would wait 15 minutes then fail. Now polls `check-runs` (with `checks: read`), and the GitHub release creation is explicitly bound to the verified commit SHA via `--target`.
- **Origin-Form HTU Failure Message Points to the Fix** (review M9): the fail-closed default HTU derivation (Host header is spoofable — documented security decision) now names `with_htu_override` in its diagnostics so deployments know the intended configuration path.
- **DID Syntax Tightened to Spec Grammar** (review #4/L2): `did:plc` identifiers must be exactly 24 lowercase alphanumeric characters (previously any ≥8-char string, allowing traversal payloads like `did:plc:x/../../admin` through URL construction); `did:web` rejects userinfo (`@`) re-parsing (`trusted.example@evil.example` previously re-targeted resolution), empty segments, and structurally-invalid identifiers, while remaining spec-legal for `%`-encoded path segments (test environments encode ephemeral ports that way).
- **Discovered AS Endpoints Must Be HTTPS** (review M6): `authorization_endpoint`, `token_endpoint`, and `pushed_authorization_request_endpoint` are validated as HTTPS, hierarchical, and free of embedded credentials before use — a non-HTTPS `authorization_endpoint` would be copied into the user-agent redirect exposing authorization codes. Loopback/localhost HTTP is permitted to mirror `allow_insecure_localhost` test-mode semantics.
- **State-Store Admission Cap + Default Pruning** (review H5/M2): per-shard admission cap (`SHARD_ADMISSION_CAPACITY` = 1024 × 64 shards) fails closed with `StoreError::CapacityExceeded` after an opportunistic expired-entry prune — a PAR-flood attacker cycling login initiations can no longer grow memory unboundedly. The high-level client now also spawns TTL pruning for its default in-memory store (builder-provided stores keep caller-owned lifecycle).
- **`spawn_pruning_task` Precondition Assertions** (review M10): zero `interval_duration` and runtime-absence now panic with clean messages naming the invariant instead of tripping internal tokio panics.
- **Server-Side Cache-Exhaustion Defenses** (review H5): (1) the Tower middleware now commits replay-cache admission **only after** server-nonce and access-token validation succeed — attacker-minted proofs for invented tokens can no longer consume replay-cache capacity before their own validation (new two-phase `DPoPVerifier::verify_proof_deferred` + `commit_replay_admission` API; commit-time replay detection and saturation map to 401/503 respectively); (2) bare unauthenticated traffic (no DPoP proof, no `Authorization` header) receives a static 401 **without** fresh nonce allocation; (3) a **challenge-issuance rate limiter** (`CHALLENGE_ISSUANCE_RATE_LIMIT` = 64/second default, configurable via `InMemoryServerNonceSource::with_issuance_rate_limit`) bounds the cost of unauthenticated floods across all issuance paths, mapped to 503 — legitimate clients can no longer be displaced by a pre-authentication flood. Regression tests: invalid-proof flood leaves the replay cache empty; bare unauthenticated requests never receive nonces; rate limiter fails closed within its window.
- **DPoP-Nonce Enforcement on Both Sides of the Wire** (review H2): the client now **rejects success responses to DPoP-authenticated requests that omit the `DPoP-Nonce` header** (new `DPoPError::ResponseMissingDpopNonce`) — previously it silently accepted them, degrading replay protection for subsequent requests (ATProto profile violation at PAR, token, refresh, and XRPC success paths, including auto-nonce retries). The Tower server middleware now **attaches a fresh `DPoP-Nonce` to every success response** when a nonce source is configured (nonce-source exhaustion maps to 503, consistent with replay-cache saturation). Mock fixtures updated to be profile-compliant; two regression tests pin both directions.
- **`OAuthSession` Deserialization Validates the Constructor Contract** (review #1/L1): the derived `Deserialize` bypassed `OAuthSession::new` validation entirely, so a compromised persistence round-trip could produce a session with `token_type: "Bearer"` (silently disabling the DPoP binding) or empty credentials. A hand-written `Deserialize` impl now re-applies the same invariants — DPoP token type, non-empty `sub`, non-empty `access_token` — and rejects tampered payloads with descriptive errors. Valid round-trips are unaffected; `AuthenticatedUser`'s fail-closed pattern is mirrored.
- **Refresh Invariants Restored** (review H4): refresh-token exchange now (1) **requires a non-empty `sub`** in the response — an empty `sub` is a protocol violation and no longer silently accepted; (2) **rejects scope expansion** (`TokenError::ScopeExpansion`) per RFC 6749 § 6 — privileges cannot silently accumulate; (3) **persists the returned scope atomically** with the rotated tokens (`rotate_tokens_with_scope`) so authorization decisions cannot use stale grants; and (4) **serializes refreshes per subject** (`RefreshSingleFlight`, mirroring `@atproto/oauth-client-node`'s per-DID `requestLock`) so concurrent callers never race the single-use refresh token. Test fixtures updated to echo the granted scope (a mock AS expanding scope on refresh is precisely the violation the client now refuses). Regression tests cover empty-`sub` rejection, expansion rejection, scope persistence, and upstream serialization (max concurrent refresh requests == 1).
- **DPoP Auto-Retry Restricted to Explicit `use_dpop_nonce` Challenges** (review H3): `send_dpop_request` no longer replays request bodies on any 400/401 that merely carries a `DPoP-Nonce` header (conforming Resource Servers attach one to *every* DPoP response). The client now retries only when the response is an explicit nonce challenge — `WWW-Authenticate: DPoP error="use_dpop_nonce"` (RFC 9449 § 8.4) or the JSON `error: "use_dpop_nonce"` body (dual-check mirroring the reference client) — so non-idempotent POST/PATCH/DELETE bodies can no longer execute twice on unrelated errors like `invalid_token`. Non-challenge error responses are reconstructed byte-for-byte and returned to the caller. Regression tests cover both directions.
- **SSRF Pinned Transport Ignores Environment Proxies** (review H6): `SsrfFilter::build_pinned_client` now calls `reqwest::ClientBuilder::no_proxy()`. Previously the pinned client honored `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`; with an HTTPS proxy the connection terminates at the proxy and the target hostname is sent via CONNECT, so proxy-side DNS — not the locally validated, pinned address — selected the destination, silently invalidating the socket pin and re-opening split-DNS/proxy-side rebinding paths. The standard DoH resolver (`StandardDnsResolver`) is also `no_proxy()` for the same trust-model reason. Regression test proves the pinned request succeeds with hostile proxy env set (and fails without the fix — verified by temporary revert).
- **Bounded System DNS Resolution** (review H6): the pre-resolution `tokio::net::lookup_host` inside `resolve_and_pin` is now wrapped in an explicit 5s timeout (matching the pinned client's connect timeout); previously it sat outside the reqwest timeout, letting a stalled resolver hang callers indefinitely.
- **DPoP `jti` Memory-Amplification Defense**: `verify_proof` now rejects proofs whose `jti` claim exceeds `MAX_JTI_LENGTH` (256 bytes) with the new `DPoPError::JtiTooLong` variant, bounding replay-cache key size against attacker-minted multi-kilobyte `jti` values (~1:1 memory amplification previously).
- **`expires_in` Overflow Fails Closed** (review L3): `OAuthSession::new` now rejects an `expires_in` whose `checked_add` overflows `SystemTime` instead of silently issuing a never-expiring local session; `rotate_tokens` clamps overflow to already-expired.
- **Formal Model Insert Divergence** (review M3): `OAuthStateTransitionModel::insert` now *replaces* a live pending entry (matching production `OAuthStateStore::insert_state_sync` `HashMap::insert` semantics) instead of rejecting re-insertion; the model previously could not refine the production store.
- **`HTU` Kernel Assembly**: `build_normalized_htu` assembles via byte concatenation with a manual decimal port renderer (no `format!`/`core::fmt` in the proof surface); component-level invariants (`invariants_hold`) are scheme-aware and byte-scanned (ASCII-exact for `?`/`#`), avoiding unicode-table scans that are unbounded under symbolic execution.

### Fixed

- **XRPC NSID Validation**: `send_xrpc_request` validates the NSID against the full ATProto NSID grammar (≤317 chars total, ≤63 per segment, ≥3 segments, digit-start authority segments legal, name segment letters/digits only with no leading digit or hyphen) and rejects path-traversal payloads (`../../admin`) with `TokenError::InvalidNsid` before URL construction. Validated against the upstream `bluesky-social/atproto` interop vectors.
- **`require_request_uri_registration` Enforcement**: `AuthorizationServerMetadata` now deserializes the field (defaulting to `true` on omission), and `validate_auth_server_capabilities` rejects an explicit `false` with `DiscoveryError::MissingRequestUriRegistration`, per the ATProto OAuth profile ("must not be false").
- **DPoP Nonce Saturation Error**: `DPoPServerNonceSource::generate_nonce` now returns `Result<String, DPoPError>`; nonce-cache capacity exhaustion returns `DPoPError::NonceCacheSaturated` (mapped to HTTP 503 by the Tower middleware) instead of an empty-string nonce. **Breaking**: custom `DPoPServerNonceSource` implementations must update `generate_nonce`'s signature.
- **`AuthenticatedUser` owned accessors**: `into_did()`, `into_access_token()`, `into_dpop_thumbprint()`, and `into_parts()` consume the user and return fields by value — the `Drop`/zeroization implementation forbids direct field moves (E0509), and these accessors provide the by-value escape hatch.

### Fixed

- **Mandatory Issuer & Audience Matching (fail closed)**: `JwtAccessTokenValidator::verify_token_sync` now **rejects every token** unless both `with_expected_issuer` and `with_expected_audience` have been configured, returning `IntegrationError::AuthFailed` (a validator-misconfiguration error). Previously, issuer and audience matching were opt-in: a validator without `with_expected_audience` accepted tokens carrying any `aud`, leaving the RFC 9068 § 4 cross-resource-server audience-confusion path open. Tokens whose `iss`/`aud` do not match the configured values are still rejected with `IssuerMismatch`/`AudienceMismatch`.
- **`ReplayCacheSaturated` maps to HTTP 503 in Tower middleware**: DPoP replay-cache capacity exhaustion is a server-side resource-exhaustion condition, not a defective client proof. The Tower layer now responds `503 Service Unavailable` (with `Retry-After: 1`) instead of `401 invalid_dpop_proof`, matching the documented semantics of `DPoPError::ReplayCacheSaturated`.
- **Default absolute DPoP `htu` derivation in Tower middleware**: the default `htu` is now reconstructed as an absolute URI from the trusted connection scheme, the request authority, and the path/query, instead of using the raw request-URI string. HTTP/1.1 origin-form targets (`/xrpc/foo`) behind proxies are reconstructed (default ports stripped per RFC 9449 § 4.2), and requests with no usable authority fail closed with `401 invalid_dpop_proof` rather than verifying against a path-only `htu`. `with_htu_override` continues to take precedence for servers whose public origin differs from the inbound authority.
- **`sync_specs.sh --verify` fails when upstream is unreachable**: a failed upstream fetch exits `3` (distinct from drift's `1`) and strict verification fails; `SYNC_SPECS_ALLOW_OFFLINE=1` accepts manifest-only verification for offline development. The escape hatch is driven by the exit code rather than function-local counters, so the offline path can no longer mask real drift.
- **Strict origin-port parsing in discovery**: `is_origin_only` parses explicit ports numerically, so leading-zero default-port spellings (`:0443`, `:0080`) and malformed ports (including trailing backslash) are rejected instead of slipping past the default-port check.
- **Protected-resource identifier strictness (RFC 9728)**: a `resource` value at the correct origin but carrying a path, query, or fragment is rejected with `ResourceMismatch` — origin-scoped resource identifiers must be bare origins.
- **Test-mode SSRF hostname blocking**: `allow_insecure_localhost(true)` now also keeps `.local` and `.localhost` hostname suffixes blocked (previously only `.internal` and metadata hosts were re-checked in test mode).
- **Protected-resource userinfo rejection (RFC 9728)**: a `resource` value carrying userinfo (`https://user:pass@host/`) is rejected with `ResourceMismatch`; origin comparison strips userinfo, so previously the credentials were silently ignored.
- **Mutation CI gate correctness**: the mutation sweep tolerates `cargo-mutants` exit codes 2 (missed mutants) and 3 (timeouts) so the kill-rate gate always runs, and the gate now parses the actual `outcomes.json` schema (`outcomes` array with `summary` classification, baseline scenarios excluded, survivor metadata read from `scenario["Mutant"]`) — the previous parser iterated top-level report keys and would crash.
- **`sync_specs.sh` fail-closed hardening**: a missing checksum manifest now fails `--verify` (manifest creation is reserved for `--generate-manifest`); `validate_json` fails when no JSON tool is available instead of accepting any non-empty file (which let `--sync` replace local specs with unvalidated payloads); `verify_specs` returns status 3 instead of exiting the shell; errexit is scoped so `format_json`/`generate_manifest` failures abort `--sync` before reporting success.
- **Kani SSRF harness acceptance-side proof**: the IPv4 harness now also proves that every permitted symbolic IPv4 is accepted by `SsrfFilter::validate_ip` (no false rejects), with a `public_ip_allowed` cover point.
- **CI workflow fixes**: the Mutation Sweep job name now references `matrix.shard.name` (the bare `matrix.shard` object rendered as garbage in the job name), and `actions/upload-artifact` is SHA-pinned like every other action reference.
- **m7 concurrency test now exercises the real single-use path**: the 50-task callback race drives `handle_callback` against a client sharing the test's `OAuthStateStore` (previously the test won `take_state` manually and called `handle_callback_with_entry`, bypassing the composed single-use path; the client also silently built its own state store).

### Documentation

- Corrected the Verus bootstrap description in `AGENTS.md` (pinned release, not latest), `TEST_INFRA.md` gate enumeration, `TEST_READY.md` execution command (`--all-features`) and test-count totals, `PRD.md` release checklist target (v0.2.0), and the `lib.rs` 6to4 doc wording (conditional on the embedded IPv4 address).

### Breaking Changes

- **`AuthorizationServerMetadata` gains `require_request_uri_registration`**: adding the field (defaulting to `true` on deserialization omission) breaks downstream struct literals, which must now set it. `validate_auth_server_capabilities` rejects an explicit `false`.
- **`AtprotoOAuthClientBuilder::build` rejects sub-second `state_ttl`**: `StoredStateEntry::expires_in_secs` truncates sub-second TTLs to zero (making entries appear instantly expired while the store still holds them); the builder now returns `TokenError::InvalidStateTtl` for non-whole-second durations.
- **`JwtAccessTokenValidator` requires expected issuer and audience**: validators built without `with_expected_issuer` and `with_expected_audience` reject all tokens with `IntegrationError::AuthFailed` instead of accepting them. Production validators were expected to configure both already (and the earlier presence checks rejected tokens with absent `iss`/`aud` claims); only call sites that relied on the permissive unset-configuration path are affected.
- **`DPoPServerNonceSource::generate_nonce` returns `Result`**: implementations must return `Result<String, DPoPError>`; saturation surfaces as `DPoPError::NonceCacheSaturated` instead of an empty string.

## [0.2.0] - 2026-08-30

### Added

- **Confidential Client Support (`client_secret_post`)**: `client_secret` is now automatically included in PAR, authorization-code exchange, and refresh-token requests (RFC 6749 § 2.3.1); `execute_par_request_with_credentials` exposes the same capability for custom credential parameters.
- **Tower `htu` Origin Override**: `OAuthAuthLayer::with_htu_override` / `OAuthAuthService::with_htu_override` reconstruct the absolute DPoP target URI for servers behind reverse proxies receiving origin-form request targets.
- **Single-Use Server Nonces**: `InMemoryServerNonceSource::with_single_use` enforces strict RFC 9449 § 8 semantics by atomically consuming nonces on first successful verification.
- **6to4 (`2002::/16`) and Teredo (`2001::/32`) SSRF Filtering**: Deprecated tunneling addresses are rejected. 6to4 addresses additionally re-evaluate the embedded IPv4 address, mirrored in the formal spec models (Verus/Kani equivalence).

### Fixed

- **SSRF Hostname Blocking in Test Mode**: `allow_insecure_localhost(true)` no longer disables cloud-metadata and `.internal` hostname blocking; only explicit loopback targets are exempted.
- **Bare `localhost` Hostname Blocked**: `is_blocked_hostname` now rejects `localhost` explicitly (previously only matched via IP checks).
- **Refresh Scope Revalidation**: Refresh responses whose scope drops the mandatory `atproto` scope are rejected, preventing silent scope narrowing on rotation.
- **Rotate-Time Zeroization**: `OAuthSession::rotate_tokens` zeroizes outgoing access/refresh tokens in memory before replacing them.
- **Redacted Debug for `ParParameters`**: `client_assertion` no longer leaks through `Debug` output.
- **Client Error-Deduplication**: Token endpoint request handling consolidated into a single shared routine with unified OAuth error-field parsing.

### Documentation

- `DPoPKey` documents the `ecdsa` crate's `ZeroizeOnDrop` guarantee for the private scalar and the sensitivity of string exports.
- `rust-version = "1.81"` MSRV declared in `Cargo.toml`.

### Breaking Changes

- **`DPoPKey` private-key exports return `Zeroizing` buffers**: `DPoPKey::to_bytes()` now returns `Zeroizing<[u8; 32]>` (previously `[u8; 32]`) and `DPoPKey::to_bytes_b64()` returns `Zeroizing<String>` (previously `String`). The returned buffers zeroize on drop, protecting copies of the private scalar from lingering in memory. Call sites that deref the value (`*buf`) or the string (`&*buf` / `buf.as_str()`) need no other change; code that stored the bare `[u8; 32]` or `String` type must now name the `Zeroizing<...>` wrapper. This lands together with the other 0.2.0 hardening before the release is consumed.

## [0.1.1] - 2026-08-30

### Fixed

- **Tower / Web Framework JWT Validation & `cnf.jkt` Binding**: Independently validate JWT signature, issuer, audience, temporal bounds, and enforce constant-time thumbprint binding.
- **DPoP Anti-Replay & Nonce Challenges**: 64-shard partitioned replay cache tracking `(jkt, jti)` pairs and server nonce challenges (`401 use_dpop_nonce`).
- **SSRF Defense & Transport Pinning**: Filter 15 RFC IP ranges, pin DNS-resolved sockets, disable automatic redirects, and stream bounded response bodies.
- **ATProto OAuth Specification Compliance**: Enforce single origin-only AS URLs, RFC 9207 `iss` callback verification, and mandatory `atproto` token scope.
- **Client State Storage Single-Use**: Guaranteed atomic single-use state consumption with clock-warp-safe expiration.
- **Formal Verification & Upstream Drift Guard**: SMT deductive theorems (Verus), symbolic bounded model checking (Kani), and live upstream Lexicon/RFC schema synchronization.
- **Secret Redaction & Memory Zeroization**: Redact sensitive credentials in `Debug` implementations and zeroize heap memory on drop.

### Breaking Changes

- **Manual `Drop` / Zeroization on Public Structs**: `StoredStateEntry` and `OAuthSession` now implement `Drop` and `ZeroizeOnDrop` to securely erase cryptographic secrets from memory. As a consequence of Rust's `Drop` semantics (E0509), partial moves of individual public fields out of these structs are prohibited; cloning or borrowing should be used instead.

## [0.1.0] - 2026-08-29

### Added
- Initial production release of **`skyauth`**: pure-Rust (`#![forbid(unsafe_code)]`), zero-panic OAuth 2.1 client library for the AT Protocol.
- **RFC 9449 DPoP (Demonstrating Proof-of-Possession)**: Ephemeral ECDSA P-256 key generation, RFC 7517 JWK formatting, RFC 7638 JWK Thumbprints (`jkt`), access token hash (`ath`), and transparent auto-nonce retry loops (RFC 9449 § 4.3).
- **RFC 9126 PAR (Pushed Authorization Requests)**: Direct back-channel pushing of authorization parameters with signed DPoP headers.
- **RFC 7636 PKCE (Proof Key for Code Exchange)**: S256 verifier/challenge generation and constant-time verification.
- **Decentralized Identity Discovery**: Handle resolution (DNS TXT `_atproto.<handle>` and HTTPS fallback), DID resolution (`did:plc`, `did:web`), RFC 9728 protected resource discovery, and RFC 8414 OAuth authorization server metadata discovery.
- **Strict SSRF & DNS Rebinding Security**: Full IP boundary filtering blocking RFC 1918 private IPs, loopback, link-local, cloud metadata (`169.254.169.254`), IPv6 ULA, and DNS socket pinning.
- **64-Shard Partitioned Concurrent State Store**: Lock-free scaling state storage across 64 independent `RwLock` shards with atomic single-use state consumption ([`OAuthStore::take_state`]) and drift-free background TTL pruning.
- **Web Framework Integrations**: Ready-to-use extractors, response generators, and middleware for **Axum 0.7**, **Actix-Web 4**, and **Tower**.
- **Formal Mathematical Verification**: Verified using Verus SMT deductive proofs, Kani bounded model checking with 25 mandatory anti-vacuity reachability tags, and executable formal transition models.
- **Dynamic Schema Invariants**: Bundled official ATProto Lexicons and RFC schemas with continuous automated upstream drift detection.
