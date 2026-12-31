# Security Policy

## Scope & Architecture

`blood-agent-suite` is a multi-package Blood `v0.0.28` workspace containing six zero-capability (`caps: []`, zero `ffi`, zero `allow_ffi`) core libraries (`blood_dap`, `blood_agui`, `blood_ucan`, `blood_statechart`, `blood_intoto`, `blood_agent_mesh`), a freestanding `0`-import WebAssembly C-ABI bridge (`wasm/`), and a CLI wrapper (`examples/`, `caps: [.Stdio, .Fs, .Env]`, zero `std.os.Libc`).

## Explicit Pre-Alpha & Cryptographic Verification Caveats

- **Pre-alpha toolchain:** Built on **Blood `v0.0.28`** (pre-1.0). Language syntax, optimizer behavior, and ABI details may change before Blood `1.0`.
- **Zero host imports in WASM:** `blood_agent_suite.wasm` is compiled with `--target wasm32-unknown-unknown --emit cdylib` and verified in CI (`bench/verify_wasm.mjs`) to have `0` host imports and `0` native C FFI dependencies.
- **Pure-Blood Ed25519 & unaudited / structural caveats:**
  - `blood_ucan.Ed25519SigCap` and `blood_intoto.Ed25519SigCap` (`sigMode: "ed25519"`) perform pure-Blood RFC 8032 Ed25519 signature verification via Blood `v0.0.28` `std.crypto.ed25519_verify_bytes` (zero FFI, `caps: []`, `0` WASM host imports), rejecting non-canonical `S >= L` signatures, non-canonical base64 (requires 88-char `==` round-trip canonical standard base64), identity/small-order/non-canonical pubkeys (`00..00`, `0100..00`, `y >= p - 1` checked in tests), duplicate pubkey aliases, and unknown/malformed keys. Upstream Blood marks `std.crypto` as **pre-alpha / unaudited**; callers requiring audited cryptography should bind an audited verifier layer over `VerifySigCap`.
  - `ed25519_sign_token` and `ed25519_sign_dsse_b64` are **test/demo helpers** accepting raw 32-byte seeds on unaudited `std.crypto` (not hardened production signers). `did:key:` issuer strings and `keyid` labels are **opaque labels** bound solely via `trustedKeys` and `trustedRoots` (no multibase key decoding is performed).
  - `blood_ucan` (`sigMode: "ed25519"`) requires both non-empty `trustedKeys` and non-empty `trustedRoots` (a subset of `trustedKeys`), rejects delegate-as-root chains with `untrusted_root`, ignores `autoTag`, rejects `trustedKeys`/`trustedRoots` whenever `sigMode != "ed25519"` (preventing silent downgrade), and rejects `denySignatures: true` + `sigMode: "ed25519"` with `bad_json`. Both packages force `cryptographicVerification: false` on all failure verdicts and omit `"verified via..."` wording when verification fails.
  - `blood_ucan.StructuralSigCap` (default when `sigMode` is omitted) checks a non-cryptographic `sha256-struct:<hex>` envelope digest tag only and sets `cryptographicVerification: false`.
  - `blood_intoto.StructuralSigCap` (default) and `blood_intoto.StructuralLogCap` perform non-cryptographic structural checks only (SHA-256 of canonical DSSE PAE and field-shape checks for `tlogEntries`), while `DenyAllSigCap` / `DenyAllLogCap` fail closed. **`TransparencyLogCap` remains structural-only (`tlogVerifierMode: "structural_non_cryptographic"`) even in `sigMode: "ed25519"`** (no Rekor/CT inclusion proof verification). `Ed25519SigCap` deduplicates signatures by resolved public key via `VerifySigCap.signer_identity` so key aliases cannot double-count toward `minSignatures`. Artifact SHA-256 matching uses Blood's `std.crypto.sha256` and constant-time `std.crypto.ct_eq`.
- **Linearity & effect boundaries:** Compile-time `caps: []` and `linear struct DelegationPermit` prevent accidental host I/O and permit reuse in pure Blood code, but do not replace external process sandboxing or host OS security boundaries when embedding the CLI or WASM module.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes only |

## Reporting a Vulnerability

Please do **not** open a public issue for security bugs (capability escalation, path traversal bypass, RFC 6902 rollback failure, DSSE PAE ambiguity, WASM bounds issues, or loop-guard bypass). Report privately via **GitHub Security Advisories** (`https://github.com/mehdifanai/blood-agent-suite/security/advisories/new`) using synthetic reproduction inputs only.
