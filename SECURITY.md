# Security Policy

## Scope & Architecture

`blood-agent-suite` is a multi-package Blood `v0.0.28` workspace containing six zero-capability (`caps: []`, zero `ffi`, zero `allow_ffi`) core libraries (`blood_dap`, `blood_agui`, `blood_ucan`, `blood_statechart`, `blood_intoto`, `blood_agent_mesh`), a freestanding `0`-import WebAssembly C-ABI bridge (`wasm/`), and a CLI wrapper (`examples/`, `caps: [.Stdio, .Fs, .Env]`, zero `std.os.Libc`).

## Explicit Pre-Alpha & Cryptographic Verification Caveats

- **Pre-alpha toolchain:** Built on **Blood `v0.0.28`** (pre-1.0). Language syntax, optimizer behavior, and ABI details may change before Blood `1.0`.
- **Zero host imports in WASM:** `blood_agent_suite.wasm` is compiled with `--target wasm32-unknown-unknown --emit cdylib` and verified in CI (`bench/verify_wasm.mjs`) to have `0` host imports and `0` native C FFI dependencies.
- **Unaudited / non-cryptographic structural defaults:**
  - `blood_ucan.StructuralSigCap` checks a non-cryptographic `sha256-struct:<hex>` envelope digest tag only and sets `cryptographicVerification: false`. Callers **must** provide a real cryptographic verifier layer (e.g., Ed25519 via `crypto.awslc` or WebCrypto) over `VerifySigCap` for production authentication.
  - `blood_intoto.StructuralSigCap` and `blood_intoto.StructuralLogCap` perform non-cryptographic structural checks only (SHA-256 of canonical DSSE PAE and field-shape checks for `tlogEntries`), while `DenyAllSigCap` / `DenyAllLogCap` fail closed by default. Artifact SHA-256 matching uses Blood's `std.crypto.sha256` and constant-time `std.crypto.ct_eq`. Supply audited cryptographic verifier and transparency-log layers for production supply-chain enforcement.
- **Linearity & effect boundaries:** Compile-time `caps: []` and `linear struct DelegationPermit` prevent accidental host I/O and permit reuse in pure Blood code, but do not replace external process sandboxing or host OS security boundaries when embedding the CLI or WASM module.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public issue for security bugs (capability escalation, path traversal bypass, RFC 6902 rollback failure, DSSE PAE ambiguity, WASM bounds issues, or loop-guard bypass). Report privately via **GitHub Security Advisories** (`https://github.com/mehdifanai/blood-agent-suite/security/advisories/new`) using synthetic reproduction inputs only.
