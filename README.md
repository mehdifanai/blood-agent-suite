<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
  <img src="docs/assets/logo-dark.svg" alt="blood-agent-suite" width="440" />
</picture>

A multi-package pure-[Blood](https://blood-lang.org) (`v0.0.28`) workspace bundling **six zero-capability (`caps: []`) agent, capability, statechart, and supply-chain libraries** — including pure-Blood RFC 8032 Ed25519 verifiers (`std.crypto`) — with a `0`-import 6-export WebAssembly C-ABI module (`153.8 KiB` Brotli) and a native CLI wrapper.

[Live WASM Studio](https://mehdifanai.github.io/blood-agent-suite/) · [Packages](#packages) · [Benchmarks](#benchmarks) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<p>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Release-v0.2.0-c81634" alt="Release v0.2.0" /></a>
  <a href="https://blood-lang.org"><img src="https://img.shields.io/badge/Blood-0.0.28-c81634" alt="Blood 0.0.28" /></a>
  <a href="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/blood-scan.yml"><img src="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/blood-scan.yml/badge.svg?branch=main" alt="Blood Scan" /></a>
  <a href="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/ci.yml"><img src="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://mehdifanai.github.io/blood-agent-suite/"><img src="https://img.shields.io/badge/WASM-0_host_imports-141312?labelColor=c81634" alt="Zero-import WASM" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-141312" alt="MIT License" /></a>
</p>

</div>

> [!NOTE]
> **Pre-alpha toolchain &amp; cryptographic caveat:** Built on **Blood `v0.0.28`** (pre-1.0). All six library packages declare `caps: []` with zero `ffi`, zero `allow_ffi`, and zero `std.os.Libc`. In `v0.2.0`, `blood_ucan.Ed25519SigCap` and `blood_intoto.Ed25519SigCap` (`sigMode: "ed25519"`) run pure-Blood RFC 8032 Ed25519 verification via `std.crypto.ed25519_verify_bytes` with `0` WASM host imports; upstream Blood marks `std.crypto` as **pre-alpha / unaudited**. `ed25519_sign_token` and `ed25519_sign_dsse_b64` are test/demo helpers taking raw seeds on unaudited `std.crypto` (not hardened production signers), and `did:key:` issuer strings / `keyid` values are opaque labels bound solely via `trustedKeys` and `trustedRoots` (no multibase key decoding). Default `StructuralSigCap` modes (when `sigMode` is omitted) and `blood_intoto.StructuralLogCap` (transparency-log entries) remain **non-cryptographic structural checks only**. See [SECURITY.md](SECURITY.md).

---

## Packages

| Package | Path | WASM Export | Summary | Install (`blood pkg add`) |
| --- | --- | --- | --- | --- |
| **`blood_dap`** | `pkg/dap` | `dap_dispatch` | DAP 1.68 `Content-Length` streaming framer, typed codecs for 16 commands (`initialize`, `launch`, `attach`, `setBreakpoints`, `configurationDone`, `threads`, `stackTrace`, `scopes`, `variables`, `continue`, `next`, `stepIn`, `evaluate`, `runInTerminal`, `terminate`, `disconnect`), `ProcessCap`/`BreakpointCap`/`MemoryReadCap`/`EvalCap` effects, lifecycle guards | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/dap` |
| **`blood_agui`** | `pkg/agui` | `agui_reduce` | AG-UI SSE/NDJSON framer (`RUN_*`, `TEXT_MESSAGE_*`, `TOOL_CALL_*`, `STATE_SNAPSHOT`, `STATE_DELTA`), ordered JSON DOM, strict RFC 6901/6902 atomic patch reducer with full rollback, `ToolApprovalCap`/`StatePatchCap` effects | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/agui` |
| **`blood_ucan`** | `pkg/ucan` | `ucan_verify_chain` | UCAN v1 / Biscuit-style attenuated capability engine with compile-time **`linear struct DelegationPermit`**, pure-Blood RFC 8032 `Ed25519SigCap` (`sigMode: "ed25519"`), hierarchical resource/action attenuation, path-traversal rejection, TTL/revocation/linkage checks | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/ucan` |
| **`blood_statechart`** | `pkg/statechart` | `statechart_check` | SCXML / XState-compatible hierarchical statechart engine (atomic, compound, parallel, final, shallow history, guards, entry/exit/transition actions) + bounded BFS/DFS reachability, deadlock, livelock &amp; invariant model checker | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/statechart` |
| **`blood_intoto`** | `pkg/intoto` | `intoto_verify` | DSSE v1 envelope parser &amp; canonical PAE (`DSSEv1 <typeLen> <type> <bodyLen> <body>`), in-toto Statement v1, SLSA v1.0 provenance SHA-256 matching (`std.crypto.sha256` + `std.crypto.ct_eq`), pure-Blood `Ed25519SigCap` (`sigMode: "ed25519"`), deny-by-default Sigstore policy | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/intoto` |
| **`blood_agent_mesh`** | `pkg/agent_mesh` | `agent_mesh_route` | Cross-protocol AI Agent Mesh translator &amp; loop guard bridging `ACP <-> A2A <-> AG-UI <-> DAP` envelopes with hop limits, cycle detection, budget monotonicity, and `blood_ucan` attenuation checks | `blood pkg add github:mehdifanai/blood-agent-suite@v0.2.0 --path pkg/agent_mesh` |

---

## Live Browser WASM Studio

GitHub Pages builds `blood_agent_suite.wasm` directly from source into `_site/blood_agent_suite.wasm` (zero committed `.wasm` binaries in Git):

- **Live URL:** [mehdifanai.github.io/blood-agent-suite](https://mehdifanai.github.io/blood-agent-suite/)
- **WASM Module:** `508,220 B` (`496.3 KiB`) raw · `198,530 B` (`193.9 KiB`) gzip · **`157,456 B` (`153.8 KiB`) Brotli** (`Windows x64` local measurement; CI `Linux x64` Brotli size may differ slightly) · **`0` host imports** · 6 C-ABI exports

---

## Benchmarks

Measured locally on `Windows x64` (`4,000` iterations/workload, 20 batched medians). Reproducible 50-call WASM Ed25519 checks (`bench/bench_suite.mjs`): 2-hop `ucan` `314.6 µs`, 1-sig `intoto` `162.5 µs`. Full methodology and scope caveats are documented in [bench/README.md](bench/README.md).

| Workload | Blood WASM (`--opt z`) | WASM ops/s | Blood CLI Spawn (cold) | Node.js `v24.24.0` (minimal peer) | Python `3.15.3` (minimal peer) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dap` | `4.03 µs` | `248,293` | `5.85 ms` | `0.89 µs` | `3.71 µs` |
| `agui` | `8.40 µs` | `118,984` | `5.77 ms` | `1.85 µs` | `4.41 µs` |
| `ucan` | `7.47 µs` | `133,806` | `5.84 ms` | `0.63 µs` | `3.14 µs` |
| `statechart` | `8.94 µs` | `111,876` | `5.82 ms` | `0.83 µs` | `3.33 µs` |
| `intoto` | `9.40 µs` | `106,377` | `5.88 ms` | `4.73 µs` | `7.05 µs` |
| `mesh` | `5.08 µs` | `196,734` | `5.67 ms` | `0.68 µs` | `3.26 µs` |

*(The Node.js and Python peer snippets are minimal baseline floors omitting full RFC 6901/6902 validation, path-traversal/glob attenuation, deadlock/livelock checking, and cross-protocol framing. Blood CLI timings measure full OS subprocess cold start + execution, not in-process calls.)*

---

## Quick Start

```sh
# 1. Check, lint (0 warnings, 0 advice), and run all 54 unit + pkg/verify property tests
blood --db .blood-db check --all-errors
blood --db .blood-db lint
blood --db .blood-db test --release

# 2. Build & verify the 0-import 6-export freestanding WASM module
blood --db .blood-db build blood_agent_suite_wasm --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o .blood-db/blood_agent_suite.wasm
node bench/verify_wasm.mjs .blood-db/blood_agent_suite.wasm

# 3. Build & smoke-test the native CLI wrapper (subcommands: dap, agui, ucan, statechart, intoto, mesh)
blood --db .blood-db build agent_suite_cli.main --release --opt 3 --lto full -o .blood-db/agent_suite_cli.exe
node bench/smoke_cli.mjs .blood-db/agent_suite_cli.exe

# 4. Run benchmarks
node bench/bench_suite.mjs .blood-db/agent_suite_cli.exe .blood-db/blood_agent_suite.wasm 4000
python3 bench/peer_py.py 4000
```

Note on CLI capabilities: `examples/package.blood` declares `caps: [.Stdio, .Fs, .Env]` (no `std.os.Libc`) because Blood `v0.0.28` requires `std.sys.Env` to read `std.os.args()`. All six library packages under `pkg/*` and the WASM bridge under `wasm/` remain strictly `caps: []`.

---

## Ecosystem

Part of the open-source pure-Blood protocol, verification, and scientific tooling suite:

[blood-acp](https://github.com/mehdifanai/blood-acp) · [blood-a2a](https://github.com/mehdifanai/blood-a2a) · [blood-lsp](https://github.com/mehdifanai/blood-lsp) · [blood-policy](https://github.com/mehdifanai/blood-policy) · [blood-fhir](https://github.com/mehdifanai/blood-fhir) · [blood-edf](https://github.com/mehdifanai/blood-edf) · **blood-agent-suite** · [blood-dev-engines](https://github.com/mehdifanai/blood-dev-engines) · [blood-biosignals](https://github.com/mehdifanai/blood-biosignals) · [blood-science-kit](https://github.com/mehdifanai/blood-science-kit)

---

Maintained by [Mehdi Fanai](https://mehdifanai.github.io/). MIT License — see [LICENSE](LICENSE).
