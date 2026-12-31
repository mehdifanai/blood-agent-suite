<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
  <img src="docs/assets/logo-dark.svg" alt="blood-agent-suite" width="440" />
</picture>

A multi-package pure-[Blood](https://blood-lang.org) (`v0.0.28`) workspace bundling **six zero-capability (`caps: []`) agent, capability, statechart, and supply-chain libraries** with a `0`-import 6-export WebAssembly C-ABI module (`125.2 KiB` Brotli) and a native CLI wrapper.

[Live WASM Studio](https://mehdifanai.github.io/blood-agent-suite/) · [Packages](#packages) · [Benchmarks](#benchmarks) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<p>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Release-v0.1.0-c81634" alt="Release v0.1.0" /></a>
  <a href="https://blood-lang.org"><img src="https://img.shields.io/badge/Blood-0.0.28-c81634" alt="Blood 0.0.28" /></a>
  <a href="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/blood-scan.yml"><img src="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/blood-scan.yml/badge.svg?branch=main" alt="Blood Scan" /></a>
  <a href="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/ci.yml"><img src="https://github.com/mehdifanai/blood-agent-suite/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://mehdifanai.github.io/blood-agent-suite/"><img src="https://img.shields.io/badge/WASM-0_host_imports-141312?labelColor=c81634" alt="Zero-import WASM" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-141312" alt="MIT License" /></a>
</p>

</div>

> [!NOTE]
> **Pre-alpha toolchain &amp; cryptographic caveat:** Built on **Blood `v0.0.28`** (pre-1.0). All six library packages declare `caps: []` with zero `ffi`, zero `allow_ffi`, and zero `std.os.Libc`. `blood_ucan.StructuralSigCap` and `blood_intoto.StructuralSigCap`/`StructuralLogCap` perform **non-cryptographic structural checks only** (`cryptographicVerification: false`); supply audited cryptographic verifier layers (e.g., `crypto.awslc` or WebCrypto) over `VerifySigCap`/`TransparencyLogCap` for production authentication. See [SECURITY.md](SECURITY.md).

---

## Packages

| Package | Path | WASM Export | Summary | Install (`blood pkg add`) |
| --- | --- | --- | --- | --- |
| **`blood_dap`** | `pkg/dap` | `dap_dispatch` | DAP 1.68 `Content-Length` streaming framer, typed codecs for 16 commands (`initialize`, `launch`, `attach`, `setBreakpoints`, `configurationDone`, `threads`, `stackTrace`, `scopes`, `variables`, `continue`, `next`, `stepIn`, `evaluate`, `runInTerminal`, `terminate`, `disconnect`), `ProcessCap`/`BreakpointCap`/`MemoryReadCap`/`EvalCap` effects, lifecycle guards | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/dap` |
| **`blood_agui`** | `pkg/agui` | `agui_reduce` | AG-UI SSE/NDJSON framer (`RUN_*`, `TEXT_MESSAGE_*`, `TOOL_CALL_*`, `STATE_SNAPSHOT`, `STATE_DELTA`), ordered JSON DOM, strict RFC 6901/6902 atomic patch reducer with full rollback, `ToolApprovalCap`/`StatePatchCap` effects | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/agui` |
| **`blood_ucan`** | `pkg/ucan` | `ucan_verify_chain` | UCAN v1 / Biscuit-style attenuated capability engine with compile-time **`linear struct DelegationPermit`**, hierarchical resource/action attenuation, path-traversal rejection, TTL/revocation/linkage checks, pluggable `VerifySigCap` | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/ucan` |
| **`blood_statechart`** | `pkg/statechart` | `statechart_check` | SCXML / XState-compatible hierarchical statechart engine (atomic, compound, parallel, final, shallow history, guards, entry/exit/transition actions) + bounded BFS/DFS reachability, deadlock, livelock &amp; invariant model checker | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/statechart` |
| **`blood_intoto`** | `pkg/intoto` | `intoto_verify` | DSSE v1 envelope parser &amp; canonical PAE (`DSSEv1 <typeLen> <type> <bodyLen> <body>`), in-toto Statement v1, SLSA v1.0 provenance SHA-256 matching (`std.crypto.sha256` + `std.crypto.ct_eq`), deny-by-default Sigstore structural policy | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/intoto` |
| **`blood_agent_mesh`** | `pkg/agent_mesh` | `agent_mesh_route` | Cross-protocol AI Agent Mesh translator &amp; loop guard bridging `ACP <-> A2A <-> AG-UI <-> DAP` envelopes with hop limits, cycle detection, budget monotonicity, and `blood_ucan` attenuation checks | `blood pkg add github:mehdifanai/blood-agent-suite@v0.1.0 --path pkg/agent_mesh` |

---

## Live Browser WASM Studio

GitHub Pages builds `blood_agent_suite.wasm` directly from source into `_site/blood_agent_suite.wasm` (zero committed `.wasm` binaries in Git):

- **Live URL:** [mehdifanai.github.io/blood-agent-suite](https://mehdifanai.github.io/blood-agent-suite/)
- **WASM Module:** `421,294 B` (`411.4 KiB`) raw · `162,011 B` (`158.2 KiB`) gzip · **`128,246 B` (`125.2 KiB`) Brotli** · **`0` host imports** · 6 C-ABI exports

---

## Benchmarks

Measured locally on `Windows x64` (`4,000` iterations/workload, 20 batched medians). Full methodology and scope caveats are documented in [bench/README.md](bench/README.md).

| Workload | Blood WASM (`--opt z`) | WASM ops/s | Blood CLI Spawn (cold) | Node.js `v24.24.0` (minimal peer) | Python `3.15.3` (minimal peer) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dap` | `3.74 µs` | `267,380` | `5.35 ms` | `0.87 µs` | `3.80 µs` |
| `agui` | `8.54 µs` | `117,137` | `5.38 ms` | `1.75 µs` | `4.44 µs` |
| `ucan` | `6.85 µs` | `145,900` | `5.30 ms` | `0.63 µs` | `3.17 µs` |
| `statechart` | `8.18 µs` | `122,324` | `5.09 ms` | `0.81 µs` | `3.36 µs` |
| `intoto` | `8.55 µs` | `116,925` | `4.78 ms` | `4.14 µs` | `7.03 µs` |
| `mesh` | `5.05 µs` | `197,981` | `5.13 ms` | `0.68 µs` | `3.22 µs` |

*(The Node.js and Python peer snippets are minimal baseline floors omitting full RFC 6901/6902 validation, path-traversal/glob attenuation, deadlock/livelock checking, and cross-protocol framing. Blood CLI timings measure full OS subprocess cold start + execution, not in-process calls.)*

---

## Quick Start

```sh
# 1. Check, lint (0 warnings, 0 advice), and run all 49 unit + pkg/verify property tests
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
