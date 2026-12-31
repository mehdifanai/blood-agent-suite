# Contributing to `blood-agent-suite`

Contributions, conformance tests, and security property checks are welcome. All changes land via pull requests targeting `main` (verified on `ubuntu-latest` and `macos-latest` in GitHub Actions).

## Prerequisites

- **Blood `v0.0.28`** (`https://blood-lang.org`)
- **LLVM / Clang / `wasm-ld`** (`lld` on macOS via `brew install lld` for `--target wasm32-unknown-unknown`)
- **Node.js `22+`** and **Python `3.10+`** (for WASM verification, CLI smoke tests, and peer benchmarks)

## Workspace Invariants

1. Every package under `pkg/*` must remain strictly pure: **`caps: []`**, zero `ffi`, zero `allow_ffi`, and `test_deps: [Dep { name: "verify", source: .Blood }]`.
2. Do **not** use `std.os.Libc`, `std.os.print`, `std.os.eprint`, or `std.os.exit` anywhere in the workspace.
3. Do **not** commit `.wasm`, `.blood-db/`, executables, or `_site/`. CI and GitHub Pages build fresh artifacts directly from source.
4. Keep `blood_agent_suite.wasm` strictly at **`0` host imports**.
5. Keep `docs/` free of external CDNs, inline event handlers, nested bordered cards, side-tab border stripes, and pre-heading eyebrow kickers (`STRICT_CSP` + WCAG AA `>= 4.5:1`).
6. Use generic OS/architecture labels (`Windows x64`, `Linux x64`, `macOS arm64`) in benchmarks and issues; never include hostnames, local usernames, CPU SKUs, or exact OS build numbers.

## Local Verification Commands

```sh
blood check --all-errors
blood lint
blood test --release
blood build blood_agent_suite_wasm --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o .blood-db/blood_agent_suite.wasm
node bench/verify_wasm.mjs .blood-db/blood_agent_suite.wasm
blood build agent_suite_cli.main --release --opt 3 --lto full -o .blood-db/agent_suite_cli
node bench/smoke_cli.mjs .blood-db/agent_suite_cli
node bench/bench_suite.mjs .blood-db/agent_suite_cli .blood-db/blood_agent_suite.wasm
python3 bench/peer_py.py
```

## Pull Request Checklist

- Target `main` from a focused branch (`feat/...`, `fix/...`, `docs/...`, `perf/...`).
- Add regression or `pkg/verify` property tests for protocol, rollback, attenuation, or model-checking changes.
- Verify `blood lint` exits `0` with zero warnings.
