# Changelog

All notable changes to `blood-agent-suite` are documented in this file.

## [0.1.0] - 2026-12-31

### Added
- **6 Pure-Blood `caps: []` Workspace Packages (Blood `v0.0.28`, zero `ffi`, zero `allow_ffi`):**
  - `pkg/dap` (`blood_dap`): DAP 1.68 strict `Content-Length` streaming framer, typed codecs for 15 requests/responses/events/reverse-requests, compile-time `ProcessCap`/`BreakpointCap`/`MemoryReadCap`/`EvalCap` algebraic effects, lifecycle state machine, and `pkg/verify` session safety & UTF-8 round-trip checks.
  - `pkg/agui` (`blood_agui`): AG-UI SSE/NDJSON event framer, ordered JSON DOM, strict RFC 6901 JSON Pointer decoder, deterministic RFC 6902 JSON Patch atomic reducer (`add`/`remove`/`replace`/`move`/`copy`/`test`) with full rollback on error/bounds/failed `test`, `ToolApprovalCap`/`StatePatchCap` effects, and `pkg/verify` atomicity & non-escalation proofs.
  - `pkg/ucan` (`blood_ucan`): UCAN v1 / Biscuit-style attenuated capability token verifier with compile-time **`linear struct DelegationPermit`**, hierarchical resource/action attenuation lattice, path-traversal rejection (`..`, `.`, `%2e`, `\`, `//`, NUL), TTL/revocation/linkage enforcement, pluggable `VerifySigCap` (with explicit non-cryptographic structural verifier warning), and `pkg/verify` monotonicity proofs.
  - `pkg/statechart` (`blood_statechart`): SCXML / XState-compatible hierarchical statechart engine (atomic, compound, parallel, final, shallow history, guards, entry/exit/transition actions), deterministic step interpreter, bounded BFS/DFS reachability/deadlock/livelock/invariant model checker, and `pkg/verify` counterexample replay tests.
  - `pkg/intoto` (`blood_intoto`): DSSE v1 envelope parser + canonical PAE encoder (`DSSEv1 <typeLen> <type> <bodyLen> <body>`), in-toto Statement v1, SLSA v1.0 Build Provenance digest verification using `std.crypto.sha256` + `std.crypto.ct_eq`, deny-by-default Sigstore Bundle structural policy evaluator over `VerifySigCap`/`TransparencyLogCap`, and `pkg/verify` PAE injectivity & deny-by-default proofs.
  - `pkg/agent_mesh` (`blood_agent_mesh`): Cross-protocol translator & loop guard bridging `ACP <-> A2A <-> AG-UI <-> DAP` envelopes with hop-limit, cycle detection, cost budget monotonicity, and `blood_ucan` capability attenuation checks.
- **Zero-Import Freestanding WASM Bridge (`wasm/`):**
  - 6 C-ABI exports (`dap_dispatch`, `agui_reduce`, `ucan_verify_chain`, `statechart_check`, `intoto_verify`, `agent_mesh_route`), `0` host imports, negative-size buffer-resize contract.
- **Native CLI (`examples/`):**
  - `agent_suite_cli` supporting `dap`, `agui`, `ucan`, `statechart`, `intoto`, and `mesh` via `std.sys.Stdio`, `std.sys.Fs`, and `std.sys.Env` (for CLI args only; zero `std.os.Libc`).
- **CI, Pages, Release, Scanner & Browser WASM Studio:**
  - SHA-pinned `blood-scan.yml`, `ci.yml`, `pages.yml` (building fresh `_site/blood_agent_suite.wasm` with zero committed binaries), and `release.yml`.
  - Anti-slop, `STRICT_CSP`-compatible 6-tab Browser WASM Studio in `docs/`.
  - Verification & peer benchmark scripts in `bench/`.

### Fixed
- **`pkg/statechart` (`blood_statechart`):** Enforced W3C SCXML `chart.states` document order for active configurations (`initial_config`, `step_statechart`) and active-leaf iteration (`find_active_leaves`) so re-entering a state never changes transition conflict priority or diverges from `canonical_active_key`. Added bottom-up exit ordering (`exit_order_of`) so `on_exit` actions always run children before parents even when `chart.states` lists children before their parents (with cycle-safe termination). Replaced permissive `opt_str` lookups on `transitions[]` with strict single-pass field parsing that rejects duplicate keys and non-string `guard`, `target`, `source`, or `event` fields with `bad_json`. Verified with 49 Blood unit/property tests and 46/46 WASM checks (`421,294 B` raw / `162,011 B` gzip / `128,246 B` Brotli, `0` host imports; native CLI `1,076,736 B`).
