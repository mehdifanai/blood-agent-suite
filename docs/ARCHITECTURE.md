# Architecture (`blood-agent-suite` v0.2.0)

`blood-agent-suite` is a multi-package Blood `v0.0.28` workspace isolating six pure-Blood protocol, capability, statechart, and supply-chain libraries from all host I/O and WebAssembly host imports.

## 1. Workspace & Capability Matrix

| Member | Path | Manifest Caps | FFI / `allow_ffi` | Role |
| --- | --- | --- | --- | --- |
| `blood_dap` | `pkg/dap` | `caps: []` | None | DAP 1.68 framer, typed codecs, lifecycle state machine, capability effects |
| `blood_agui` | `pkg/agui` | `caps: []` | None | AG-UI SSE/NDJSON framer, RFC 6901/6902 atomic patch reducer, tool/patch effects |
| `blood_ucan` | `pkg/ucan` | `caps: []` | None | UCAN v1 attenuated tokens, `linear struct DelegationPermit`, `VerifySigCap` |
| `blood_statechart` | `pkg/statechart` | `caps: []` | None | Hierarchical SCXML/XState interpreter + bounded BFS/DFS model checker |
| `blood_intoto` | `pkg/intoto` | `caps: []` | None | DSSE v1 PAE, in-toto v1, SLSA v1.0 provenance, Sigstore structural policy |
| `blood_agent_mesh` | `pkg/agent_mesh` | `caps: []` | None | `ACP <-> A2A <-> AG-UI <-> DAP` translator, hop/cycle/budget loop guard |
| `blood_agent_suite_wasm` | `wasm` | `caps: []` | `@export` only (0 imports) | Freestanding `wasm32-unknown-unknown` `cdylib` C-ABI bridge |
| `agent_suite_cli` | `examples` | `caps: [.Stdio, .Fs, .Env]` | None (no `std.os.Libc`) | CLI wrapper reading stdin or file (`std.sys.Env` required by `std.os.args()`) |

## 2. Package Boundaries & Reuse

`blood_agent_mesh` depends directly on `blood_dap`, `blood_agui`, and `blood_ucan` via workspace `.Path` dependencies (`caps: []`), reusing:
- `blood_dap.parse_dap_frame` / `decode_dap_message` / `encode_dap_frame_str` for DAP framing and translation.
- `blood_agui.parse_agui_events_text` for SSE/NDJSON event extraction.
- `blood_ucan.parse_cap` / `attenuates_cap` for cross-protocol capability non-escalation.

## 3. Compile-Time Algebraic Effects & Linearity

- **`blood_dap`**: `ProcessCap`, `BreakpointCap`, `MemoryReadCap`, `EvalCap` enforce least-privilege adapter execution with built-in `Mock*Cap` and fail-closed `Denied*Cap` layers.
- **`blood_agui`**: `ToolApprovalCap` (`AllowAllToolCap`, `DenyAllToolCap`, `AllowListToolCap`) and `StatePatchCap` (`AllowAllPatchCap`, `ReadOnlyPatchCap`, `PrefixAllowPatchCap`) guard tool calls and JSON Patch paths.
- **`blood_ucan`**: `pub linear struct DelegationPermit` prevents permit reuse or silent dropping at compile time; `VerifySigCap` supports pure-Blood RFC 8032 `Ed25519SigCap(trusted_keys)` (`sigMode: "ed25519"`, backed by Blood `v0.0.28` `std.crypto`, zero FFI, `caps: []`, upstream pre-alpha/unaudited), requires `trustedRoots` (enforcing `chain[0].iss` with `untrusted_root`), rejects `trustedKeys`/`trustedRoots` outside `ed25519` mode, emits `rootIssuer`/`leafAudience`/`effectiveCaps` on success, and treats `did:key:` names as opaque labels (no multibase decoding). `ed25519_sign_token` is a raw-seed test/demo helper only. Default `StructuralSigCap` (`is_cryptographic() = false`) and `DenyAllSigCap` remain non-cryptographic.
- **`blood_intoto`**: `VerifySigCap` supports pure-Blood RFC 8032 `Ed25519SigCap(trusted_keys)` (`sigMode: "ed25519"`, `std.crypto`, upstream pre-alpha/unaudited, strict canonical 88-char standard base64, resolved-pubkey deduplication via `signer_identity`), rejects `trustedKeys` outside `ed25519` mode, `StructuralSigCap` (default), and `DenyAllSigCap`. `ed25519_sign_dsse_b64` is a raw-seed test/demo helper only. `TransparencyLogCap` remains structural-only (`StructuralLogCap`) or fail-closed (`DenyAllLogCap`) — not cryptographic Rekor/CT verification. Real artifact digests use `std.crypto.sha256` and constant-time `std.crypto.ct_eq`.

## 4. Freestanding WASM C-ABI (`wasm/wasm_bridge.blood`)

Built with:
```sh
blood build blood_agent_suite_wasm --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o blood_agent_suite.wasm
```

All six exports share the same linear-memory ABI (`0` host imports):
- `dap_dispatch(in_ptr, in_len, out_ptr, out_cap) -> i32`
- `agui_reduce(in_ptr, in_len, out_ptr, out_cap) -> i32`
- `ucan_verify_chain(in_ptr, in_len, out_ptr, out_cap) -> i32`
- `statechart_check(in_ptr, in_len, out_ptr, out_cap) -> i32`
- `intoto_verify(in_ptr, in_len, out_ptr, out_cap) -> i32`
- `agent_mesh_route(in_ptr, in_len, out_ptr, out_cap) -> i32`

Return contract: `n >= 0` means `n` UTF-8 JSON bytes written into `out_ptr`; `-needed` means `out_cap` was too small (caller frees, reallocates at least `needed` bytes, and retries); `-2147483647` guards against `i32` overflow if output ever exceeds `2^31 - 1` bytes.

## 5. Verification Layers

1. **Static type, capability, and lint gates:** `blood check --all-errors` and `blood lint` (zero warnings, zero advice).
2. **Unit & randomized `pkg/verify` property tests:** `blood test --release` exercises all 6 packages (lifecycle safety, UTF-8 framing, RFC 6902 rollback atomicity, non-escalation, UCAN monotonicity, statechart counterexample replay, parallel completion, DSSE PAE injectivity, deny-by-default SLSA policy, and mesh loop termination).
3. **Zero-import WASM ABI verification:** `bench/verify_wasm.mjs` checks `imports.length === 0`, all 6 exports, valid/error/UTF-8 payloads, and negative-size buffer resizing.
4. **Native CLI smoke test:** `bench/smoke_cli.mjs` tests all 6 subcommands via both stdin and file paths.
5. **Reproducible benchmarks:** `bench/bench_suite.mjs` and `bench/peer_py.py` report real measured latencies on identical synthetic workloads.
