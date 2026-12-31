# Benchmarks & Verification (`blood-agent-suite` v0.2.0)

All numbers below were measured locally on **`Windows x64`** with Blood `v0.0.28`, Node.js `v24.24.0`, and Python `3.15.3` (CI `Linux x64` Brotli output size may differ slightly). No synthetic or estimated figures are included.

## Artifact Sizes

| Artifact | Size |
| --- | ---: |
| `blood_agent_suite.wasm` (`--opt z --lto full`, `0` host imports, 6 exports) | `508,220 B` (`496.3 KiB`) raw |
| `blood_agent_suite.wasm` (gzip level 9) | `198,530 B` (`193.9 KiB`) |
| `blood_agent_suite.wasm` (Brotli) | `157,456 B` (`153.8 KiB`) |
| `agent_suite_cli.exe` (`--release --opt 3 --lto full`, zero `std.os.Libc`) | `1,318,912 B` (`1,288.0 KiB`) |

## Latency & Throughput (`4,000` iters/workload, 20 batched medians)

| Workload | Blood WASM (`--opt z`, in-process) | WASM ops/s | Blood Native CLI Spawn (cold, 15 runs) | Node.js `v24.24.0` (minimal peer) | Python `3.15.3` (minimal peer) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dap` | `4.03 µs` | `248,293` | `5.85 ms` | `0.89 µs` (`1,125,492/s`) | `3.71 µs` (`269,233/s`) |
| `agui` | `8.40 µs` | `118,984` | `5.77 ms` | `1.85 µs` (`539,811/s`) | `4.41 µs` (`226,642/s`) |
| `ucan` | `7.47 µs` | `133,806` | `5.84 ms` | `0.63 µs` (`1,579,779/s`) | `3.14 µs` (`318,852/s`) |
| `statechart` | `8.94 µs` | `111,876` | `5.82 ms` | `0.83 µs` (`1,206,273/s`) | `3.33 µs` (`300,526/s`) |
| `intoto` | `9.40 µs` | `106,377` | `5.88 ms` | `4.73 µs` (`211,216/s`) | `7.05 µs` (`141,909/s`) |
| `mesh` | `5.08 µs` | `196,734` | `5.67 ms` | `0.68 µs` (`1,481,481/s`) | `3.26 µs` (`307,102/s`) |

## Ed25519 WASM Verification Timing (`bench/bench_suite.mjs`, 50-call mean after 5 warmups)

| Workload | Blood WASM (`--opt z`, 0 host imports) | Notes |
| --- | ---: | --- |
| `ucan_ed25519_2hop` (2-hop RFC 8032 Ed25519) | `314.6 µs` | 1 hex sig + 1 canonical std-b64 sig, `trustedRoots`, full chain attenuation |
| `intoto_ed25519_1sig` (1-sig RFC 8032 Ed25519) | `162.5 µs` | DSSE v1 PAE + SLSA v1.0 SHA-256 + Ed25519 verify |

### Methodology & Scope Disclosure

- **Blood WASM (`--opt z --lto full`)**: Full end-to-end execution of each exported C-ABI function (`dap_dispatch`, `agui_reduce`, `ucan_verify_chain`, `statechart_check`, `intoto_verify`, `agent_mesh_route`) including linear-memory UTF-8 JSON parsing, algebraic effect dispatch, SHA-256 hashing / constant-time equality where applicable, validation, rollback, and JSON serialization. Optimized for binary size (`--opt z`) rather than maximum throughput.
- **Blood Native CLI (`agent_suite_cli`)**: Measures full OS process spawn + stdin read + execution + stdout write + exit (`cold_start_median_ms`). This is **not** comparable to in-process µs timings; it tracks cold-start suitability for subprocess invocations.
- **Node.js & Python peers**: Minimal stdlib fast-path baselines omitting full RFC 6901/6902 unescaping & equality, UCAN canonical SHA-256 tagging/glob attenuation/traversal rejection, statechart deadlock/livelock/invariant checking, and cross-protocol UCAN/DAP framing. Treat them as reference floor timings rather than feature-equivalent implementations.

## Reproduction

```sh
blood --db .blood-db build blood_agent_suite_wasm --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o .blood-db/blood_agent_suite.wasm
node bench/verify_wasm.mjs .blood-db/blood_agent_suite.wasm
blood --db .blood-db build agent_suite_cli.main --release --opt 3 --lto full -o .blood-db/agent_suite_cli.exe
node bench/smoke_cli.mjs .blood-db/agent_suite_cli.exe
node bench/bench_suite.mjs .blood-db/agent_suite_cli.exe .blood-db/blood_agent_suite.wasm 4000
python3 bench/peer_py.py 4000
```
