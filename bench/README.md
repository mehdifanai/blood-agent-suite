# Benchmarks & Verification (`blood-agent-suite` v0.1.0)

All numbers below were measured locally on **`Windows x64`** with Blood `v0.0.28`, Node.js `v24.24.0`, and Python `3.15.3`. No synthetic or estimated figures are included.

## Artifact Sizes

| Artifact | Size |
| --- | ---: |
| `blood_agent_suite.wasm` (`--opt z --lto full`, `0` host imports, 6 exports) | `421,294 B` (`411.4 KiB`) raw |
| `blood_agent_suite.wasm` (gzip level 9) | `162,011 B` (`158.2 KiB`) |
| `blood_agent_suite.wasm` (Brotli) | `128,246 B` (`125.2 KiB`) |
| `agent_suite_cli.exe` (`--release --opt 3 --lto full`, zero `std.os.Libc`) | `1,076,736 B` (`1,051.5 KiB`) |

## Latency & Throughput (`4,000` iters/workload, 20 batched medians)

| Workload | Blood WASM (`--opt z`, in-process) | WASM ops/s | Blood Native CLI Spawn (cold, 15 runs) | Node.js `v24.24.0` (minimal peer) | Python `3.15.3` (minimal peer) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dap` | `3.74 µs` | `267,380` | `5.35 ms` | `0.87 µs` (`1,154,068/s`) | `3.80 µs` (`263,244/s`) |
| `agui` | `8.54 µs` | `117,137` | `5.38 ms` | `1.75 µs` (`571,102/s`) | `4.44 µs` (`225,175/s`) |
| `ucan` | `6.85 µs` | `145,900` | `5.30 ms` | `0.63 µs` (`1,586,043/s`) | `3.17 µs` (`315,956/s`) |
| `statechart` | `8.18 µs` | `122,324` | `5.09 ms` | `0.81 µs` (`1,234,568/s`) | `3.36 µs` (`298,040/s`) |
| `intoto` | `8.55 µs` | `116,925` | `4.78 ms` | `4.14 µs` (`241,633/s`) | `7.03 µs` (`142,248/s`) |
| `mesh` | `5.05 µs` | `197,981` | `5.13 ms` | `0.68 µs` (`1,471,670/s`) | `3.22 µs` (`310,728/s`) |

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
