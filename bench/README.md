# Benchmarks & Verification (`blood-agent-suite` v0.1.0)

All numbers below were measured locally on **`Windows x64`** with Blood `v0.0.28`, Node.js `v24.24.0`, and Python `3.15.3`. No synthetic or estimated figures are included.

## Artifact Sizes

| Artifact | Size |
| --- | ---: |
| `blood_agent_suite.wasm` (`--opt z --lto full`, `0` host imports, 6 exports) | `344,175 B` (`336.1 KiB`) raw |
| `blood_agent_suite.wasm` (gzip level 9) | `139,757 B` (`136.5 KiB`) |
| `blood_agent_suite.wasm` (Brotli) | `113,867 B` (`111.2 KiB`) |
| `agent_suite_cli.exe` (`--release --opt 3 --lto full`, zero `std.os.Libc`) | `836,608 B` (`817.0 KiB`) |

## Latency & Throughput (`4,000` iters/workload, 20 batched medians)

| Workload | Blood WASM (`--opt z`, in-process) | WASM ops/s | Blood Native CLI Spawn (cold, 15 runs) | Node.js `v24.24.0` (minimal peer) | Python `3.15.3` (minimal peer) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dap` | `3.67 µs` | `272,220` | `4.91 ms` | `0.89 µs` (`1,119,194/s`) | `3.79 µs` (`263,522/s`) |
| `agui` | `8.12 µs` | `123,092` | `5.05 ms` | `1.75 µs` (`572,738/s`) | `4.47 µs` (`223,739/s`) |
| `ucan` | `8.14 µs` | `122,835` | `5.09 ms` | `0.63 µs` (`1,589,825/s`) | `3.15 µs` (`317,259/s`) |
| `statechart` | `8.00 µs` | `125,039` | `5.22 ms` | `0.82 µs` (`1,212,856/s`) | `3.47 µs` (`288,538/s`) |
| `intoto` | `8.60 µs` | `116,225` | `5.35 ms` | `3.87 µs` (`258,164/s`) | `7.09 µs` (`141,113/s`) |
| `mesh` | `5.85 µs` | `170,926` | `5.12 ms` | `0.66 µs` (`1,517,451/s`) | `3.27 µs` (`305,787/s`) |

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
