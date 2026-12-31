## Summary
Describe the package, protocol codec, algebraic effect, WASM ABI, CLI, benchmark, or documentation change.

## Verification
- [ ] `blood check --all-errors` passes locally
- [ ] `blood lint` passes locally (zero warnings)
- [ ] `blood test --release` passes locally (note `blood --version` and OS/arch)
- [ ] Built `blood_agent_suite_wasm` (`--opt z --lto full --target wasm32-unknown-unknown --emit cdylib`) and passed `node bench/verify_wasm.mjs` (0 host imports)
- [ ] Built `agent_suite_cli.main` and passed `node bench/smoke_cli.mjs`
- [ ] Updated `docs/` checks in desktop (`1440x900`) and mobile (`390x844`) Light/Dark modes if UI changed
