#!/usr/bin/env node
/**
 * Verifies the zero-import `blood_agent_suite.wasm` module:
 * - Asserts `WebAssembly.Module.imports(mod).length === 0`
 * - Verifies all 6 C-ABI exports exist
 * - Exercises valid, error, UTF-8 multi-byte, and buffer-too-small resize paths
 * - Prints raw, gzip (level 9), and brotli sizes
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const wasmPath = path.resolve(process.argv[2] || ".blood-db/blood_agent_suite.wasm");
const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  throw new Error(`Expected 0 WASM host imports, got ${imports.length}: ${JSON.stringify(imports)}`);
}

const inst = await WebAssembly.instantiate(mod, {});
inst.exports.__wasm_call_ctors?.();
const ex = inst.exports;
const REQUIRED = [
  "dap_dispatch",
  "agui_reduce",
  "ucan_verify_chain",
  "statechart_check",
  "intoto_verify",
  "agent_mesh_route",
];
for (const name of REQUIRED) {
  if (typeof ex[name] !== "function") {
    throw new Error(`Missing required WASM export: ${name}`);
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function callExport(name, payload, initialOutCap = 4096) {
  const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
  const inBytes = enc.encode(raw);
  const inPtr = ex.blood_alloc(inBytes.length || 1, 16) >>> 0;
  let outCap = initialOutCap;
  let outPtr = ex.blood_alloc(outCap, 16) >>> 0;
  let resized = false;
  let firstReturn = 0;
  try {
    new Uint8Array(ex.memory.buffer).set(inBytes, inPtr);
    let n = ex[name](inPtr, inBytes.length, outPtr, outCap);
    firstReturn = n;
    if (n < 0) {
      resized = true;
      ex.blood_free(outPtr, outCap);
      outCap = -n + 64;
      outPtr = ex.blood_alloc(outCap, 16) >>> 0;
      n = ex[name](inPtr, inBytes.length, outPtr, outCap);
    }
    const text = n > 0 ? dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)) : "";
    return { data: JSON.parse(text), resized, firstReturn, outBytes: n };
  } finally {
    ex.blood_free(inPtr, inBytes.length || 1);
    ex.blood_free(outPtr, outCap);
  }
}

// 1. DAP checks (valid init, lifecycle block before init, UTF-8 eval, resize)
const dapInit = callExport("dap_dispatch", {
  seq: 1,
  type: "request",
  command: "initialize",
  arguments: { clientID: "studio", adapterID: "blood-dap" },
});
const dapBlocked = callExport("dap_dispatch", {
  seq: 2,
  type: "request",
  command: "stepIn",
});
const dapUtf8 = callExport("dap_dispatch", {
  sessionState: "stopped",
  frame: JSON.stringify({ seq: 3, type: "request", command: "evaluate", arguments: { expression: "héllo 🚀", frameId: 10 } }),
}, 16);

// 2. AG-UI checks (valid patch, atomic rollback, resize)
const aguiOk = callExport("agui_reduce", {
  state: { "a/b": 1, items: ["x"] },
  patch: [
    { op: "test", path: "/a~1b", value: 1 },
    { op: "add", path: "/items/-", value: "café" },
  ],
});
const aguiRollback = callExport("agui_reduce", {
  state: { role: "viewer", count: 1 },
  patch: [
    { op: "replace", path: "/role", value: "admin" },
    { op: "test", path: "/count", value: 999 },
  ],
}, 12);

// 3. UCAN checks (valid attenuated chain, scope escalation blocked)
const ucanOk = callExport("ucan_verify_chain", {
  now: 200,
  autoTag: true,
  chain: [
    { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/**"] },
    { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:read:/repo/src/*.blood"] },
  ],
}, 16);
const ucanEsc = callExport("ucan_verify_chain", {
  now: 200,
  autoTag: true,
  chain: [
    { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/src/*.blood"] },
    { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:write:/repo/src/lib.blood"] },
  ],
});

// 4. Statechart checks (deadlock + invariant detection, clean final chart)
const scBad = callExport("statechart_check", {
  name: "buggy",
  initial: "s0",
  states: [
    { id: "s0", kind: "atomic" },
    { id: "trap", kind: "atomic" },
    { id: "orphan", kind: "atomic" },
  ],
  transitions: [{ source: "s0", event: "GO", target: "trap" }],
  invariant: "!active:trap",
}, 16);
const scOk = callExport("statechart_check", {
  name: "clean",
  initial: "start",
  states: [
    { id: "start", kind: "atomic" },
    { id: "done", kind: "final" },
  ],
  transitions: [{ source: "start", event: "FINISH", target: "done" }],
  events: ["FINISH"],
});

// 5. in-toto / DSSE / SLSA checks (valid structural + tampered digest)
const artifact = "release-wasm-payload";
const artSha = crypto.createHash("sha256").update(artifact).digest("hex");
const ptype = "application/vnd.in-toto+json";
const stmt = JSON.stringify({
  _type: "https://in-toto.io/Statement/v1",
  subject: [{ name: "blood_agent_suite.wasm", digest: { sha256: artSha } }],
  predicateType: "https://slsa.dev/provenance/v1",
  predicate: {
    buildDefinition: { buildType: "https://slsa.dev/blood/build/v1", resolvedDependencies: [] },
    runDetails: { builder: { id: "https://github.com/actions/runner" }, metadata: { invocationId: "ci-1" } },
  },
});
const pae = Buffer.from(`DSSEv1 ${Buffer.byteLength(ptype)} ${ptype} ${Buffer.byteLength(stmt)} ${stmt}`, "utf8");
const sigB64 = crypto.createHash("sha256").update(pae).digest("base64");
const payloadB64 = Buffer.from(stmt, "utf8").toString("base64");
const intotoOk = callExport("intoto_verify", {
  dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] },
  tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
  artifactText: artifact,
  policy: {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  },
}, 16);
const intotoBad = callExport("intoto_verify", {
  dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] },
  tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
  artifactText: "tampered-payload",
  policy: {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  },
});

// 6. Agent Mesh checks (ACP->A2A valid + hop overflow)
const meshOk = callExport("agent_mesh_route", {
  from: "acp",
  to: "a2a",
  traceId: "tr-wasm-1",
  hops: 0,
  maxHops: 4,
  budget: 25,
  cost: 3,
  currentNode: "edge-1",
  visited: [],
  grantedCap: "fs:read:/repo/**",
  requiredCap: "fs:read:/repo/src/lib.blood",
  payload: { jsonrpc: "2.0", id: 1, method: "session/prompt", params: { prompt: [{ type: "text", text: "héllo" }] } },
}, 16);
const meshCycle = callExport("agent_mesh_route", {
  from: "acp",
  to: "dap",
  currentNode: "gw-1",
  visited: ["gw-1"],
  payload: {},
});

const checks = [
  ["zero_host_imports", imports.length === 0],
  ["dap_init_ok", dapInit.data.ok === true && dapInit.data.sessionStateAfter === "initialized"],
  ["dap_step_before_init_blocked", dapBlocked.data.ok === false && dapBlocked.data.error?.code === "session_not_ready"],
  ["dap_utf8_and_resize", dapUtf8.resized && dapUtf8.firstReturn < 0 && dapUtf8.data.ok === true && dapUtf8.data.response?.body?.result?.includes("héllo 🚀")],
  ["agui_patch_utf8_ok", aguiOk.data.ok === true && aguiOk.data.appliedOps === 2 && aguiOk.data.state?.items?.[1] === "café"],
  ["agui_rollback_and_resize", aguiRollback.resized && aguiRollback.firstReturn < 0 && aguiRollback.data.rolledBack === true && aguiRollback.data.state?.role === "viewer"],
  ["ucan_chain_valid_and_resize", ucanOk.resized && ucanOk.firstReturn < 0 && ucanOk.data.valid === true && ucanOk.data.cryptographicVerification === false],
  ["ucan_scope_escalation_blocked", ucanEsc.data.valid === false && ucanEsc.data.error?.code === "scope_escalation"],
  ["statechart_detects_deadlock_and_resize", scBad.resized && scBad.firstReturn < 0 && scBad.data.ok === false && scBad.data.deadlocks?.includes("trap") && scBad.data.invariantViolated === true],
  ["statechart_clean_final_ok", scOk.data.ok === true && scOk.data.finalDone === true],
  ["intoto_valid_structural_and_resize", intotoOk.resized && intotoOk.firstReturn < 0 && intotoOk.data.verified === true && intotoOk.data.cryptographicVerification === false],
  ["intoto_tampered_digest_rejected", intotoBad.data.verified === false && intotoBad.data.error?.code === "digest_mismatch"],
  ["mesh_acp_to_a2a_utf8_and_resize", meshOk.resized && meshOk.firstReturn < 0 && meshOk.data.ok === true && meshOk.data.hopsAfter === 1 && meshOk.data.budgetAfter === 22 && meshOk.data.translatedPayload?.includes("héllo")],
  ["mesh_cycle_rejected", meshCycle.data.ok === false && meshCycle.data.error?.code === "cycle_detected"],
  ["dap_malformed_json_no_trap", callExport("dap_dispatch", "{broken").data.ok === false],
  ["agui_malformed_json_no_trap", callExport("agui_reduce", "{broken").data.ok === false],
  ["ucan_malformed_json_no_trap", callExport("ucan_verify_chain", "{broken").data.valid === false],
  ["statechart_malformed_json_no_trap", callExport("statechart_check", "{broken").data.ok === false],
  ["intoto_malformed_json_no_trap", callExport("intoto_verify", "{broken").data.verified === false],
  ["mesh_malformed_json_no_trap", callExport("agent_mesh_route", "{broken").data.ok === false],
  ["reg_dap_bad_wrapper_state", callExport("dap_dispatch", { sessionState: "bogus", frame: JSON.stringify({ seq: 1, type: "request", command: "initialize" }) }).data.ok === false],
  ["reg_agui_ndjson_data_substr", callExport("agui_reduce", { state: {}, events: "{\"type\":\"RUN_STARTED\"}\n{\"type\":\"TEXT_MESSAGE_CONTENT\",\"delta\":\"data: 123\"}\n{\"type\":\"RUN_FINISHED\"}\n" }).data.eventsProcessed === 3],
  ["reg_agui_copy_exfil_blocked", callExport("agui_reduce", { state: { auth: { token: "s" }, draft: {} }, allowedPrefixes: "/draft", patch: [{ op: "copy", from: "/auth/token", path: "/draft/leak" }] }).data.error?.code === "capability_denied"],
  ["reg_agui_int64_test_neq", callExport("agui_reduce", "{\"state\":{\"n\":9007199254740992},\"patch\":[{\"op\":\"test\",\"path\":\"/n\",\"value\":9007199254740993}]}").data.error?.code === "test_failed"],
  ["reg_ucan_bad_now_type", callExport("ucan_verify_chain", { now: "bad", autoTag: true, chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 0, exp: 100, nonce: "n1", caps: ["fs:read:/a"] }] }).data.error?.code === "bad_json"],
  ["reg_statechart_escapable_cycle_ok", callExport("statechart_check", { name: "r", initial: "idle", states: [{ id: "idle", kind: "atomic" }, { id: "w", kind: "atomic" }, { id: "d", kind: "final" }], transitions: [{ source: "idle", event: "GO", target: "w" }, { source: "w", event: "RETRY", target: "idle" }, { source: "w", event: "DONE", target: "d" }] }).data.ok === true],
  ["reg_statechart_true_livelock_caught", callExport("statechart_check", { name: "s", initial: "a", mode: "dfs", states: [{ id: "a", kind: "atomic" }, { id: "b", kind: "atomic" }], transitions: [{ source: "a", event: "P", target: "b" }, { source: "b", event: "Q", target: "a" }] }).data.livelockFound === true],
  ["reg_mesh_pretty_agui_to_dap", callExport("agent_mesh_route", JSON.stringify({ from: "agui", to: "dap", hops: 1, maxHops: 6, budget: 40, cost: 2, payload: { type: "TEXT_MESSAGE_CONTENT", messageId: "m1", delta: "count + 1" } }, null, 2)).data.ok === true],
  ["reg_mesh_bad_hops_type", callExport("agent_mesh_route", { from: "acp", to: "a2a", hops: "99", maxHops: 2, payload: {} }).data.error?.code === "bad_payload"],
];

const failed = checks.filter(([, ok]) => !ok).map(([n]) => n);
if (failed.length > 0) {
  console.error(`[FAIL] WASM verification failed: ${failed.join(", ")}`);
  process.exit(1);
}

const gz = zlib.gzipSync(bytes, { level: 9 }).length;
const br = zlib.brotliCompressSync(bytes).length;
console.log(
  `[PASS] blood_agent_suite.wasm: ${checks.length}/${checks.length} checks ` +
  `(raw=${bytes.length} B, gzip=${gz} B, br=${br} B, imports=0, exports=[${REQUIRED.join(", ")}])`
);
