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
import { fileURLToPath } from "node:url";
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

// 7. v0.2.0 Pure-Blood Ed25519 verification via node:crypto keygen/sign (zero host imports)
const edUcanRoot = crypto.generateKeyPairSync("ed25519");
const edUcanA = crypto.generateKeyPairSync("ed25519");
const edIntoto = crypto.generateKeyPairSync("ed25519");
const edPubHex = (pair) => pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
function canonicalUcanPayload(tok) {
  const parts = [`UCANv1 ${Buffer.byteLength(tok.version)}:${tok.version} ${Buffer.byteLength(tok.iss)}:${tok.iss} ${Buffer.byteLength(tok.aud)}:${tok.aud} ${tok.nbf}..${tok.exp} ${Buffer.byteLength(tok.nonce)}:${tok.nonce} `];
  for (const c of tok.caps) {
    const [scheme, action, ...rest] = c.split(":");
    const resource = rest.join(":");
    parts.push(`${Buffer.byteLength(scheme)}:${scheme}/${Buffer.byteLength(action)}:${action}/${Buffer.byteLength(resource)}:${resource},`);
  }
  return Buffer.from(parts.join(""), "utf8");
}
const edTok1 = { version: "1.0.0", iss: "did:key:ed-root", aud: "did:key:ed-a", nbf: 100, exp: 500, nonce: "e1", caps: ["fs:read:/repo/**"] };
edTok1.sig = `ed25519:${crypto.sign(null, canonicalUcanPayload(edTok1), edUcanRoot.privateKey).toString("hex")}`;
const edTok2 = { version: "1.0.0", iss: "did:key:ed-a", aud: "did:key:ed-b", nbf: 150, exp: 400, nonce: "e2", caps: ["fs:read:/repo/src/*.blood"] };
edTok2.sig = `ed25519-b64:${crypto.sign(null, canonicalUcanPayload(edTok2), edUcanA.privateKey).toString("base64")}`;
const edTrustedUcan = { "did:key:ed-root": edPubHex(edUcanRoot), "did:key:ed-a": edPubHex(edUcanA) };
const edRootsUcan = ["did:key:ed-root"];
const ucanEdOk = callExport("ucan_verify_chain", { now: 200, sigMode: "ed25519", trustedKeys: edTrustedUcan, trustedRoots: edRootsUcan, chain: [edTok1, edTok2] }, 16);
const ucanEdTampered = callExport("ucan_verify_chain", {
  now: 200,
  sigMode: "ed25519",
  trustedKeys: edTrustedUcan,
  trustedRoots: edRootsUcan,
  chain: [edTok1, { ...edTok2, caps: ["fs:read:/repo/src/other.blood"] }],
});
const ucanEdAutoIgnored = callExport("ucan_verify_chain", {
  now: 200,
  autoTag: true,
  sigMode: "ed25519",
  trustedKeys: edTrustedUcan,
  trustedRoots: edRootsUcan,
  chain: [{ version: "1.0.0", iss: "did:key:ed-root", aud: "did:key:ed-a", nbf: 100, exp: 500, nonce: "e1", caps: ["fs:read:/repo/**"] }],
});
const forgedRootTok = { version: "1.0.0", iss: "did:key:ed-a", aud: "did:key:ed-b", nbf: 100, exp: 500, nonce: "forged", caps: ["fs:write:/**"] };
forgedRootTok.sig = `ed25519:${crypto.sign(null, canonicalUcanPayload(forgedRootTok), edUcanA.privateKey).toString("hex")}`;
const ucanEdDelegateRoot = callExport("ucan_verify_chain", {
  now: 200,
  sigMode: "ed25519",
  trustedKeys: edTrustedUcan,
  trustedRoots: edRootsUcan,
  chain: [forgedRootTok],
});

// Load and execute the live Studio Ed25519 presets embedded in docs/app.js
const appJsPath = fileURLToPath(new URL("../docs/app.js", import.meta.url));
const appJsSrc = fs.readFileSync(appJsPath, "utf8");
const pkgStart = appJsSrc.indexOf("const PACKAGES = ");
const pkgEnd = appJsSrc.indexOf("\nlet wasmModule = ");
if (pkgStart < 0 || pkgEnd < 0) throw new Error("Could not locate PACKAGES in docs/app.js");
const studioPackages = new Function(`${appJsSrc.slice(pkgStart, pkgEnd)}\nreturn PACKAGES;`)();
const studioUcanEd = callExport("ucan_verify_chain", studioPackages.ucan.presets.find((p) => p.id === "ed25519").payload);
const studioIntotoEd = callExport("intoto_verify", studioPackages.intoto.presets.find((p) => p.id === "ed25519").payload);

const edIntotoSig = crypto.sign(null, pae, edIntoto.privateKey).toString("base64");
const intotoEdKeys = { "ci-ed25519": edPubHex(edIntoto) };
const intotoEdOk = callExport("intoto_verify", {
  sigMode: "ed25519",
  trustedKeys: intotoEdKeys,
  dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }] },
  tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
  artifactText: artifact,
  policy: {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  },
}, 16);
const intotoEdTampered = callExport("intoto_verify", {
  sigMode: "ed25519",
  trustedKeys: intotoEdKeys,
  dsseEnvelope: {
    payloadType: ptype,
    payload: Buffer.from(stmt.replace("ci-1", "ci-2"), "utf8").toString("base64"),
    signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }],
  },
  tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
  artifactText: artifact,
  policy: {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  },
});
const intotoEdWrongKey = callExport("intoto_verify", {
  sigMode: "ed25519",
  trustedKeys: { "ci-ed25519": edPubHex(edUcanRoot) },
  dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }] },
  tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
  artifactText: artifact,
  policy: {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  },
});

const checks = [
  ["zero_host_imports", imports.length === 0],
  ["ucan_ed25519_2hop_valid", ucanEdOk.resized && ucanEdOk.data.valid === true && ucanEdOk.data.cryptographicVerification === true && ucanEdOk.data.verifierMode === "ed25519_std_crypto_unaudited" && ucanEdOk.data.rootIssuer === "did:key:ed-root" && ucanEdOk.data.leafAudience === "did:key:ed-b" && JSON.stringify(ucanEdOk.data.effectiveCaps) === JSON.stringify(["fs:read:/repo/src/*.blood"])],
  ["ucan_ed25519_tampered_rejected", ucanEdTampered.data.valid === false && ucanEdTampered.data.error?.code === "signature_rejected" && ucanEdTampered.data.cryptographicVerification === false && !ucanEdTampered.data.warning?.includes("verified via")],
  ["ucan_ed25519_delegate_as_root_rejected", ucanEdDelegateRoot.data.valid === false && ucanEdDelegateRoot.data.error?.code === "untrusted_root" && ucanEdDelegateRoot.data.cryptographicVerification === false && ucanEdDelegateRoot.data.rootIssuer === ""],
  ["ucan_ed25519_autotag_ignored", ucanEdAutoIgnored.data.valid === false && ucanEdAutoIgnored.data.error?.code === "signature_rejected" && ucanEdAutoIgnored.data.cryptographicVerification === false],
  ["ucan_ed25519_conflict_missing_and_downgrade", callExport("ucan_verify_chain", { now: 200, denySignatures: true, sigMode: "ed25519", trustedKeys: edTrustedUcan, trustedRoots: edRootsUcan, chain: [edTok1] }).data.error?.code === "bad_json" && callExport("ucan_verify_chain", { now: 200, sigMode: "ed25519", trustedRoots: edRootsUcan, chain: [edTok1] }).data.error?.code === "bad_json" && callExport("ucan_verify_chain", { now: 200, sigMode: "ed25519", trustedKeys: edTrustedUcan, chain: [edTok1] }).data.error?.code === "bad_json" && callExport("ucan_verify_chain", { now: 200, trustedKeys: edTrustedUcan, chain: [edTok1] }).data.error?.code === "bad_json" && callExport("ucan_verify_chain", { now: 200, sigMode: "ed25519", trustedKeys: { a: edPubHex(edUcanRoot), b: edPubHex(edUcanRoot) }, trustedRoots: ["a"], chain: [edTok1] }).data.error?.code === "bad_json"],
  ["intoto_ed25519_valid", intotoEdOk.resized && intotoEdOk.data.verified === true && intotoEdOk.data.cryptographicVerification === true && intotoEdOk.data.verifierMode === "ed25519_std_crypto_unaudited" && intotoEdOk.data.tlogVerifierMode === "structural_non_cryptographic"],
  ["intoto_ed25519_tampered_pae_rejected", intotoEdTampered.data.verified === false && intotoEdTampered.data.error?.code === "signature_rejected" && intotoEdTampered.data.cryptographicVerification === false && !intotoEdTampered.data.warning?.includes("verified via")],
  ["intoto_ed25519_wrong_key_rejected", intotoEdWrongKey.data.verified === false && intotoEdWrongKey.data.error?.code === "signature_rejected" && intotoEdWrongKey.data.cryptographicVerification === false],
  ["intoto_ed25519_conflict_missing_and_downgrade", callExport("intoto_verify", { denyByDefault: true, sigMode: "ed25519", trustedKeys: intotoEdKeys, dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }] } }).data.error?.code === "bad_json" && callExport("intoto_verify", { sigMode: "ed25519", dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }] } }).data.error?.code === "bad_json" && callExport("intoto_verify", { trustedKeys: intotoEdKeys, dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "ci-ed25519", sig: edIntotoSig }] } }).data.error?.code === "bad_json" && callExport("intoto_verify", { sigMode: "ed25519", trustedKeys: { a: edPubHex(edIntoto), b: edPubHex(edIntoto) }, dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "a", sig: edIntotoSig }] } }).data.error?.code === "bad_json"],
  ["studio_appjs_ed25519_presets_pass", studioUcanEd.data.valid === true && studioUcanEd.data.cryptographicVerification === true && studioUcanEd.data.rootIssuer === "did:key:demo-root" && studioIntotoEd.data.verified === true && studioIntotoEd.data.cryptographicVerification === true && studioIntotoEd.data.tlogVerifierMode === "structural_non_cryptographic"],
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
  // P1 dual-review regression checks (3692f69 follow-up)
  ["p1_ucan_65th_cap_rejected", (() => {
    const caps = Array.from({ length: 64 }, (_, i) => `fs:read:/repo/f${i}`);
    caps.push("fs:write:/etc/passwd");
    const r = callExport("ucan_verify_chain", { now: 200, autoTag: true, chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps }] }).data;
    return r.valid === false && r.error?.code === "bad_capability";
  })()],
  ["p1_ucan_129th_revoked_rejected", (() => {
    const revoked = Array.from({ length: 128 }, (_, i) => `x${i}`);
    revoked.push("n1");
    const r = callExport("ucan_verify_chain", { now: 200, autoTag: true, revoked, chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo"] }] }).data;
    return r.valid === false && r.error?.code === "bad_json";
  })()],
  ["p1_ucan_bad_revoked_and_chain_types", (() => {
    const r1 = callExport("ucan_verify_chain", { now: 200, autoTag: true, revoked: "bad", chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo"] }] }).data;
    const r2 = callExport("ucan_verify_chain", { now: 200, autoTag: true, revoked: [123], chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo"] }] }).data;
    const r3 = callExport("ucan_verify_chain", { now: 200, autoTag: true, chain: "bad" }).data;
    return r1.error?.code === "bad_json" && r2.error?.code === "bad_json" && r3.error?.code === "bad_json";
  })()],
  ["p1_ucan_deny_metadata_non_crypto", (() => {
    const r = callExport("ucan_verify_chain", { now: 200, autoTag: true, denySignatures: true, chain: [{ version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo"] }] }).data;
    return r.valid === false && r.verifierMode === "deny_all" && r.cryptographicVerification === false;
  })()],
  ["p1_mesh_wrong_type_caps_and_visited65", (() => {
    const r1 = callExport("agent_mesh_route", { from: "acp", to: "a2a", grantedCap: "fs:read:/repo/**", requiredCap: ["fs:write:/etc/x"], payload: {} }).data;
    const r2 = callExport("agent_mesh_route", { from: "acp", to: "a2a", grantedCap: 123, requiredCap: "fs:read:/repo/a", payload: {} }).data;
    const visited = Array.from({ length: 64 }, (_, i) => `n${i}`);
    visited.push("dup");
    const r3 = callExport("agent_mesh_route", { from: "acp", to: "a2a", currentNode: "dup", visited, payload: {} }).data;
    const r4 = callExport("agent_mesh_route", { from: "acp", to: "a2a", currentNode: "dup", visited: [123], payload: {} }).data;
    return r1.ok === false && r2.ok === false && r3.ok === false && r4.ok === false;
  })()],
  ["p1_intoto_artifact_checked_and_wrong_type", (() => {
    const rNum = callExport("intoto_verify", { dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] }, tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }], artifactText: 123, policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    const rNo = callExport("intoto_verify", { dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] }, tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }], policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    return intotoOk.data.artifactChecked === true && rNum.verified === false && rNum.artifactChecked === false && rNo.verified === true && rNo.artifactChecked === false;
  })()],
  ["p1_intoto_tlog17_bad_ts_and_plain_payload_type", (() => {
    const tlog17 = Array.from({ length: 17 }, (_, i) => ({ logId: `r${i}`, integratedTime: 1700000000, bodySha256: artSha }));
    const r17 = callExport("intoto_verify", { dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] }, tlogEntries: tlog17, artifactText: artifact, policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    const rTs = callExport("intoto_verify", { dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] }, tlogEntries: [{ logId: "r1", integratedTime: "bad", bodySha256: artSha }], artifactText: artifact, policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    const plainPae = Buffer.from(`DSSEv1 ${Buffer.byteLength("text/plain")} text/plain ${Buffer.byteLength(stmt)} ${stmt}`, "utf8");
    const plainSig = crypto.createHash("sha256").update(plainPae).digest("base64");
    const rPlain = callExport("intoto_verify", { dsseEnvelope: { payloadType: "text/plain", payload: payloadB64, signatures: [{ keyid: "k1", sig: plainSig }] }, tlogEntries: [{ logId: "r1", integratedTime: 1700000000, bodySha256: artSha }], artifactText: artifact, policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    const rDeny = callExport("intoto_verify", { dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] }, tlogEntries: [{ logId: "r1", integratedTime: 1700000000, bodySha256: artSha }], artifactText: artifact, denyByDefault: true, policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 } }).data;
    return r17.verified === false && rTs.verified === false && rPlain.error?.code === "bad_payload_type" && rDeny.verified === false && rDeny.cryptographicVerification === false;
  })()],
  ["p1_agui_empty_allowlists_copy_bomb_tool_result", (() => {
    const ep1 = callExport("agui_reduce", { state: { a: 1 }, allowedPrefixes: "", patch: [{ op: "add", path: "/b", value: 2 }] }).data;
    const ep2 = callExport("agui_reduce", { state: { a: 1 }, allowedPrefixes: [], patch: [{ op: "add", path: "/b", value: 2 }] }).data;
    const et1 = callExport("agui_reduce", { state: {}, approvedTools: "", events: [{ type: "TOOL_CALL_START", toolCallName: "exec", args: "{}" }] }).data;
    const et2 = callExport("agui_reduce", { state: {}, approvedTools: [], events: [{ type: "TOOL_CALL_START", toolCallName: "exec", args: "{}" }] }).data;
    const bomb = callExport("agui_reduce", { state: [{ x: 1 }], patch: Array.from({ length: 20 }, () => ({ op: "copy", from: "", path: "/-" })) }).data;
    const tcr = callExport("agui_reduce", { state: {}, events: [{ type: "RUN_STARTED" }, { type: "TOOL_CALL_START", toolCallName: "s", args: "{}" }, { type: "TOOL_CALL_RESULT", toolCallId: "t1", content: "ok" }, { type: "RUN_FINISHED" }] }).data;
    return ep1.error?.code === "capability_denied" && ep2.error?.code === "capability_denied" && et1.approvedTools.length === 0 && et1.deniedTools.includes("exec") && et2.approvedTools.length === 0 && et2.deniedTools.includes("exec") && bomb.ok === false && bomb.rolledBack === true && bomb.error?.code === "state_size_exceeded" && tcr.ok === true && tcr.eventsProcessed === 4;
  })()],
  ["p1_dap_frame_id_u64_max_terminate_stopped", (() => {
    const rOvf = callExport("dap_dispatch", { sessionState: "stopped", frame: "{\"seq\":1,\"type\":\"request\",\"command\":\"scopes\",\"arguments\":{\"frameId\":18446744073709551615}}" }).data;
    const rStop = callExport("dap_dispatch", { sessionState: "running", frame: JSON.stringify({ seq: 2, type: "event", event: "stopped", body: { reason: "step" } }) }).data;
    const rTerm = callExport("dap_dispatch", { sessionState: "stopped", frame: JSON.stringify({ seq: 3, type: "request", command: "terminate" }) }).data;
    return rOvf.ok === false && rOvf.error?.code === "invalid_message" && rStop.ok === true && rStop.sessionStateAfter === "stopped" && rTerm.ok === true && rTerm.sessionStateAfter === "terminated";
  })()],
  ["p1_statechart_parallel_siblings_enter_and_limits", (() => {
    const sim = callExport("statechart_check", {
      name: "sim",
      initial: "P",
      states: [
        { id: "P", kind: "parallel" },
        { id: "A", kind: "compound", parent: "P", initial: "a1" },
        { id: "a1", kind: "atomic", parent: "A" },
        { id: "a2", kind: "final", parent: "A" },
        { id: "B", kind: "compound", parent: "P", initial: "b1" },
        { id: "b1", kind: "atomic", parent: "B" },
        { id: "b2", kind: "final", parent: "B" },
      ],
      transitions: [
        { source: "a1", event: "E", target: "a2" },
        { source: "b1", event: "E", target: "b2" },
      ],
      events: ["E"],
    }).data;
    const enterPar = callExport("statechart_check", {
      name: "ep",
      initial: "idle",
      states: [
        { id: "idle", kind: "atomic" },
        { id: "P", kind: "parallel" },
        { id: "A", kind: "compound", parent: "P", initial: "a1" },
        { id: "a1", kind: "atomic", parent: "A" },
        { id: "a2", kind: "atomic", parent: "A" },
        { id: "B", kind: "compound", parent: "P", initial: "b1" },
        { id: "b1", kind: "atomic", parent: "B" },
        { id: "b2", kind: "atomic", parent: "B" },
      ],
      transitions: [
        { source: "idle", event: "GO", target: "a2" },
        { source: "b1", event: "SB", target: "b2" },
      ],
      events: ["GO"],
    }).data;
    const trunc = callExport("statechart_check", {
      name: "tr",
      initial: "s0",
      maxDepth: 1,
      states: [{ id: "s0", kind: "atomic" }, { id: "s1", kind: "atomic" }, { id: "s2", kind: "final" }],
      transitions: [{ source: "s0", event: "A", target: "s1" }, { source: "s1", event: "B", target: "s2" }],
    }).data;
    const s129 = callExport("statechart_check", {
      name: "big",
      initial: "s0",
      states: Array.from({ length: 129 }, (_, i) => ({ id: `s${i}`, kind: "atomic" })),
      transitions: [],
    }).data;
    const t257 = callExport("statechart_check", {
      name: "bigt",
      initial: "s0",
      states: [{ id: "s0", kind: "atomic" }, { id: "s1", kind: "final" }],
      transitions: Array.from({ length: 257 }, (_, i) => ({ source: "s0", event: `E${i}`, target: "s1" })),
    }).data;
    return sim.finalActive.includes("a2") && sim.finalActive.includes("b2") && !sim.finalActive.includes("a1") && !sim.finalActive.includes("b1") && sim.finalDone === true
      && enterPar.finalActive.includes("B") && enterPar.finalActive.includes("b1") && enterPar.reachable.includes("b2")
      && trunc.truncated === true && trunc.ok === false
      && s129.ok === false && s129.truncated === true && s129.error?.code === "too_many_states"
      && t257.ok === false && t257.truncated === true && t257.error?.code === "too_many_transitions";
  })()],
  ["p1_ucan_null_and_dup_keys", (() => {
    const tok = { version: "1.0.0", iss: "did:key:r", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/r"] };
    const rNull = callExport("ucan_verify_chain", { now: 200, autoTag: true, revoked: null, chain: [tok] }).data;
    const cNull = callExport("ucan_verify_chain", { now: 200, autoTag: true, chain: null }).data;
    const dup = callExport("ucan_verify_chain", `{"now":200,"autoTag":true,"revoked":[],"revoked":["n1"],"chain":[${JSON.stringify(tok)}]}`).data;
    const ord = callExport("ucan_verify_chain", { chain: [tok], autoTag: true, now: 200 }).data;
    return rNull.valid === false && rNull.error?.code === "bad_json" && cNull.valid === false && cNull.error?.code === "bad_json" && dup.valid === false && dup.error?.code === "bad_json" && ord.valid === true;
  })()],
  ["p1_mesh_null_and_dup_keys", (() => {
    const reqNull = callExport("agent_mesh_route", { from: "acp", to: "a2a", grantedCap: "fs:read:/a", requiredCap: null, payload: {} }).data;
    const visNull = callExport("agent_mesh_route", { from: "acp", to: "a2a", currentNode: "x", visited: null, payload: {} }).data;
    const dup = callExport("agent_mesh_route", '{"from":"acp","to":"a2a","grantedCap":"fs:read:/a","requiredCap":"","requiredCap":"fs:write:/etc/passwd","payload":{}}').data;
    return reqNull.ok === false && reqNull.error?.code === "bad_payload" && visNull.ok === false && visNull.error?.code === "bad_payload" && dup.ok === false && dup.error?.code === "bad_payload";
  })()],
  ["p1_intoto_null_and_dup_keys", (() => {
    const stmt = JSON.stringify({ _type: "https://in-toto.io/Statement/v1", subject: [{ name: "a.bin", digest: { sha256: crypto.createHash("sha256").update("hi").digest("hex") } }], predicateType: "https://slsa.dev/provenance/v1", predicate: { buildDefinition: { buildType: "https://example.com/bt" }, runDetails: { builder: { id: "https://example.com/b" } } } });
    const pt = "application/vnd.in-toto+json";
    const pae = Buffer.concat([Buffer.from(`DSSEv1 ${pt.length} ${pt} ${stmt.length} `), Buffer.from(stmt)]);
    const sig = crypto.createHash("sha256").update(pae).digest("base64");
    const env = { payloadType: pt, payload: Buffer.from(stmt).toString("base64"), signatures: [{ keyid: "k1", sig }] };
    const sha = crypto.createHash("sha256").update("hi").digest("hex");
    const tlog = [{ logId: "r1", integratedTime: 1700000000, bodySha256: sha }];
    const pol = { allowedBuilders: ["https://example.com/b"], allowedBuildTypes: ["https://example.com/bt"], requireTlog: true, minSignatures: 1 };
    const aNull = callExport("intoto_verify", { dsseEnvelope: env, artifactText: null, tlogEntries: tlog, policy: pol }).data;
    const tNull = callExport("intoto_verify", { dsseEnvelope: env, tlogEntries: null, policy: pol }).data;
    const dupPt = callExport("intoto_verify", `{"dsseEnvelope":{"payloadType":"${pt}","payloadType":"text/plain","payload":"${env.payload}","signatures":[{"keyid":"k1","sig":"${sig}"}]},"tlogEntries":${JSON.stringify(tlog)},"policy":${JSON.stringify(pol)}}`).data;
    return aNull.verified === false && aNull.error?.code === "bad_json" && tNull.verified === false && tNull.error?.code === "bad_json" && dupPt.verified === false && dupPt.error?.code === "bad_json";
  })()],
  ["p1_agui_add_replace_large_key", (() => {
    const r = callExport("agui_reduce", { state: { big: Array.from({ length: 2500 }, (_, i) => i) }, patch: [{ op: "add", path: "/big", value: Array.from({ length: 2500 }, (_, i) => i + 1) }] }).data;
    return r.ok === true && r.appliedOps === 1;
  })()],
  ["p1_dap_null_and_dup_fields", (() => {
    const fNull = callExport("dap_dispatch", { sessionState: "stopped", frame: '{"seq":1,"type":"request","command":"scopes","arguments":{"frameId":null}}' }).data;
    const fDup = callExport("dap_dispatch", { sessionState: "stopped", frame: '{"seq":1,"type":"request","command":"scopes","arguments":{"frameId":1,"frameId":18446744073709551615}}' }).data;
    const aeNull = callExport("dap_dispatch", { sessionState: "stopped", allowEval: null, frame: '{"seq":1,"type":"request","command":"evaluate","arguments":{"expression":"x"}}' }).data;
    return fNull.ok === false && fNull.error?.code === "invalid_message" && fDup.ok === false && fDup.error?.code === "invalid_message" && aeNull.ok === false && aeNull.error?.code === "invalid_message";
  })()],
  ["p1_statechart_init_in_par_lcca_and_strict_json", (() => {
    const initPar = callExport("statechart_check", {
      name: "ip",
      initial: "a1",
      states: [
        { id: "P", kind: "parallel", onEntry: ["enter_P"], onExit: ["exit_P"] },
        { id: "A", kind: "compound", parent: "P", initial: "a1" },
        { id: "a1", kind: "atomic", parent: "A" },
        { id: "a2", kind: "atomic", parent: "A" },
        { id: "B", kind: "compound", parent: "P", initial: "b1" },
        { id: "b1", kind: "atomic", parent: "B" },
      ],
      transitions: [{ source: "A", event: "GO", target: "a2" }],
      events: ["GO"],
    }).data;
    const badSt = callExport("statechart_check", { name: "x", initial: "a", states: null, transitions: [] }).data;
    const badEl = callExport("statechart_check", { name: "x", initial: "a", states: [{ id: "a" }, 123], transitions: [] }).data;
    return initPar.finalActive.includes("P") && initPar.finalActive.includes("B") && initPar.finalActive.includes("b1") && initPar.finalActive.includes("a2")
      && initPar.traceActions.includes("exit_P") && initPar.traceActions.filter((x) => x === "enter_P").length === 2
      && badSt.ok === false && badSt.error?.code === "bad_json" && badEl.ok === false && badEl.error?.code === "bad_json";
  })()],
  ["p1_statechart_doc_order_and_strict_transition_fields", (() => {
    const doc = callExport("statechart_check", {
      name: "doc_order",
      initial: "P",
      states: [
        { id: "P", kind: "parallel" },
        { id: "A", kind: "compound", parent: "P", initial: "a1" },
        { id: "a1", kind: "atomic", parent: "A" },
        { id: "a2", kind: "atomic", parent: "A" },
        { id: "B", kind: "compound", parent: "P", initial: "b1" },
        { id: "b1", kind: "atomic", parent: "B" },
        { id: "O1", kind: "final" },
        { id: "O2", kind: "final" },
      ],
      transitions: [
        { source: "a1", event: "X", target: "O1" },
        { source: "b1", event: "X", target: "O2", guard: "active:a1" },
        { source: "a1", event: "GO", target: "a2" },
        { source: "a2", event: "BACK", target: "a1" },
      ],
      invariant: "!active:O2",
      events: ["GO", "BACK", "X"],
    }).data;
    const badGuardBool = callExport("statechart_check", {
      name: "bg", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: "b", guard: false }],
    }).data;
    const badGuardNull = callExport("statechart_check", {
      name: "bg", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: "b", guard: null }],
    }).data;
    const badGuardNum = callExport("statechart_check", {
      name: "bg", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: "b", guard: 123 }],
    }).data;
    const badTargetNum = callExport("statechart_check", {
      name: "bt", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: 123 }],
    }).data;
    const badTargetNull = callExport("statechart_check", {
      name: "bt", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: null }],
    }).data;
    const dupGuard = callExport("statechart_check", '{"name":"dg","initial":"a","states":[{"id":"a"},{"id":"b"}],"transitions":[{"source":"a","event":"GO","target":"b","guard":"false","guard":""}]}').data;
    const escDupGuard = callExport("statechart_check", '{"name":"edg","initial":"a","states":[{"id":"a"},{"id":"b"}],"transitions":[{"source":"a","event":"GO","target":"b","guard":"false","g\\u0075ard":""}]}').data;
    const badGuardArr = callExport("statechart_check", {
      name: "bg", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: "b", guard: [] }],
    }).data;
    const badTargetBool = callExport("statechart_check", {
      name: "bt", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: "GO", target: false }],
    }).data;
    const badSourceNum = callExport("statechart_check", {
      name: "bs", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: 1, event: "GO", target: "b" }],
    }).data;
    const badEventNum = callExport("statechart_check", {
      name: "be", initial: "a", states: [{ id: "a" }, { id: "b" }],
      transitions: [{ source: "a", event: 1, target: "b" }],
    }).data;
    const cbpExit = callExport("statechart_check", {
      name: "cbp_exit",
      initial: "P",
      states: [
        { id: "a1", kind: "atomic", parent: "A", onExit: ["exit_a1"] },
        { id: "A", kind: "compound", parent: "P", initial: "a1", onExit: ["exit_A"] },
        { id: "b1", kind: "atomic", parent: "B", onExit: ["exit_b1"] },
        { id: "B", kind: "compound", parent: "P", initial: "b1", onExit: ["exit_B"] },
        { id: "P", kind: "parallel", onExit: ["exit_P"] },
        { id: "O1", kind: "final" },
      ],
      transitions: [{ source: "a1", event: "X", target: "O1" }],
      events: ["X"],
    }).data;
    const cbpOk = JSON.stringify(cbpExit.traceActions) === JSON.stringify(["exit_b1", "exit_B", "exit_a1", "exit_A", "exit_P"]);
    return doc.ok === true && doc.invariantViolated === false && doc.finalDone === true
      && doc.finalActive?.length === 1 && doc.finalActive[0] === "O1"
      && badGuardBool.ok === false && badGuardBool.error?.code === "bad_json"
      && badGuardNull.ok === false && badGuardNull.error?.code === "bad_json"
      && badGuardNum.ok === false && badGuardNum.error?.code === "bad_json"
      && badGuardArr.ok === false && badGuardArr.error?.code === "bad_json"
      && badTargetNum.ok === false && badTargetNum.error?.code === "bad_json"
      && badTargetNull.ok === false && badTargetNull.error?.code === "bad_json"
      && badTargetBool.ok === false && badTargetBool.error?.code === "bad_json"
      && dupGuard.ok === false && dupGuard.error?.code === "bad_json"
      && escDupGuard.ok === false && escDupGuard.error?.code === "bad_json"
      && badSourceNum.ok === false && badSourceNum.error?.code === "bad_json"
      && badEventNum.ok === false && badEventNum.error?.code === "bad_json"
      && cbpOk;
  })()],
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
