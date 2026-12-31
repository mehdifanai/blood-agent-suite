#!/usr/bin/env node
/**
 * Reproducible benchmark suite across:
 * 1. Blood WASM (`blood_agent_suite.wasm`, in-process, 0 host imports)
 * 2. Blood Native (`agent_suite_cli`, cold-start process invocation — explicitly labeled)
 * 3. Node.js V8 peer (equivalent in-process JS implementations)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const cliPath = path.resolve(process.argv[2] || ".blood-db/agent_suite_cli.exe");
const wasmPath = path.resolve(process.argv[3] || ".blood-db/blood_agent_suite.wasm");
const iters = Number(process.argv[4] || 4000);

const artifact = "bench-release-artifact";
const artSha = crypto.createHash("sha256").update(artifact).digest("hex");
const ptype = "application/vnd.in-toto+json";
const stmt = JSON.stringify({
  _type: "https://in-toto.io/Statement/v1",
  subject: [{ name: "artifact.wasm", digest: { sha256: artSha } }],
  predicateType: "https://slsa.dev/provenance/v1",
  predicate: {
    buildDefinition: { buildType: "https://slsa.dev/blood/build/v1", resolvedDependencies: [] },
    runDetails: { builder: { id: "https://github.com/actions/runner" }, metadata: { invocationId: "bench-1" } },
  },
});
const pae = Buffer.from(`DSSEv1 ${Buffer.byteLength(ptype)} ${ptype} ${Buffer.byteLength(stmt)} ${stmt}`, "utf8");
const sigB64 = crypto.createHash("sha256").update(pae).digest("base64");
const payloadB64 = Buffer.from(stmt, "utf8").toString("base64");

const PAYLOADS = {
  dap: JSON.stringify({ seq: 1, type: "request", command: "initialize", arguments: { clientID: "bench", adapterID: "blood-dap" } }),
  agui: JSON.stringify({
    state: { count: 1, role: "viewer", items: ["a", "b"] },
    patch: [
      { op: "test", path: "/role", value: "viewer" },
      { op: "replace", path: "/count", value: 2 },
      { op: "add", path: "/items/-", value: "c" },
    ],
  }),
  ucan: JSON.stringify({
    now: 200,
    autoTag: true,
    chain: [
      { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/**"] },
      { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:read:/repo/src/*.blood"] },
    ],
  }),
  statechart: JSON.stringify({
    name: "wf",
    initial: "idle",
    states: [
      { id: "idle", kind: "atomic" },
      { id: "running", kind: "atomic" },
      { id: "done", kind: "final" },
    ],
    transitions: [
      { source: "idle", event: "START", target: "running" },
      { source: "running", event: "FINISH", target: "done" },
    ],
    invariant: "!active:error",
  }),
  intoto: JSON.stringify({
    dsseEnvelope: { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] },
    tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
    artifactText: artifact,
    policy: {
      allowedBuilders: ["https://github.com/actions/runner"],
      allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
      requireTlog: true,
      minSignatures: 1,
    },
  }),
  mesh: JSON.stringify({
    from: "acp",
    to: "a2a",
    traceId: "tr-bench",
    hops: 0,
    maxHops: 8,
    budget: 100,
    cost: 4,
    currentNode: "gw-1",
    visited: ["edge-0"],
    grantedCap: "fs:read:/repo/**",
    requiredCap: "fs:read:/repo/src/lib.blood",
    payload: { jsonrpc: "2.0", id: 7, method: "session/prompt", params: { prompt: [{ type: "text", text: "inspect" }] } },
  }),
};

const EXPORTS = {
  dap: "dap_dispatch",
  agui: "agui_reduce",
  ucan: "ucan_verify_chain",
  statechart: "statechart_check",
  intoto: "intoto_verify",
  mesh: "agent_mesh_route",
};

function median(samples) {
  const s = [...samples].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

function measure(fn, total) {
  const samples = [];
  const batch = Math.max(50, Math.floor(total / 20));
  for (let i = 0; i < 200; i++) fn();
  for (let s = 0; s < 20; s++) {
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < batch; i++) fn();
    samples.push(Number(process.hrtime.bigint() - t0) / batch);
  }
  const ns = median(samples);
  return { median_us: Number((ns / 1000).toFixed(2)), ops_sec: Math.round(1e9 / ns) };
}

// 1. Blood WASM
const wasmBytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(wasmBytes);
const inst = await WebAssembly.instantiate(mod, {});
inst.exports.__wasm_call_ctors?.();
const ex = inst.exports;
const enc = new TextEncoder();

const wasmResults = {};
for (const [key, expName] of Object.entries(EXPORTS)) {
  const inBytes = enc.encode(PAYLOADS[key]);
  const inPtr = ex.blood_alloc(inBytes.length, 16) >>> 0;
  const outCap = 16384;
  const outPtr = ex.blood_alloc(outCap, 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(inBytes, inPtr);
  wasmResults[key] = measure(() => {
    const n = ex[expName](inPtr, inBytes.length, outPtr, outCap);
    if (n <= 0) throw new Error(`${expName} returned ${n}`);
  }, iters);
  ex.blood_free(inPtr, inBytes.length);
  ex.blood_free(outPtr, outCap);
}

// 1b. Reproducible Ed25519 WASM timing (50 iterations after 5 warmups)
const edUcanRoot = crypto.generateKeyPairSync("ed25519");
const edUcanA = crypto.generateKeyPairSync("ed25519");
const edIntotoKey = crypto.generateKeyPairSync("ed25519");
const edPubHex = (pair) => pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
function canonicalUcan(tok) {
  const parts = [`UCANv1 ${Buffer.byteLength(tok.version)}:${tok.version} ${Buffer.byteLength(tok.iss)}:${tok.iss} ${Buffer.byteLength(tok.aud)}:${tok.aud} ${tok.nbf}..${tok.exp} ${Buffer.byteLength(tok.nonce)}:${tok.nonce} `];
  for (const c of tok.caps) {
    const [scheme, action, ...rest] = c.split(":");
    const resource = rest.join(":");
    parts.push(`${Buffer.byteLength(scheme)}:${scheme}/${Buffer.byteLength(action)}:${action}/${Buffer.byteLength(resource)}:${resource},`);
  }
  return Buffer.from(parts.join(""), "utf8");
}
const edTok1 = { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/**"] };
edTok1.sig = `ed25519:${crypto.sign(null, canonicalUcan(edTok1), edUcanRoot.privateKey).toString("hex")}`;
const edTok2 = { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:read:/repo/src/*.blood"] };
edTok2.sig = `ed25519-b64:${crypto.sign(null, canonicalUcan(edTok2), edUcanA.privateKey).toString("base64")}`;
const edPayloads = {
  ucan_ed25519_2hop: JSON.stringify({
    now: 200,
    sigMode: "ed25519",
    trustedKeys: { "did:key:root": edPubHex(edUcanRoot), "did:key:a": edPubHex(edUcanA) },
    trustedRoots: ["did:key:root"],
    chain: [edTok1, edTok2],
  }),
  intoto_ed25519_1sig: JSON.stringify({
    sigMode: "ed25519",
    trustedKeys: { "k-ed": edPubHex(edIntotoKey) },
    dsseEnvelope: {
      payloadType: ptype,
      payload: payloadB64,
      signatures: [{ keyid: "k-ed", sig: crypto.sign(null, pae, edIntotoKey.privateKey).toString("base64") }],
    },
    tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }],
    artifactText: artifact,
    policy: {
      allowedBuilders: ["https://github.com/actions/runner"],
      allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
      requireTlog: true,
      minSignatures: 1,
    },
  }),
};
const edExportMap = { ucan_ed25519_2hop: "ucan_verify_chain", intoto_ed25519_1sig: "intoto_verify" };
const dec = new TextDecoder();
const edWasmResults = {};
function assertEd25519Result(key, outPtr, n) {
  const parsed = JSON.parse(dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)));
  const ok = key === "ucan_ed25519_2hop" ? parsed.valid === true : parsed.verified === true;
  if (!ok || parsed.cryptographicVerification !== true) {
    throw new Error(`${key} Ed25519 benchmark returned non-verified output: ${JSON.stringify(parsed)}`);
  }
}
for (const [key, expName] of Object.entries(edExportMap)) {
  const inBytes = enc.encode(edPayloads[key]);
  const inPtr = ex.blood_alloc(inBytes.length, 16) >>> 0;
  const outCap = 16384;
  const outPtr = ex.blood_alloc(outCap, 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(inBytes, inPtr);
  for (let w = 0; w < 5; w++) {
    const n = ex[expName](inPtr, inBytes.length, outPtr, outCap);
    if (n <= 0) throw new Error(`${expName} warmup returned ${n}`);
    if (w === 0) assertEd25519Result(key, outPtr, n);
  }
  const edIters = 50;
  const t0 = process.hrtime.bigint();
  let lastN = 0;
  for (let i = 0; i < edIters; i++) {
    const n = ex[expName](inPtr, inBytes.length, outPtr, outCap);
    if (n <= 0) throw new Error(`${expName} returned ${n}`);
    lastN = n;
  }
  const meanUs = Number(process.hrtime.bigint() - t0) / edIters / 1000;
  assertEd25519Result(key, outPtr, lastN);
  edWasmResults[key] = { mean_us: Number(meanUs.toFixed(1)), iters: edIters };
  ex.blood_free(inPtr, inBytes.length);
  ex.blood_free(outPtr, outCap);
}

// 2. Node.js V8 equivalent in-process peers
function nodeDap(raw) {
  const msg = JSON.parse(raw);
  const resp = JSON.stringify({ seq: 1, type: "response", request_seq: msg.seq, success: true, command: msg.command, body: { supportsConfigurationDoneRequest: true } });
  return JSON.stringify({ ok: msg.command === "initialize", sessionStateAfter: "initialized", framedResponse: `Content-Length: ${Buffer.byteLength(resp)}\r\n\r\n${resp}` });
}
function nodeAgui(raw) {
  const doc = JSON.parse(raw);
  const next = structuredClone(doc.state);
  for (const op of doc.patch) {
    if (op.op === "test" && next[op.path.slice(1)] !== op.value) return JSON.stringify({ ok: false, rolledBack: true, state: doc.state });
    if (op.op === "replace") next[op.path.slice(1)] = op.value;
    if (op.op === "add") next.items.push(op.value);
  }
  return JSON.stringify({ ok: true, rolledBack: false, appliedOps: doc.patch.length, state: next });
}
function nodeUcan(raw) {
  const doc = JSON.parse(raw);
  const ok = doc.chain.length >= 1 && doc.chain.every((t) => t.nbf <= doc.now && doc.now < t.exp);
  return JSON.stringify({ valid: ok, chainLength: doc.chain.length, cryptographicVerification: false });
}
function nodeStatechart(raw) {
  const doc = JSON.parse(raw);
  const visited = new Set([doc.initial]);
  const q = [doc.initial];
  while (q.length) {
    const cur = q.shift();
    for (const tr of doc.transitions) {
      if (tr.source === cur && !visited.has(tr.target)) {
        visited.add(tr.target);
        q.push(tr.target);
      }
    }
  }
  return JSON.stringify({ ok: true, statesExplored: visited.size });
}
function nodeIntoto(raw) {
  const doc = JSON.parse(raw);
  const body = Buffer.from(doc.dsseEnvelope.payload, "base64");
  const pt = doc.dsseEnvelope.payloadType;
  const p = Buffer.from(`DSSEv1 ${Buffer.byteLength(pt)} ${pt} ${body.length} `, "utf8");
  const h = crypto.createHash("sha256").update(p).update(body).digest("base64");
  const a = crypto.createHash("sha256").update(doc.artifactText).digest("hex");
  const st = JSON.parse(body.toString("utf8"));
  return JSON.stringify({ verified: h === doc.dsseEnvelope.signatures[0].sig && a === st.subject[0].digest.sha256 });
}
function nodeMesh(raw) {
  const doc = JSON.parse(raw);
  const ok = doc.hops < doc.maxHops && doc.cost <= doc.budget && !doc.visited.includes(doc.currentNode);
  return JSON.stringify({ ok, hopsAfter: doc.hops + 1, budgetAfter: doc.budget - doc.cost });
}

const nodeResults = {
  dap: measure(() => nodeDap(PAYLOADS.dap), iters),
  agui: measure(() => nodeAgui(PAYLOADS.agui), iters),
  ucan: measure(() => nodeUcan(PAYLOADS.ucan), iters),
  statechart: measure(() => nodeStatechart(PAYLOADS.statechart), iters),
  intoto: measure(() => nodeIntoto(PAYLOADS.intoto), iters),
  mesh: measure(() => nodeMesh(PAYLOADS.mesh), iters),
};

// 3. Blood Native CLI (process cold-start + execution, 15 samples per subcommand)
const cliResults = {};
const cliBytes = fs.existsSync(cliPath) ? fs.statSync(cliPath).size : 0;
if (cliBytes > 0) {
  for (const key of Object.keys(EXPORTS)) {
    const samples = [];
    // Warm OS page cache
    execFileSync(cliPath, [key], { input: PAYLOADS[key], encoding: "utf8" });
    for (let i = 0; i < 15; i++) {
      const t0 = process.hrtime.bigint();
      execFileSync(cliPath, [key], { input: PAYLOADS[key], encoding: "utf8" });
      samples.push(Number(process.hrtime.bigint() - t0) / 1e6);
    }
    cliResults[key] = { cold_start_median_ms: Number(median(samples).toFixed(2)) };
  }
}

console.log(JSON.stringify({
  platform: `${process.platform} ${process.arch}`,
  node_version: process.version,
  wasm_raw_bytes: wasmBytes.length,
  cli_raw_bytes: cliBytes,
  iters_per_workload: iters,
  blood_wasm_in_process: wasmResults,
  ed25519_wasm_in_process: edWasmResults,
  node_v8_in_process: nodeResults,
  blood_native_cli_spawn: cliResults,
}, null, 2));
