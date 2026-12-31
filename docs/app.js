const enc = new TextEncoder();
const dec = new TextDecoder();

const PACKAGES = {
  dap: {
    exportName: "dap_dispatch",
    summary: "Strict DAP 1.68 Content-Length framer, 16 typed commands, algebraic effects (ProcessCap, BreakpointCap, MemoryReadCap, EvalCap), and lifecycle state machine.",
    okField: "ok",
    presets: [
      {
        id: "init",
        label: "Initialize",
        payload: { seq: 1, type: "request", command: "initialize", arguments: { clientID: "studio", adapterID: "blood-dap", supportsRunInTerminalRequest: true } },
      },
      {
        id: "eval",
        label: "Stopped Eval (UTF-8)",
        payload: { sessionState: "stopped", frame: JSON.stringify({ seq: 3, type: "request", command: "evaluate", arguments: { expression: "count + 1 // héllo", frameId: 10 } }) },
      },
      {
        id: "blocked",
        label: "Step Before Init (Blocked)",
        payload: { seq: 2, type: "request", command: "stepIn" },
      },
    ],
  },
  agui: {
    exportName: "agui_reduce",
    summary: "AG-UI SSE/NDJSON event framer, deterministic RFC 6901/6902 atomic JSON Patch reducer with full rollback, and ToolApprovalCap / StatePatchCap effects.",
    okField: "ok",
    presets: [
      {
        id: "all6",
        label: "All 6 Patch Ops",
        payload: {
          state: { "a/b": 1, "~c": 2, items: ["x", "y"] },
          patch: [
            { op: "test", path: "/a~1b", value: 1 },
            { op: "replace", path: "/~0c", value: 20 },
            { op: "add", path: "/items/-", value: "z" },
            { op: "copy", from: "/items/0", path: "/first" },
            { op: "move", from: "/items/1", path: "/second" },
            { op: "remove", path: "/a~1b" },
          ],
        },
      },
      {
        id: "rollback",
        label: "Atomic Rollback",
        payload: {
          state: { role: "viewer", count: 1 },
          patch: [
            { op: "replace", path: "/role", value: "admin" },
            { op: "test", path: "/count", value: 999 },
          ],
        },
      },
      {
        id: "sse",
        label: "SSE + Tool Guard",
        payload: {
          state: {},
          approvedTools: "search,lookup",
          events: "data: {\"type\":\"RUN_STARTED\"}\n\ndata: {\"type\":\"TEXT_MESSAGE_CONTENT\",\"delta\":\"hi \"}\n\ndata: {\"type\":\"TOOL_CALL_START\",\"toolCallName\":\"search\",\"args\":\"{}\"}\n\ndata: {\"type\":\"TOOL_CALL_START\",\"toolCallName\":\"exec_shell\",\"args\":\"{}\"}\n\ndata: {\"type\":\"RUN_FINISHED\"}\n\n",
        },
      },
    ],
  },
  ucan: {
    exportName: "ucan_verify_chain",
    summary: "UCAN v1 / Biscuit-style attenuated capability tokens with linear struct DelegationPermit, traversal rejection, TTL bounds, and pure-Blood Ed25519SigCap (std.crypto, zero FFI, upstream pre-alpha/unaudited). Default StructuralSigCap remains non-cryptographic.",
    okField: "valid",
    presets: [
      {
        id: "ed25519",
        label: "Ed25519 Verified (RFC 8032)",
        payload: {
          now: 200,
          sigMode: "ed25519",
          trustedKeys: {
            "did:key:demo-root": "117bc3498e3ae288b4d783bfcd1e7553880eaa49b935668743307051be59da48",
            "did:key:demo-agent-a": "0ef27f167430a788a72efaf03c43ec03a1b6d26b76974dbad395ad41433a20ea",
          },
          trustedRoots: ["did:key:demo-root"],
          chain: [
            {
              version: "1.0.0",
              iss: "did:key:demo-root",
              aud: "did:key:demo-agent-a",
              nbf: 100,
              exp: 500,
              nonce: "ed-n1",
              caps: ["fs:read:/repo/**"],
              sig: "ed25519:4452a6eeea88771abd06eaee0bb022b6a9e9dca611cb85f450b9dd9256e45cac079d9016cf7c04913825db8f307e5cda9980d6f4ec23154d7b55f5b26ef7db0a",
            },
            {
              version: "1.0.0",
              iss: "did:key:demo-agent-a",
              aud: "did:key:demo-agent-b",
              nbf: 150,
              exp: 400,
              nonce: "ed-n2",
              caps: ["fs:read:/repo/src/*.blood"],
              sig: "ed25519-b64:USUXBeb0bnSSJulXcRsnQFBM8vcUTAqPvFbZDUoD+ol/ChFYqTCQ9/0d5svwp3wGwjNUfexYPhIErFDGfrO7CQ==",
            },
          ],
        },
      },
      {
        id: "valid",
        label: "Structural 2-Hop Chain",
        payload: {
          now: 200,
          autoTag: true,
          chain: [
            { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/**"] },
            { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:read:/repo/src/*.blood"] },
          ],
        },
      },
      {
        id: "escalate",
        label: "Scope Escalation (Blocked)",
        payload: {
          now: 200,
          autoTag: true,
          chain: [
            { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/src/*.blood"] },
            { version: "1.0.0", iss: "did:key:a", aud: "did:key:b", nbf: 150, exp: 400, nonce: "n2", caps: ["fs:write:/repo/src/lib.blood"] },
          ],
        },
      },
      {
        id: "traversal",
        label: "Path Traversal (Blocked)",
        payload: {
          now: 200,
          autoTag: true,
          chain: [
            { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "n1", caps: ["fs:read:/repo/../etc/passwd"] },
          ],
        },
      },
    ],
  },
  statechart: {
    exportName: "statechart_check",
    summary: "SCXML / XState-compatible hierarchical statechart interpreter (atomic, compound, parallel, final, shallow history) plus bounded BFS/DFS deadlock, livelock, and invariant model checker.",
    okField: "ok",
    presets: [
      {
        id: "clean",
        label: "Clean Final Chart",
        payload: {
          name: "pipeline",
          initial: "idle",
          states: [
            { id: "idle", kind: "atomic", onEntry: ["enter_idle"] },
            { id: "running", kind: "atomic", onEntry: ["enter_running"] },
            { id: "done", kind: "final", onEntry: ["enter_done"] },
          ],
          transitions: [
            { source: "idle", event: "START", target: "running", actions: ["begin"] },
            { source: "running", event: "COMPLETE", target: "done", actions: ["finish"] },
          ],
          invariant: "!active:error",
          events: ["START", "COMPLETE"],
        },
      },
      {
        id: "deadlock",
        label: "Deadlock + Invariant",
        payload: {
          name: "buggy",
          initial: "s0",
          states: [
            { id: "s0", kind: "atomic" },
            { id: "s1", kind: "atomic" },
            { id: "trap", kind: "atomic" },
            { id: "orphan", kind: "atomic" },
          ],
          transitions: [
            { source: "s0", event: "GO", target: "s1" },
            { source: "s1", event: "FAIL", target: "trap" },
          ],
          invariant: "!active:trap",
        },
      },
      {
        id: "livelock",
        label: "Livelock Cycle (DFS)",
        payload: {
          name: "spin",
          initial: "a",
          mode: "dfs",
          states: [
            { id: "a", kind: "atomic" },
            { id: "b", kind: "atomic" },
          ],
          transitions: [
            { source: "a", event: "PING", target: "b" },
            { source: "b", event: "PONG", target: "a" },
          ],
        },
      },
    ],
  },
  intoto: {
    exportName: "intoto_verify",
    summary: "DSSE v1 canonical PAE, in-toto Statement v1, SLSA v1.0 SHA-256 provenance matching, and pure-Blood Ed25519SigCap (std.crypto, zero FFI, upstream pre-alpha/unaudited). TransparencyLogCap (StructuralLogCap) remains structural-only.",
    okField: "verified",
    presets: [
      {
        id: "ed25519",
        label: "Ed25519 Verified (RFC 8032)",
        payload: {
          sigMode: "ed25519",
          trustedKeys: {
            "demo-ci-ed25519": "54735a02966cc4d04175493f107876c41a2dfe31f20829eba6fff4fe3f3ddf49",
          },
          dsseEnvelope: {
            payloadType: "application/vnd.in-toto+json",
            payload: "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoiYmxvb2RfYWdlbnRfc3VpdGUud2FzbSIsImRpZ2VzdCI6eyJzaGEyNTYiOiJiMDhmYTI3YzllNTQzNTY2ODI4MTkxY2NmZTc3YmNkNmY4Zjg2MzA3ZTNjNGJkNjM5NmJiZmQ4Y2E3MWM5YTMzIn19XSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vc2xzYS5kZXYvcHJvdmVuYW5jZS92MSIsInByZWRpY2F0ZSI6eyJidWlsZERlZmluaXRpb24iOnsiYnVpbGRUeXBlIjoiaHR0cHM6Ly9zbHNhLmRldi9ibG9vZC9idWlsZC92MSIsInJlc29sdmVkRGVwZW5kZW5jaWVzIjpbXX0sInJ1bkRldGFpbHMiOnsiYnVpbGRlciI6eyJpZCI6Imh0dHBzOi8vZ2l0aHViLmNvbS9hY3Rpb25zL3J1bm5lciJ9LCJtZXRhZGF0YSI6eyJpbnZvY2F0aW9uSWQiOiJkZW1vLWVkMjU1MTktMSJ9fX19",
            signatures: [
              {
                keyid: "demo-ci-ed25519",
                sig: "5n9hHJTKncHCefT2UEEfC8nvXpzqpKrPKQuyTRaIyxj3vYBdIa9THTqUn5b94V8p4wHZzkYjJF7i+0WJo/9nBw==",
              },
            ],
          },
          tlogEntries: [
            {
              logId: "rekor-demo-structural",
              integratedTime: 1700000000,
              bodySha256: "b08fa27c9e543566828191ccfe77bcd6f8f86307e3c4bd6396bbfd8ca71c9a33",
            },
          ],
          artifactText: "blood-agent-suite-wasm-sample",
          policy: {
            allowedBuilders: ["https://github.com/actions/runner"],
            allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
            requireTlog: true,
            minSignatures: 1,
          },
        },
      },
      { id: "valid", label: "Structural Bundle (SHA-256)", dynamic: "valid" },
      { id: "tampered", label: "Tampered Digest (Blocked)", dynamic: "tampered" },
      { id: "deny", label: "Deny-by-Default Empty Policy", dynamic: "deny" },
    ],
  },
  mesh: {
    exportName: "agent_mesh_route",
    summary: "Cross-protocol AI Agent Mesh translator bridging ACP, A2A, AG-UI, and DAP with hop limits, cycle detection, budget monotonicity, and blood_ucan attenuation.",
    okField: "ok",
    presets: [
      {
        id: "acp2a2a",
        label: "ACP → A2A (Attenuated)",
        payload: {
          from: "acp",
          to: "a2a",
          traceId: "tr-1",
          hops: 0,
          maxHops: 6,
          budget: 50,
          cost: 5,
          currentNode: "router-1",
          visited: [],
          grantedCap: "fs:read:/repo/**",
          requiredCap: "fs:read:/repo/src/lib.blood",
          payload: { jsonrpc: "2.0", id: 7, method: "session/prompt", params: { prompt: [{ type: "text", text: "inspect code" }] } },
        },
      },
      {
        id: "agui2dap",
        label: "AG-UI → DAP (Framed)",
        payload: {
          from: "agui",
          to: "dap",
          traceId: "tr-2",
          hops: 1,
          maxHops: 6,
          budget: 40,
          cost: 2,
          currentNode: "dbg-gw",
          visited: ["edge"],
          payload: { type: "TEXT_MESSAGE_CONTENT", messageId: "m1", delta: "count + 1" },
        },
      },
      {
        id: "cycle",
        label: "Cycle Detected (Blocked)",
        payload: {
          from: "acp",
          to: "a2a",
          currentNode: "gw-1",
          visited: ["edge-0", "gw-1"],
          payload: {},
        },
      },
    ],
  },
};

let wasmModule = null;
let wasmInstance = null;
let activePkg = "dap";
let cachedIntotoPresets = null;

const statusEl = document.getElementById("wasm-status");
const panelEl = document.getElementById("panel-studio");
const presetBarEl = document.getElementById("preset-bar");
const pkgSummaryEl = document.getElementById("pkg-summary");
const exportEl = document.getElementById("active-export");
const latencyEl = document.getElementById("latency-readout");
const inputEl = document.getElementById("studio-input");
const outputEl = document.getElementById("studio-output");
const inputBytesEl = document.getElementById("input-bytes");
const verdictPillEl = document.getElementById("verdict-pill");
const liveBenchOutEl = document.getElementById("live-bench-out");
const srStatusEl = document.getElementById("sr-status");
const themeBtn = document.getElementById("theme-toggle");

function announce(msg) {
  srStatusEl.textContent = msg;
}

function setPill(el, text, kind) {
  el.textContent = text;
  el.className = kind ? `pill pill-${kind}` : "pill";
}

function bytesToHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  let bin = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

async function buildIntotoPresets() {
  if (cachedIntotoPresets) return cachedIntotoPresets;
  const artifact = "blood-agent-suite-wasm-sample";
  const artHash = await crypto.subtle.digest("SHA-256", enc.encode(artifact));
  const artSha = bytesToHex(artHash);
  const ptype = "application/vnd.in-toto+json";
  const stmt = JSON.stringify({
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "blood_agent_suite.wasm", digest: { sha256: artSha } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: { buildType: "https://slsa.dev/blood/build/v1", resolvedDependencies: [] },
      runDetails: { builder: { id: "https://github.com/actions/runner" }, metadata: { invocationId: "demo-1" } },
    },
  });
  const paeBytes = enc.encode(`DSSEv1 ${enc.encode(ptype).length} ${ptype} ${enc.encode(stmt).length} ${stmt}`);
  const sigHash = await crypto.subtle.digest("SHA-256", paeBytes);
  const sigB64 = bytesToBase64(sigHash);
  const payloadB64 = bytesToBase64(enc.encode(stmt));
  const env = { payloadType: ptype, payload: payloadB64, signatures: [{ keyid: "k1", sig: sigB64 }] };
  const tlog = [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: artSha }];
  const policy = {
    allowedBuilders: ["https://github.com/actions/runner"],
    allowedBuildTypes: ["https://slsa.dev/blood/build/v1"],
    requireTlog: true,
    minSignatures: 1,
  };
  cachedIntotoPresets = {
    valid: { dsseEnvelope: env, tlogEntries: tlog, artifactText: artifact, policy },
    tampered: { dsseEnvelope: env, tlogEntries: tlog, artifactText: "tampered-artifact", policy },
    deny: { dsseEnvelope: env, tlogEntries: [], artifactText: artifact, policy: { allowedBuilders: [], allowedBuildTypes: [], requireTlog: true, minSignatures: 1 } },
  };
  return cachedIntotoPresets;
}

function instantiateWasm() {
  const inst = new WebAssembly.Instance(wasmModule, {});
  if (typeof inst.exports.__wasm_call_ctors === "function") {
    inst.exports.__wasm_call_ctors();
  }
  wasmInstance = inst;
}

function callExport(exportName, text) {
  if (!wasmInstance) throw new Error("WASM module is still loading");
  const ex = wasmInstance.exports;
  const fn = ex[exportName];
  if (typeof fn !== "function") throw new Error(`Missing export: ${exportName}`);
  const inBytes = enc.encode(text);
  let outCap = Math.max(4096, inBytes.length * 3 + 1024);
  let inPtr = 0;
  let outPtr = 0;
  try {
    inPtr = ex.blood_alloc(inBytes.length || 1, 16) >>> 0;
    outPtr = ex.blood_alloc(outCap, 16) >>> 0;
    new Uint8Array(ex.memory.buffer).set(inBytes, inPtr);
    let n = fn(inPtr, inBytes.length, outPtr, outCap);
    if (n < 0) {
      ex.blood_free(outPtr, outCap);
      outPtr = 0;
      outCap = -n + 64;
      outPtr = ex.blood_alloc(outCap, 16) >>> 0;
      n = fn(inPtr, inBytes.length, outPtr, outCap);
    }
    const rawOut = n > 0 ? dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)) : "{}";
    return JSON.parse(rawOut);
  } catch (err) {
    instantiateWasm();
    throw err;
  } finally {
    if (ex === wasmInstance.exports) {
      if (inPtr) ex.blood_free(inPtr, inBytes.length || 1);
      if (outPtr) ex.blood_free(outPtr, outCap);
    }
  }
}

function updateInputBytes() {
  inputBytesEl.textContent = `${enc.encode(inputEl.value).length.toLocaleString()} B`;
}

function runCurrent() {
  const spec = PACKAGES[activePkg];
  try {
    const t0 = performance.now();
    const res = callExport(spec.exportName, inputEl.value);
    const us = (performance.now() - t0) * 1000;
    outputEl.textContent = JSON.stringify(res, null, 2);
    latencyEl.textContent = us > 0 ? `${us.toFixed(1)} µs` : "< 100 µs";
    const passed = Boolean(res[spec.okField]);
    setPill(verdictPillEl, passed ? "accepted" : "rejected", passed ? "ok" : "accent");
    const timingLabel = us > 0 ? `${us.toFixed(1)} microseconds` : "under 100 microseconds";
    announce(`${spec.exportName} finished: ${passed ? "accepted" : "rejected"} in ${timingLabel}.`);
  } catch (err) {
    outputEl.textContent = `WASM execution error: ${err.message}`;
    setPill(verdictPillEl, "error", "accent");
  }
}

async function applyPreset(preset) {
  let obj = preset.payload;
  if (preset.dynamic) {
    const map = await buildIntotoPresets();
    obj = map[preset.dynamic];
  }
  inputEl.value = JSON.stringify(obj, null, 2);
  updateInputBytes();
  presetBarEl.querySelectorAll(".preset-btn").forEach((b) => {
    b.classList.toggle("is-active", b.dataset.presetId === preset.id);
  });
  if (wasmInstance) runCurrent();
}

async function selectPackage(pkgKey) {
  activePkg = pkgKey;
  const spec = PACKAGES[pkgKey];
  exportEl.textContent = spec.exportName;
  pkgSummaryEl.textContent = spec.summary;
  panelEl.setAttribute("aria-labelledby", `tab-${pkgKey}`);

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.pkg === pkgKey;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
  });

  presetBarEl.replaceChildren();
  for (const preset of spec.presets) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-btn";
    btn.dataset.presetId = preset.id;
    btn.textContent = preset.label;
    btn.addEventListener("click", () => applyPreset(preset));
    presetBarEl.appendChild(btn);
  }
  await applyPreset(spec.presets[0]);
}

async function runLiveBenchmark() {
  if (!wasmInstance) return;
  const intotoMap = await buildIntotoPresets();
  const cases = {
    dap: JSON.stringify(PACKAGES.dap.presets[0].payload),
    agui: JSON.stringify(PACKAGES.agui.presets[0].payload),
    ucan: JSON.stringify(PACKAGES.ucan.presets[0].payload),
    statechart: JSON.stringify(PACKAGES.statechart.presets[0].payload),
    intoto: JSON.stringify(intotoMap.valid),
    mesh: JSON.stringify(PACKAGES.mesh.presets[0].payload),
  };
  const iters = 200;
  const summary = [];
  for (const [key, spec] of Object.entries(PACKAGES)) {
    const payload = cases[key];
    for (let i = 0; i < 20; i++) callExport(spec.exportName, payload);
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) callExport(spec.exportName, payload);
    const us = ((performance.now() - t0) * 1000) / iters;
    summary.push(`${key}: ${us.toFixed(1)} µs`);
  }
  liveBenchOutEl.textContent = `Live browser WASM (${iters}× each): ${summary.join(" · ")}`;
  announce("Live browser benchmark complete.");
}

function initTheme() {
  const saved = localStorage.getItem("blood-agent-suite-theme") || "dark";
  document.documentElement.dataset.theme = saved;
  themeBtn.textContent = saved === "dark" ? "Light mode" : "Dark mode";
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("blood-agent-suite-theme", next);
    themeBtn.textContent = next === "dark" ? "Light mode" : "Dark mode";
  });
}

async function init() {
  initTheme();
  const tabs = [...document.querySelectorAll(".tab-btn")];
  tabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => selectPackage(btn.dataset.pkg));
    btn.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowRight") {
        ev.preventDefault();
        tabs[(idx + 1) % tabs.length].focus();
        selectPackage(tabs[(idx + 1) % tabs.length].dataset.pkg);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        tabs[(idx - 1 + tabs.length) % tabs.length].focus();
        selectPackage(tabs[(idx - 1 + tabs.length) % tabs.length].dataset.pkg);
      } else if (ev.key === "Home") {
        ev.preventDefault();
        tabs[0].focus();
        selectPackage(tabs[0].dataset.pkg);
      } else if (ev.key === "End") {
        ev.preventDefault();
        tabs[tabs.length - 1].focus();
        selectPackage(tabs[tabs.length - 1].dataset.pkg);
      }
    });
  });

  inputEl.addEventListener("input", updateInputBytes);
  document.getElementById("btn-run").addEventListener("click", runCurrent);
  document.getElementById("btn-live-bench").addEventListener("click", runLiveBenchmark);
  document.getElementById("btn-copy").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    try {
      await navigator.clipboard.writeText(outputEl.textContent);
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy JSON"; }, 1400);
    } catch {
      btn.textContent = "Copy failed";
      setTimeout(() => { btn.textContent = "Copy JSON"; }, 1400);
    }
  });

  await selectPackage("dap");
  try {
    const resp = await fetch("./blood_agent_suite.wasm");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    wasmModule = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(wasmModule);
    if (imports.length !== 0) {
      throw new Error(`Expected 0 imports, got ${imports.length}`);
    }
    instantiateWasm();
    setPill(statusEl, `ready · ${(bytes.byteLength / 1024).toFixed(1)} KiB raw · 0 imports`, "ok");
    runCurrent();
  } catch (err) {
    setPill(statusEl, "WASM load failed", "accent");
    outputEl.textContent = `Could not load ./blood_agent_suite.wasm: ${err.message}`;
  }
}

init();
