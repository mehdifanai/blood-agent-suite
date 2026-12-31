#!/usr/bin/env node
/**
 * Smoke test for the compiled native `agent_suite_cli` binary across all 6 subcommands
 * via both piped stdin and file path input.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const binPath = path.resolve(process.argv[2] || ".blood-db/agent_suite_cli.exe");
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "blood-agent-suite-smoke-"));

try {
  const artifact = "cli-smoke-artifact";
  const sha = crypto.createHash("sha256").update(artifact).digest("hex");
  const ptype = "application/vnd.in-toto+json";
  const stmt = JSON.stringify({
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "artifact.bin", digest: { sha256: sha } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: { buildType: "https://slsa.dev/blood/build/v1", resolvedDependencies: [] },
      runDetails: { builder: { id: "https://github.com/actions/runner" }, metadata: { invocationId: "smoke-1" } },
    },
  });
  const pae = Buffer.from(`DSSEv1 ${Buffer.byteLength(ptype)} ${ptype} ${Buffer.byteLength(stmt)} ${stmt}`, "utf8");
  const sig = crypto.createHash("sha256").update(pae).digest("base64");

  const fixtures = {
    dap: { seq: 1, type: "request", command: "initialize", arguments: { clientID: "cli", adapterID: "blood-dap" } },
    agui: { state: { count: 1 }, patch: [{ op: "replace", path: "/count", value: 2 }] },
    ucan: {
      now: 200,
      autoTag: true,
      chain: [{ version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "s1", caps: ["fs:read:/repo/**"] }],
    },
    statechart: {
      name: "smoke",
      initial: "a",
      states: [{ id: "a", kind: "atomic" }, { id: "done", kind: "final" }],
      transitions: [{ source: "a", event: "FINISH", target: "done" }],
      events: ["FINISH"],
    },
    intoto: {
      dsseEnvelope: { payloadType: ptype, payload: Buffer.from(stmt).toString("base64"), signatures: [{ keyid: "k1", sig }] },
      tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: sha }],
      artifactText: artifact,
      policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 },
    },
    mesh: {
      from: "acp",
      to: "a2a",
      traceId: "tr-cli",
      hops: 0,
      maxHops: 4,
      budget: 20,
      cost: 2,
      currentNode: "n1",
      visited: [],
      grantedCap: "fs:read:/repo/**",
      requiredCap: "fs:read:/repo/src/lib.blood",
      payload: { jsonrpc: "2.0", id: 1, method: "session/prompt", params: { prompt: [{ type: "text", text: "smoke" }] } },
    },
  };

  const results = [];
  for (const [cmd, obj] of Object.entries(fixtures)) {
    const raw = JSON.stringify(obj);
    const stdinOut = JSON.parse(execFileSync(binPath, [cmd], { input: raw, encoding: "utf8" }));
    const fp = path.join(tmpDir, `${cmd}.json`);
    fs.writeFileSync(fp, raw, "utf8");
    const fileOut = JSON.parse(execFileSync(binPath, [cmd, fp], { encoding: "utf8" }));
    const ok = (cmd === "ucan" ? stdinOut.valid && fileOut.valid : cmd === "intoto" ? stdinOut.verified && fileOut.verified : stdinOut.ok && fileOut.ok);
    results.push([cmd, ok]);
  }

  const failed = results.filter(([, ok]) => !ok).map(([n]) => n);
  if (failed.length > 0) {
    console.error(`[FAIL] agent_suite_cli smoke failed: ${failed.join(", ")}`);
    process.exit(1);
  }
  console.log(`[PASS] agent_suite_cli native smoke: ${results.length}/${results.length} subcommands (stdin + file)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
