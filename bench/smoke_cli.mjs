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

  const edUcan = crypto.generateKeyPairSync("ed25519");
  const edIntoto = crypto.generateKeyPairSync("ed25519");
  const pubHex = (kp) => kp.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const edTok = { version: "1.0.0", iss: "did:key:root", aud: "did:key:a", nbf: 100, exp: 500, nonce: "s-ed1", caps: ["fs:read:/repo/**"] };
  const edTokPayload = Buffer.from(
    `UCANv1 ${edTok.version.length}:${edTok.version} ${edTok.iss.length}:${edTok.iss} ${edTok.aud.length}:${edTok.aud} ${edTok.nbf}..${edTok.exp} ${edTok.nonce.length}:${edTok.nonce} 2:fs/4:read/8:/repo/**,`,
    "utf8",
  );
  edTok.sig = `ed25519:${crypto.sign(null, edTokPayload, edUcan.privateKey).toString("hex")}`;
  const edIntotoSig = crypto.sign(null, pae, edIntoto.privateKey).toString("base64");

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

  // v0.2.0 Ed25519 accept & tamper-reject checks via native CLI
  const ucanEdOk = JSON.parse(execFileSync(binPath, ["ucan"], {
    input: JSON.stringify({ now: 200, sigMode: "ed25519", trustedKeys: { "did:key:root": pubHex(edUcan) }, trustedRoots: ["did:key:root"], chain: [edTok] }),
    encoding: "utf8",
  }));
  const ucanEdBad = JSON.parse(execFileSync(binPath, ["ucan"], {
    input: JSON.stringify({ now: 200, sigMode: "ed25519", trustedKeys: { "did:key:root": pubHex(edUcan) }, trustedRoots: ["did:key:root"], chain: [{ ...edTok, nonce: "tampered" }] }),
    encoding: "utf8",
  }));
  const ucanEdUntrusted = JSON.parse(execFileSync(binPath, ["ucan"], {
    input: JSON.stringify({ now: 200, sigMode: "ed25519", trustedKeys: { "did:key:root": pubHex(edUcan), "did:key:other": pubHex(edIntoto) }, trustedRoots: ["did:key:other"], chain: [edTok] }),
    encoding: "utf8",
  }));
  results.push(["ucan_ed25519_ok", ucanEdOk.valid === true && ucanEdOk.cryptographicVerification === true && ucanEdOk.rootIssuer === "did:key:root"]);
  results.push(["ucan_ed25519_tampered_rejected", ucanEdBad.valid === false && ucanEdBad.error?.code === "signature_rejected" && ucanEdBad.cryptographicVerification === false]);
  results.push(["ucan_ed25519_untrusted_root_rejected", ucanEdUntrusted.valid === false && ucanEdUntrusted.error?.code === "untrusted_root" && ucanEdUntrusted.cryptographicVerification === false]);

  const intotoEdOk = JSON.parse(execFileSync(binPath, ["intoto"], {
    input: JSON.stringify({
      sigMode: "ed25519",
      trustedKeys: { "k-ed": pubHex(edIntoto) },
      dsseEnvelope: { payloadType: ptype, payload: Buffer.from(stmt).toString("base64"), signatures: [{ keyid: "k-ed", sig: edIntotoSig }] },
      tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: sha }],
      artifactText: artifact,
      policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 },
    }),
    encoding: "utf8",
  }));
  const intotoEdBad = JSON.parse(execFileSync(binPath, ["intoto"], {
    input: JSON.stringify({
      sigMode: "ed25519",
      trustedKeys: { "k-ed": pubHex(edIntoto) },
      dsseEnvelope: { payloadType: ptype, payload: Buffer.from(stmt.replace("smoke-1", "smoke-2")).toString("base64"), signatures: [{ keyid: "k-ed", sig: edIntotoSig }] },
      tlogEntries: [{ logId: "rekor-1", integratedTime: 1700000000, bodySha256: sha }],
      artifactText: artifact,
      policy: { allowedBuilders: ["https://github.com/actions/runner"], allowedBuildTypes: ["https://slsa.dev/blood/build/v1"], requireTlog: true, minSignatures: 1 },
    }),
    encoding: "utf8",
  }));
  results.push(["intoto_ed25519_ok", intotoEdOk.verified === true && intotoEdOk.cryptographicVerification === true]);
  results.push(["intoto_ed25519_tampered_rejected", intotoEdBad.verified === false && intotoEdBad.error?.code === "signature_rejected"]);

  const failed = results.filter(([, ok]) => !ok).map(([n]) => n);
  if (failed.length > 0) {
    console.error(`[FAIL] agent_suite_cli smoke failed: ${failed.join(", ")}`);
    process.exit(1);
  }
  console.log(`[PASS] agent_suite_cli native smoke: ${results.length}/${results.length} checks (6 subcommands stdin + file, Ed25519 accept/reject)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
