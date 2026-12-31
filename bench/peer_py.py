#!/usr/bin/env python3
"""Fair Python stdlib peer benchmark matching `bench/bench_suite.mjs` payloads."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import statistics
import sys
import time
from collections import deque


def measure(fn, total: int) -> dict:
    batch = max(50, total // 20)
    for _ in range(200):
        fn()
    samples = []
    for _ in range(20):
        t0 = time.perf_counter_ns()
        for _ in range(batch):
            fn()
        samples.append((time.perf_counter_ns() - t0) / batch)
    med_ns = statistics.median(samples)
    return {"median_us": round(med_ns / 1000.0, 2), "ops_sec": round(1e9 / med_ns)}


def main() -> None:
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
    artifact = "bench-release-artifact"
    art_sha = hashlib.sha256(artifact.encode()).hexdigest()
    ptype = "application/vnd.in-toto+json"
    stmt = json.dumps({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact.wasm", "digest": {"sha256": art_sha}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {"buildType": "https://slsa.dev/blood/build/v1", "resolvedDependencies": []},
            "runDetails": {"builder": {"id": "https://github.com/actions/runner"}, "metadata": {"invocationId": "bench-1"}},
        },
    }, separators=(",", ":"))
    pae = f"DSSEv1 {len(ptype.encode())} {ptype} {len(stmt.encode())} {stmt}".encode()
    sig_b64 = base64.b64encode(hashlib.sha256(pae).digest()).decode()
    payload_b64 = base64.b64encode(stmt.encode()).decode()

    p_dap = json.dumps({"seq": 1, "type": "request", "command": "initialize", "arguments": {"clientID": "bench", "adapterID": "blood-dap"}})
    p_agui = json.dumps({
        "state": {"count": 1, "role": "viewer", "items": ["a", "b"]},
        "patch": [
            {"op": "test", "path": "/role", "value": "viewer"},
            {"op": "replace", "path": "/count", "value": 2},
            {"op": "add", "path": "/items/-", "value": "c"},
        ],
    })
    p_ucan = json.dumps({
        "now": 200, "autoTag": True,
        "chain": [
            {"version": "1.0.0", "iss": "did:key:root", "aud": "did:key:a", "nbf": 100, "exp": 500, "nonce": "n1", "caps": ["fs:read:/repo/**"]},
            {"version": "1.0.0", "iss": "did:key:a", "aud": "did:key:b", "nbf": 150, "exp": 400, "nonce": "n2", "caps": ["fs:read:/repo/src/*.blood"]},
        ],
    })
    p_sc = json.dumps({
        "name": "wf", "initial": "idle",
        "states": [{"id": "idle", "kind": "atomic"}, {"id": "running", "kind": "atomic"}, {"id": "done", "kind": "final"}],
        "transitions": [{"source": "idle", "event": "START", "target": "running"}, {"source": "running", "event": "FINISH", "target": "done"}],
        "invariant": "!active:error",
    })
    p_intoto = json.dumps({
        "dsseEnvelope": {"payloadType": ptype, "payload": payload_b64, "signatures": [{"keyid": "k1", "sig": sig_b64}]},
        "tlogEntries": [{"logId": "rekor-1", "integratedTime": 1700000000, "bodySha256": art_sha}],
        "artifactText": artifact,
        "policy": {"allowedBuilders": ["https://github.com/actions/runner"], "allowedBuildTypes": ["https://slsa.dev/blood/build/v1"], "requireTlog": True, "minSignatures": 1},
    })
    p_mesh = json.dumps({
        "from": "acp", "to": "a2a", "traceId": "tr-bench", "hops": 0, "maxHops": 8, "budget": 100, "cost": 4,
        "currentNode": "gw-1", "visited": ["edge-0"], "grantedCap": "fs:read:/repo/**", "requiredCap": "fs:read:/repo/src/lib.blood",
        "payload": {"jsonrpc": "2.0", "id": 7, "method": "session/prompt", "params": {"prompt": [{"type": "text", "text": "inspect"}]}},
    })

    def py_dap():
        msg = json.loads(p_dap)
        resp = json.dumps({"seq": 1, "type": "response", "request_seq": msg["seq"], "success": True, "command": msg["command"], "body": {"supportsConfigurationDoneRequest": True}})
        return json.dumps({"ok": True, "framedResponse": f"Content-Length: {len(resp.encode())}\r\n\r\n{resp}"})

    def py_agui():
        doc = json.loads(p_agui)
        nxt = copy.deepcopy(doc["state"])
        for op in doc["patch"]:
            if op["op"] == "test" and nxt[op["path"][1:]] != op["value"]:
                return json.dumps({"ok": False, "rolledBack": True})
            elif op["op"] == "replace":
                nxt[op["path"][1:]] = op["value"]
            elif op["op"] == "add":
                nxt["items"].append(op["value"])
        return json.dumps({"ok": True, "state": nxt})

    def py_ucan():
        doc = json.loads(p_ucan)
        ok = len(doc["chain"]) >= 1 and all(t["nbf"] <= doc["now"] < t["exp"] for t in doc["chain"])
        return json.dumps({"valid": ok})

    def py_sc():
        doc = json.loads(p_sc)
        seen = {doc["initial"]}
        q = deque([doc["initial"]])
        while q:
            cur = q.popleft()
            for tr in doc["transitions"]:
                if tr["source"] == cur and tr["target"] not in seen:
                    seen.add(tr["target"])
                    q.append(tr["target"])
        return json.dumps({"ok": True, "statesExplored": len(seen)})

    def py_intoto():
        doc = json.loads(p_intoto)
        body = base64.b64decode(doc["dsseEnvelope"]["payload"])
        pt = doc["dsseEnvelope"]["payloadType"]
        raw_pae = f"DSSEv1 {len(pt.encode())} {pt} {len(body)} ".encode() + body
        sig = base64.b64encode(hashlib.sha256(raw_pae).digest()).decode()
        art = hashlib.sha256(doc["artifactText"].encode()).hexdigest()
        st = json.loads(body.decode())
        return json.dumps({"verified": sig == doc["dsseEnvelope"]["signatures"][0]["sig"] and art == st["subject"][0]["digest"]["sha256"]})

    def py_mesh():
        doc = json.loads(p_mesh)
        ok = doc["hops"] < doc["maxHops"] and doc["cost"] <= doc["budget"] and doc["currentNode"] not in doc["visited"]
        return json.dumps({"ok": ok, "hopsAfter": doc["hops"] + 1, "budgetAfter": doc["budget"] - doc["cost"]})

    print(json.dumps({
        "runtime": f"python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "iters_per_workload": iters,
        "python_stdlib_in_process": {
            "dap": measure(py_dap, iters),
            "agui": measure(py_agui, iters),
            "ucan": measure(py_ucan, iters),
            "statechart": measure(py_sc, iters),
            "intoto": measure(py_intoto, iters),
            "mesh": measure(py_mesh, iters),
        },
    }, indent=2))


if __name__ == "__main__":
    main()
