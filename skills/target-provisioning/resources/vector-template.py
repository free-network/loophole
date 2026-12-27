#!/usr/bin/env python3
"""Template for a custom oracle vector script.

Copy this into `vector_create(script=...)` (or store it with `skill_resource_write` and read it
back with `skill_resource`). The workbench runs it inside a fresh bwrap sandbox with:

  * network = lab only (testnet relay; no web, no host loopback)
  * cwd / HOME = /workspace (fresh, writable, removed after the run)
  * /workspace/testnet.json      lab nodes + imported instances (id, instance_id_b58, kind, name)
  * /vector                      this vector's directory, read-only (resources you wrote)
  * /skills, /freenet-src, /crate-src   read-only reference mounts
  * env: WS_API_PORT, LOOPHOLE_TESTNET_ID, LOOPHOLE_INSTANCE_ID, LOOPHOLE_VECTOR_ID,
         LOOPHOLE_VECTOR_CODE, LOOPHOLE_RESULT_PATH=/workspace/vector-result.json, VECTOR_DIR=/vector
  * tools: python3, node, jq, socat, fdev, fdev-lab, fdev-node <i>, curl

The verdict MUST be written as JSON to $LOOPHOLE_RESULT_PATH. Only `proven: true` creates a
confirmed finding (which can back goal_prove and retests). Evidence entries become stored
evidence; `facts` become recorded facts. Exit 0 after writing the result.

Two rules that keep good findings from being buried:
  * The sandbox /workspace is FRESH and EMPTY (only /workspace/testnet.json). Any contract WASM or
    fixture the oracle needs MUST be bundled as a vector resource (vector_resource_write ->
    /vector/<name>) or fetched from the asset/chunk contract inside the script; do not rely on
    files left in the run workspace by earlier sandbox_exec calls.
  * If the oracle CANNOT RUN (missing WASM/resource, stopped testnet, fdev/relay failure, script
    exception), set "aborted": True (and put the reason in "error"/"summary"/"observations"). The
    workbench then records the run as failed and vector_run returns an error — it is NOT a negative
    result and the hypothesis must not be recorded as not proven. A legitimate negative result is
    proven=False with observations explaining what was run and why it did not hold.
"""
import json
import os
import sys
import traceback

RESULT_PATH = os.environ.get("LOOPHOLE_RESULT_PATH", "/workspace/vector-result.json")
VECTOR_ID = os.environ.get("LOOPHOLE_VECTOR_ID", "")
VECTOR_CODE = os.environ.get("LOOPHOLE_VECTOR_CODE", "")
TESTNET_ID = os.environ.get("LOOPHOLE_TESTNET_ID", "")
INSTANCE_ID = os.environ.get("LOOPHOLE_INSTANCE_ID", "")


def write_result(result):
    """Always write the verdict, even on unexpected errors."""
    with open(RESULT_PATH, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print("verdict written to", RESULT_PATH, "proven=", result.get("proven"))


def base_result():
    return {
        "proven": False,
        "aborted": False,  # set True (plus error/summary/observations) when the oracle could not run
        "title": "TODO: one-line title of the proven/checked issue",
        "summary": "TODO: what the oracle does and what it observed.",
        "root_cause": "TODO: mechanism (or 'hypothesis not reproduced' on proven=false).",
        "exploit_steps": [],
        "observations": [],  # array of STRINGS (a string/object is coerced, but strings are clean)
        "remediation": "",
        "target": os.environ.get("TARGET", "TODO target (repo/contract/instance)"),
        "confidence": "medium",
        "facts": [],
        "evidence": [],
        "details": {"vector_id": VECTOR_ID, "code": VECTOR_CODE},
    }


def run_oracle(res):
    """TODO: implement the probe/attack. Return True when the hypothesis is proven.

    Load the lab target:
        tj = json.load(open("/workspace/testnet.json"))
        nodes = tj.get("nodes", [])
        instances = tj.get("instances", [])
        # pick the instance you imported and passed to vector_run(instance_id=...):
        inst = next((i for i in instances if i.get("id") == INSTANCE_ID), None)

    Talk to the lab relay:
        * fdev / fdev-lab / fdev-node <i> are preconfigured for WS_API_PORT / testnet.json
        * or open a WebSocket to ws://127.0.0.1:<node["ws_port"]>/v1/contract/command
        * build/read payload bytes; `/vector` resources are read-only, `/workspace` is writable
          but FRESH/EMPTY — load contract WASM from `/vector/<name>.wasm` (bundle it with
          vector_resource_write) or fetch it from the asset/chunk contract, never from a path
          that existed only in an earlier sandbox_exec workspace.
        * check the run's pinned target testnet is running before relying on it: if it is stopped
          or unreachable, raise/abort (the exception handler sets aborted=True) instead of
          letting the checks cascade to a bogus proven=False.

    Record raw observations as evidence objects (kind: request|response|state_before|state_after|
    wasm|log|note|artifact; label; text OR bytes_base64). Example:
        res["evidence"].append({"kind": "state_after", "label": "state after replay",
                                "text": json.dumps(state_obj)})
    """
    raise NotImplementedError("fill in run_oracle() or replace this template entirely")


def main():
    res = base_result()
    try:
        proven = bool(run_oracle(res))
        res["proven"] = proven
        if proven:
            res["title"] = res["title"].replace("TODO: ", "")
            res["summary"] = res["summary"].replace("TODO: ", "")
            res["root_cause"] = res["root_cause"].replace("TODO: ", "")
    except Exception as exc:  # noqa: BLE001 - the verdict must still be written
        tb = traceback.format_exc()
        res["proven"] = False
        # The oracle could not run to a verdict: mark it aborted so the workbench surfaces a
        # tool error ("oracle aborted: ...") instead of burying the hypothesis as not proven.
        res["aborted"] = True
        res["error"] = "%s: %s" % (type(exc).__name__, exc)
        res["summary"] = "oracle aborted: %s: %s" % (type(exc).__name__, exc)
        res["observations"].append("oracle aborted: %s: %s" % (type(exc).__name__, exc))
        res["observations"].append(tb[-4000:])
        print(tb, file=sys.stderr)
    write_result(res)


if __name__ == "__main__":
    main()
