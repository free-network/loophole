#!/usr/bin/env python3
"""Minimal stdio MCP server fixture for the subnet supervisor integration tests.

Speaks the newline-delimited JSON-RPC 2.0 MCP stdio protocol that the
subagent-net node (`rmcp` client) expects: initialize, notifications/initialized,
ping, tools/list, tools/call (and ignores notifications/cancelled).

It exposes the same role-scoped tool names as the real
`freenet-loophole agent-mcp --role control|tools` bridge. On `tools/call`:

* if `LOOPHOLE_MOCK_TOOL_URL` is set, it POSTs
  `{role, name, arguments, meta}` (meta = MCP `_meta` forwarded unchanged) to
  that URL with `Authorization: Bearer $LOOPHOLE_AGENT_MCP_TOKEN` and returns
  the workbench's MCP-style result (`{content, isError, structuredContent?}`);
  this mirrors the real bridge contract and lets the test provide a small
  in-process workbench-tool server;
* otherwise it returns canned JSON text results.

It also logs every tool call (name, arguments, `_meta`) as JSONL to
`LOOPHOLE_MOCK_LOG` when set. stdout is protocol-only; logs go to stderr.
"""

import json
import os
import sys
import urllib.error
import urllib.request

CONTROL_TOOLS = [
    "run_context", "goal_list", "goal_add", "goal_update", "goal_prove", "goal_abandon",
    "constraint_list", "constraint_add", "intent_add", "intent_assign", "intent_list",
    "intent_complete", "facts_list", "findings_list", "evidence_read", "vectors_list",
    "skills_list", "skills_read", "testnet_info", "get_freenet_source_path",
]

TOOLS_TOOLS = [
    "run_context", "sandbox_exec", "workspace_list", "workspace_read", "workspace_write",
    "record_fact", "propose_finding", "intent_complete", "vector_run", "evidence_read",
    "testnet_info", "vectors_list", "skills_list", "skills_read", "facts_list",
    "findings_list", "get_freenet_source_path",
]


def log(msg):
    if os.environ.get("LOOPHOLE_MOCK_DEBUG"):
        sys.stderr.write("[mock_mcp] %s\n" % msg)
        sys.stderr.flush()


def log_call(role, name, arguments, meta):
    path = os.environ.get("LOOPHOLE_MOCK_LOG")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"role": role, "name": name, "arguments": arguments, "meta": meta}) + "\n")
    except OSError as e:
        log("could not write log: %s" % e)


def tool_defs(role):
    names = CONTROL_TOOLS if role == "control" else TOOLS_TOOLS
    return [
        {
            "name": n,
            "description": "Mock %s tool %s" % (role, n),
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": True},
        }
        for n in names
    ]


def canned(role, name, arguments):
    if name == "run_context":
        return json.dumps({"role": role, "mock": True, "args": arguments})
    return json.dumps({"ok": True, "mock": True, "tool": name, "args": arguments})


def forward(role, name, arguments, meta):
    url = os.environ.get("LOOPHOLE_MOCK_TOOL_URL")
    if not url:
        return None
    body = json.dumps({"role": role, "name": name, "arguments": arguments, "meta": meta}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    token = os.environ.get("LOOPHOLE_AGENT_MCP_TOKEN", "")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read().decode("utf-8")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return {
            "content": [{"type": "text", "text": "error: HTTP %s: %s" % (e.code, raw[:2000])}],
            "isError": True,
        }
    except Exception as e:  # noqa: BLE001 - fixture reports any transport error to the model
        return {"content": [{"type": "text", "text": "error: %s" % e}], "isError": True}
    if status < 200 or status >= 300:
        return {"content": [{"type": "text", "text": "error: HTTP %s: %s" % (status, raw[:2000])}], "isError": True}
    try:
        data = json.loads(raw)
    except ValueError:
        return {"content": [{"type": "text", "text": raw}], "isError": False}
    if isinstance(data, dict) and "content" in data:
        out = {"content": data["content"], "isError": bool(data.get("isError", False))}
        if data.get("structuredContent") is not None:
            out["structuredContent"] = data["structuredContent"]
        return out
    if isinstance(data, dict) and "text" in data:
        return {"content": [{"type": "text", "text": str(data["text"])}], "isError": bool(data.get("isError", False))}
    return {"content": [{"type": "text", "text": json.dumps(data)}], "isError": False}


def handle(msg, role):
    method = msg.get("method")
    mid = msg.get("id")
    if method is None:
        return None
    if method == "initialize":
        params = msg.get("params") or {}
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "loophole-mock-mcp", "version": "0.1.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": tool_defs(role)}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        log_call(role, name, arguments, meta)
        result = forward(role, name, arguments, meta)
        if result is None:
            result = {"content": [{"type": "text", "text": canned(role, name, arguments)}], "isError": False}
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    # Notifications and unknown requests.
    if mid is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": mid,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def main():
    role = "control"
    args = sys.argv[1:]
    if "--role" in args:
        i = args.index("--role")
        if i + 1 < len(args):
            role = args[i + 1]
    if role not in ("control", "tools"):
        sys.stderr.write("unknown role %r\n" % role)
        return 2
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        responses = []
        if isinstance(msg, list):
            for m in msg:
                r = handle(m, role)
                if r is not None:
                    responses.append(r)
            out = responses if responses else None
        else:
            out = handle(msg, role)
        if out is None:
            continue
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
