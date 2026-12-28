#!/usr/bin/env python3
"""End-to-end autonomous-run driver for a black-box freenet-loophole workbench.

Creates an autonomous run through the real workbench HTTP API, waits for it to
reach a terminal status, and asserts that the full production path worked:

    workbench HTTP API -> subagent-net sidecar -> real `agent-mcp` stdio bridge
    -> real tools.sandbox_exec -> bubblewrap + Nix FHS toolbox

The scripted mock LLM (`nix/tests/mock_llm.py`) makes a goals agent add a recon
goal, a planner spawn a worker, and the worker call `tools.sandbox_exec` with
`network: "none"`.  This driver verifies that:

  * the run reaches `completed`;
  * at least one `tools.sandbox_exec` tool call succeeded (status `ok`,
    `exit_code == 0`) and its stdout output contains the marker
    `LOOPHOLE_SANDBOX_OK` (override with `--marker` /
    `$LOOPHOLE_SANDBOX_MARKER`; pass the same value to `mock_llm.py`);
  * that call's `/api/runs/:id/tool-calls` sandbox metadata shows the Nix FHS
    toolbox (name + hashes) was mounted;
  * a recorded fact cites the sandbox call's stdout/stderr evidence ids;
  * at least one agent-created goal was proven, the operator root goal is
    closed, and no goals/intents/approvals are left open.

No Freenet testnet or oracle vector is needed: the run is created with
`network_default: "none"`, `allow_nix: false`, no `target_testnet_id` (the
workbench may auto-pin a running testnet, but the sandbox call requests
`network: "none"`), and the scripted planner closes the oracle-worded operator
root goal with `control__goal_abandon` (an honest reason) while proving the
recon subgoal with the sandbox evidence.  See `nix/tests/mock_llm.py` for the
exact scripted conversation and the root-goal rationale.

Usage
-----
    python3 nix/tests/full_run.py --base-url http://127.0.0.1:8787 \
        [--timeout 900] [--health-timeout 60] [--poll 2] \
        [--goal TEXT] [--marker LOOPHOLE_SANDBOX_OK] \
        [--llm-base-url URL] [--llm-api-key KEY] [--llm-model MODEL] \
        [--json] [--dump-dir DIR]

The workbench normally gets its LLM configuration from its environment:

    LOOPHOLE_LLM_BASE_URL=http://127.0.0.1:8099/v1
    LOOPHOLE_LLM_API_KEY=test
    LOOPHOLE_LLM_MODEL=mock

The `--llm-*` flags are optional: when any is given, the driver PUTs the
provided values to `/api/settings` before creating the run (this restarts the
sidecar if it is already running, so configuring the server via env is
preferred).  When no flags are given, the driver only checks
`/api/health -> llm_configured`.

Exit status: 0 if every assertion passes (`completed` + sandbox marker + facts
+ goals), 1 otherwise with diagnostics.  On timeout the run is cancelled
best-effort.  In default (human) mode the final stdout line on success is:

    FULL_RUN_OK run=<id> status=completed goals_proven=N goals_abandoned=M \
        sandbox_ok=K facts=F marker=LOOPHOLE_SANDBOX_OK

On failure the script prints `FULL_RUN_FAILED: <reasons>` followed by detailed
diagnostics.  `--json` writes one JSON result object to stdout (progress goes to
stderr).  `--dump-dir DIR` saves run detail, tool calls and agent transcripts
for post-mortem debugging.

Environment fallbacks: LOOPHOLE_URL (base URL), LOOPHOLE_TEST_GOAL (goal),
LOOPHOLE_SANDBOX_MARKER (marker).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_MARKER = "LOOPHOLE_SANDBOX_OK"
DEFAULT_GOAL = (
    "Verify the sandbox execution path inside the container: run a command via "
    "tools.sandbox_exec in the bubblewrap sandbox with the Nix FHS toolbox, and "
    "record the observed result as evidence-backed facts."
)

TERMINAL_STATUSES = ("completed", "failed", "cancelled")
CLOSED_GOAL_STATUSES = ("proven", "abandoned", "exhausted")
OPEN_INTENT_STATUSES = ("pending", "running")


# ---------------------------------------------------------------------------
# Small HTTP client (stdlib only)
# ---------------------------------------------------------------------------


class ApiError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def parse_error_body(raw):
    """Extract a readable error from a workbench error response body."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    try:
        data = json.loads(text)
    except ValueError:
        return " ".join(text.split())[:600] or "(empty response)"
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("error")
            if msg:
                return str(msg)
            return json.dumps(err, ensure_ascii=False)[:600]
        if isinstance(err, str):
            return err
        if isinstance(data.get("message"), str):
            return data["message"]
    return json.dumps(data, ensure_ascii=False)[:600]


def url_join(base, path):
    return base.rstrip("/") + path


def _request_raw(method, url, body=None, timeout=30.0):
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    short = url.split("//", 1)[-1]
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(), resp.status, resp.headers
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        raise ApiError(f"{method} {short} -> HTTP {exc.code}: {parse_error_body(raw)}", status=exc.code)
    except urllib.error.URLError as exc:
        raise ApiError(f"{method} {short} -> {exc.reason}")
    except (TimeoutError, OSError) as exc:
        raise ApiError(f"{method} {short} -> {exc}")


def get_json(url, timeout=20.0):
    raw, _status, _headers = _request_raw("GET", url, timeout=timeout)
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ApiError(f"GET {url} returned invalid JSON: {exc}; body: {raw[:200]!r}")


def post_json(url, body, timeout=30.0):
    raw, _status, _headers = _request_raw("POST", url, body=body, timeout=timeout)
    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ApiError(f"POST {url} returned invalid JSON: {exc}; body: {raw[:200]!r}")


def put_json(url, body, timeout=60.0):
    raw, _status, _headers = _request_raw("PUT", url, body=body, timeout=timeout)
    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ApiError(f"PUT {url} returned invalid JSON: {exc}; body: {raw[:200]!r}")


def get_bytes(url, timeout=20.0):
    raw, _status, _headers = _request_raw("GET", url, timeout=timeout)
    return raw


def q(value):
    return urllib.parse.quote(str(value), safe="")


def truncate(text, limit):
    s = str(text or "")
    if len(s) <= limit:
        return s
    return s[:limit] + f"... [truncated, {len(s)} chars total]"


def one_line(text, limit=400):
    return " ".join(str(text or "").split())[:limit]


# ---------------------------------------------------------------------------
# Reporting helpers
# ---------------------------------------------------------------------------


class Reporter:
    def __init__(self, json_mode):
        self.json_mode = json_mode

    def log(self, message=""):
        if self.json_mode:
            print(message, file=sys.stderr, flush=True)
        else:
            print(message, flush=True)


# ---------------------------------------------------------------------------
# Workbench interaction
# ---------------------------------------------------------------------------


def wait_for_health(base, timeout, rep):
    """Wait for GET /api/health -> ok=true; return the health object."""
    deadline = time.monotonic() + max(0.1, timeout)
    last_err = None
    attempts = 0
    while True:
        attempts += 1
        try:
            health = get_json(url_join(base, "/api/health"), timeout=10.0)
            if isinstance(health, dict) and health.get("ok") is True:
                return health
            last_err = f"health not ok: {json.dumps(health, ensure_ascii=False)[:300]}"
        except ApiError as exc:
            last_err = str(exc)
        if time.monotonic() >= deadline:
            raise ApiError(
                f"workbench at {base} did not become healthy within {timeout:g}s "
                f"({attempts} attempt(s)); last error: {last_err}"
            )
        time.sleep(1.0)


def configure_llm_if_requested(base, args, rep):
    """Optionally PUT --llm-* values to /api/settings; return apply metadata."""
    payload = {}
    if args.llm_base_url is not None:
        payload["llm_base_url"] = args.llm_base_url
    if args.llm_api_key is not None:
        payload["llm_api_key"] = args.llm_api_key
    if args.llm_model is not None:
        payload["llm_model"] = args.llm_model
    if not payload:
        return None
    rep.log(f"configuring server LLM settings via PUT /api/settings: keys={sorted(payload)}")
    try:
        view = put_json(url_join(base, "/api/settings"), payload, timeout=90.0)
    except ApiError as exc:
        raise ApiError(f"could not configure LLM settings: {exc}")
    apply = view.get("apply") if isinstance(view, dict) else None
    if apply:
        rep.log(f"settings apply: {json.dumps(apply, ensure_ascii=False)}")
    return apply


def fetch_settings_summary(base):
    """Best-effort LLM settings view for diagnostics."""
    try:
        view = get_json(url_join(base, "/api/settings"), timeout=15.0)
    except ApiError as exc:
        return {"error": str(exc)}
    s = view.get("settings") if isinstance(view, dict) else None
    if not isinstance(s, dict):
        return {"error": "settings response missing 'settings'"}
    return {
        "llm_base_url": s.get("llm_base_url"),
        "llm_model": s.get("llm_model"),
        "llm_configured": s.get("llm_configured"),
    }


def create_run(base, goal, timeout):
    max_wall = int(min(max(timeout, 60.0), 3600.0))
    payload = {
        "goal": goal,
        "mode": "autonomous",
        "goal_mode": "decompose",
        "allow_nix": False,
        "network_default": "none",
        "max_wall_secs": max_wall,
        "max_rounds": 6,
        "token_budget": 2_000_000,
        # Legacy fields ignored by current servers (kept 0 = unlimited).
        "max_tool_calls": 0,
        "max_agents": 0,
    }
    run = post_json(url_join(base, "/api/runs"), payload, timeout=60.0)
    if not isinstance(run, dict) or not run.get("id"):
        raise ApiError(f"POST /api/runs returned no run id: {json.dumps(run, ensure_ascii=False)[:500]}")
    return run


def poll_run(base, run_id, timeout, poll_interval, rep):
    """Poll GET /api/runs/:id until terminal or timeout.

    Returns (detail, timed_out, last_poll_error).
    """
    start = time.monotonic()
    detail = None
    last_status = None
    last_poll_error = None
    while True:
        elapsed = time.monotonic() - start
        try:
            detail = get_json(url_join(base, f"/api/runs/{q(run_id)}"), timeout=20.0)
            last_poll_error = None
        except ApiError as exc:
            last_poll_error = str(exc)
            rep.log(f"[{elapsed:5.1f}s] poll error: {last_poll_error}")
            if elapsed >= timeout:
                return detail, True, last_poll_error
            time.sleep(min(poll_interval, max(0.2, timeout - elapsed)))
            continue

        run = detail.get("run") or {}
        status = run.get("status")
        goals = detail.get("goals") or []
        intents = detail.get("intents") or []
        agents = detail.get("subnet_agents") or []
        tool_calls = detail.get("tool_calls") or []
        facts = detail.get("facts") or []
        findings = detail.get("findings") or []
        approvals = detail.get("approvals") or []
        closed = sum(1 for g in goals if g.get("status") in CLOSED_GOAL_STATUSES)
        proven = sum(1 for g in goals if g.get("status") == "proven")
        open_intents = sum(1 for i in intents if i.get("status") in OPEN_INTENT_STATUSES)
        pending = sum(1 for a in approvals if a.get("status") == "pending")
        sandbox_calls = sum(
            1 for c in tool_calls if "sandbox_exec" in str(c.get("tool", ""))
        )
        rep.log(
            f"[{elapsed:5.1f}s] status={status} goals={proven}proven/{closed}closed/{len(goals)} "
            f"intents_open={open_intents} agents={len(agents)} tool_calls={len(tool_calls)} "
            f"(sandbox={sandbox_calls}) facts={len(facts)} findings={len(findings)} "
            f"pending_approvals={pending}"
        )

        if status in TERMINAL_STATUSES:
            return detail, False, None
        if status != last_status:
            last_status = status
        if elapsed >= timeout:
            return detail, True, None
        time.sleep(min(poll_interval, max(0.2, timeout - elapsed)))


def fetch_tool_calls(base, run_id, detail):
    """GET /api/runs/:id/tool-calls (falling back to the run detail's list)."""
    try:
        calls = get_json(url_join(base, f"/api/runs/{q(run_id)}/tool-calls"), timeout=20.0)
        if isinstance(calls, list):
            return calls, True, None
        return list(detail.get("tool_calls") or []), False, "tool-calls endpoint returned a non-list"
    except ApiError as exc:
        return list(detail.get("tool_calls") or []), False, str(exc)


def fetch_sandbox_calls(base, run_id, tool_calls, rep):
    """Fetch per-call detail for sandbox_exec calls and return enriched records."""
    out = []
    for call in tool_calls:
        tool_name = str(call.get("tool") or "")
        if "sandbox_exec" not in tool_name:
            continue
        call_id = call.get("call_id") or call.get("id")
        detail_call = None
        detail_error = None
        if call_id:
            try:
                fetched = get_json(
                    url_join(base, f"/api/runs/{q(run_id)}/tool-calls/{q(call_id)}"),
                    timeout=20.0,
                )
                if isinstance(fetched, dict):
                    detail_call = fetched
            except ApiError as exc:
                detail_error = str(exc)
        merged = dict(call)
        if detail_call:
            merged.update(detail_call)
        out.append({"call": merged, "detail_error": detail_error})
    return out


def collect_diagnostics(base, run_id, detail, rep):
    """Fetch tool calls, sandbox call metadata, evidence and optional transcripts."""
    detail = detail or {}
    tool_calls, endpoint_ok, endpoint_error = fetch_tool_calls(base, run_id, detail)
    sandbox = fetch_sandbox_calls(base, run_id, tool_calls, rep)

    facts = detail.get("facts") or []
    goals = detail.get("goals") or []
    findings = detail.get("findings") or []
    intents = detail.get("intents") or []
    agents = detail.get("subnet_agents") or []
    approvals = detail.get("approvals") or []
    run = detail.get("run") or {}

    # All sandbox evidence ids (for diagnostics / fact cross-checking).
    all_sandbox_ev_ids = []
    for item in sandbox:
        c = item["call"]
        for key in ("stdout_evidence_id", "stderr_evidence_id"):
            v = c.get(key)
            if isinstance(v, str) and v and v not in all_sandbox_ev_ids:
                all_sandbox_ev_ids.append(v)
        for v in c.get("artifact_ids") or []:
            if isinstance(v, str) and v and v not in all_sandbox_ev_ids:
                all_sandbox_ev_ids.append(v)
        s = c.get("sandbox") if isinstance(c.get("sandbox"), dict) else {}
        for v in s.get("evidence_ids") or []:
            if isinstance(v, str) and v and v not in all_sandbox_ev_ids:
                all_sandbox_ev_ids.append(v)

    # For every sandbox call, evaluate success + marker + toolbox metadata.
    marker = None  # set by caller later via attach_marker
    sandbox_summary = []
    for item in sandbox:
        c = item["call"]
        status = c.get("status")
        exit_code = c.get("exit_code")
        call_id = c.get("call_id") or c.get("id")
        sandbox_meta = c.get("sandbox") if isinstance(c.get("sandbox"), dict) else {}
        toolbox = sandbox_meta.get("toolbox") if isinstance(sandbox_meta.get("toolbox"), dict) else {}
        stdout_ev = c.get("stdout_evidence_id")
        stderr_ev = c.get("stderr_evidence_id")
        stdout_text = None
        stdout_source = None
        marker_found = False
        evidence_error = None
        sandbox_summary.append(
            {
                "call_id": call_id,
                "id": c.get("id"),
                "tool": c.get("tool"),
                "status": status,
                "exit_code": exit_code,
                "timed_out": c.get("timed_out"),
                "network": c.get("network") or sandbox_meta.get("network"),
                "duration_ms": c.get("duration_ms"),
                "error": c.get("error"),
                "stdout_evidence_id": stdout_ev,
                "stderr_evidence_id": stderr_ev,
                "artifact_ids": c.get("artifact_ids") or [],
                "toolbox": {
                    "name": toolbox.get("name"),
                    "version": toolbox.get("version"),
                    "manifest_hash": toolbox.get("manifest_hash"),
                    "freenet_sha256": toolbox.get("freenet_sha256"),
                    "fdev_sha256": toolbox.get("fdev_sha256"),
                },
                "toolbox_ok": bool(toolbox.get("name")),
                "mounts": sandbox_meta.get("mounts"),
                "nix": sandbox_meta.get("nix"),
                "freenet_src": sandbox_meta.get("freenet_src"),
                "args": c.get("args"),
                "result_excerpt": truncate(c.get("result_excerpt") or "", 2000),
                "detail_error": item.get("detail_error"),
                "stdout_text": None,
                "stdout_source": None,
                "marker_found": False,
                "evidence_error": None,
                # filled below once marker is known
                "_stdout_ev": stdout_ev,
                "_stderr_ev": stderr_ev,
            }
        )
    return {
        "run": run,
        "goals": goals,
        "intents": intents,
        "agents": agents,
        "facts": facts,
        "findings": findings,
        "approvals": approvals,
        "tool_calls": tool_calls,
        "tool_calls_endpoint_ok": endpoint_ok,
        "tool_calls_endpoint_error": endpoint_error,
        "sandbox_calls": sandbox_summary,
        "all_sandbox_evidence_ids": all_sandbox_ev_ids,
    }


def read_sandbox_outputs(base, sandbox_summary, marker):
    """Read sandbox stdout evidence (fallback: result_excerpt) and locate marker."""
    for item in sandbox_summary:
        if not (item.get("status") == "ok" and item.get("exit_code") == 0 and not item.get("timed_out")):
            continue
        stdout_ev = item.get("_stdout_ev")
        stdout_text = None
        source = None
        ev_error = None
        if isinstance(stdout_ev, str) and stdout_ev:
            try:
                raw = get_bytes(
                    url_join(base, f"/api/evidence/{q(stdout_ev)}/raw"), timeout=20.0
                )
                stdout_text = raw.decode("utf-8", "replace")
                source = f"evidence:{stdout_ev}"
            except ApiError as exc:
                ev_error = str(exc)
        if stdout_text is None:
            excerpt = item.get("result_excerpt") or ""
            if excerpt:
                stdout_text = excerpt
                source = "result_excerpt"
        item["stdout_text"] = truncate(stdout_text or "", 4000)
        item["stdout_source"] = source
        item["evidence_error"] = ev_error
        item["marker_found"] = bool(stdout_text and marker in stdout_text)


def dump_artifacts(args, base, run_id, detail, diagnostics, result):
    """Best-effort dump of run diagnostics for post-mortem debugging."""
    if not args.dump_dir:
        return None
    out_dir = args.dump_dir
    try:
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)
        with open(os.path.join(out_dir, "run.json"), "w", encoding="utf-8") as fh:
            json.dump(detail or {}, fh, indent=2, ensure_ascii=False)
        with open(os.path.join(out_dir, "tool-calls.json"), "w", encoding="utf-8") as fh:
            json.dump(diagnostics.get("tool_calls") or [], fh, indent=2, ensure_ascii=False)
        transcripts_dir = os.path.join(out_dir, "transcripts")
        os.makedirs(transcripts_dir, exist_ok=True)
        for agent in diagnostics.get("agents") or []:
            aid = agent.get("agent_id")
            if not aid:
                continue
            try:
                transcript = get_json(
                    url_join(base, f"/api/runs/{q(run_id)}/agents/{q(aid)}/transcript"),
                    timeout=30.0,
                )
                path = os.path.join(transcripts_dir, f"{aid}.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(transcript, fh, indent=2, ensure_ascii=False)
            except (ApiError, OSError):
                continue
        return out_dir
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------


def describe_goal(g):
    parts = [
        f"{g.get('id')} status={g.get('status')} source={g.get('source')}",
        f"title={one_line(g.get('title'), 160)}",
    ]
    if g.get("finding_id"):
        parts.append(f"finding={g.get('finding_id')}")
    if g.get("evidence_ids"):
        parts.append(f"evidence={','.join(str(x) for x in g.get('evidence_ids') or [])}")
    if g.get("close_reason"):
        parts.append(f"close_reason={one_line(g.get('close_reason'), 500)}")
    return " | ".join(parts)


def describe_fact(f):
    return (
        f"{f.get('id')} confidence={f.get('confidence')} source={f.get('source')} "
        f"goal={f.get('goal_id')} intent={f.get('intent_id')} "
        f"evidence={','.join(str(x) for x in f.get('evidence_ids') or [])} "
        f"text={one_line(f.get('text'), 600)}"
    )


def describe_agent(a):
    return (
        f"{a.get('agent_id')} role={a.get('role')} type={a.get('type') or a.get('type_name')} "
        f"status={a.get('status')} parent={a.get('parent_agent_id')} "
        f"report={one_line(a.get('report'), 500)}"
    )


def describe_intent(i):
    return (
        f"{i.get('id')} status={i.get('status')} outcome={i.get('outcome')} "
        f"goal={i.get('goal_id')} assigned={i.get('assigned_agent_id')} "
        f"title={one_line(i.get('title'), 160)} "
        f"summary={one_line(i.get('result_summary') or i.get('error'), 400)}"
    )


def describe_approval(a):
    return (
        f"{a.get('id')} status={a.get('status')} tool={a.get('tool')} "
        f"reason={one_line(a.get('reason'), 300)} decided_by={a.get('decided_by')}"
    )


def describe_sandbox_call(c):
    lines = [
        f"call_id={c.get('call_id')} status={c.get('status')} exit_code={c.get('exit_code')} "
        f"network={c.get('network')} duration_ms={c.get('duration_ms')} "
        f"timed_out={c.get('timed_out')} marker_found={c.get('marker_found')} "
        f"stdout_source={c.get('stdout_source')}",
    ]
    tb = c.get("toolbox") or {}
    lines.append(
        "toolbox="
        + json.dumps(
            {
                "name": tb.get("name"),
                "version": tb.get("version"),
                "manifest_hash": tb.get("manifest_hash"),
                "freenet_sha256": tb.get("freenet_sha256"),
                "fdev_sha256": tb.get("fdev_sha256"),
            },
            ensure_ascii=False,
        )
    )
    if c.get("mounts"):
        lines.append("mounts=" + json.dumps(c.get("mounts"), ensure_ascii=False))
    if c.get("network") or c.get("nix") is not None:
        lines.append(
            "nix=" + json.dumps(c.get("nix"), ensure_ascii=False)
            + " freenet_src=" + json.dumps(c.get("freenet_src"), ensure_ascii=False)
        )
    if c.get("error"):
        lines.append("error=" + one_line(c.get("error"), 600))
    if c.get("evidence_error"):
        lines.append("evidence_read_error=" + one_line(c.get("evidence_error"), 300))
    if c.get("result_excerpt"):
        lines.append("result_excerpt:\n" + truncate(c.get("result_excerpt"), 2000))
    stdout = c.get("stdout_text")
    if stdout:
        lines.append("stdout (via " + str(c.get("stdout_source")) + "):\n" + truncate(stdout, 2000))
    return "\n  ".join(lines)


def emit_diagnostics(rep, diag, summary):
    run = diag.get("run") or {}
    rep.log("")
    rep.log("== diagnostics ==")
    rep.log(
        "run: "
        + json.dumps(
            {
                "id": run.get("id"),
                "status": run.get("status"),
                "kind": run.get("kind"),
                "goal_mode": run.get("goal_mode"),
                "network_default": run.get("network_default"),
                "allow_nix": run.get("allow_nix"),
                "error": run.get("error"),
                "summary": truncate(run.get("summary") or "", 1200),
                "tokens_used": run.get("tokens_used"),
                "token_budget": run.get("token_budget"),
                "started_at": run.get("started_at"),
                "finished_at": run.get("finished_at"),
            },
            ensure_ascii=False,
        )
    )
    if summary.get("server"):
        rep.log("server: " + json.dumps(summary["server"], ensure_ascii=False))
    rep.log("issues: " + (json.dumps(summary.get("issues") or [], ensure_ascii=False)))
    rep.log("checks: " + json.dumps(summary.get("checks") or {}, ensure_ascii=False))
    rep.log("")
    rep.log(f"goals ({len(diag.get('goals') or [])}):")
    for g in diag.get("goals") or []:
        rep.log("  - " + describe_goal(g))
    rep.log(f"intents ({len(diag.get('intents') or [])}):")
    for i in diag.get("intents") or []:
        rep.log("  - " + describe_intent(i))
    rep.log(f"agents ({len(diag.get('agents') or [])}):")
    for a in diag.get("agents") or []:
        rep.log("  - " + describe_agent(a))
    rep.log(f"facts ({len(diag.get('facts') or [])}):")
    for f in diag.get("facts") or []:
        rep.log("  - " + describe_fact(f))
    rep.log(f"findings ({len(diag.get('findings') or [])}):")
    for f in diag.get("findings") or []:
        rep.log(
            "  - "
            + json.dumps(
                {
                    "id": f.get("id"),
                    "status": f.get("status"),
                    "severity": f.get("severity"),
                    "vector_id": f.get("vector_id"),
                    "evidence_ids": f.get("evidence_ids"),
                    "title": one_line(f.get("title"), 160),
                },
                ensure_ascii=False,
            )
        )
    rep.log(f"approvals ({len(diag.get('approvals') or [])}):")
    for a in diag.get("approvals") or []:
        rep.log("  - " + describe_approval(a))
    sandbox = diag.get("sandbox_calls") or []
    rep.log(f"sandbox_exec tool calls ({len(sandbox)}):")
    for c in sandbox:
        rep.log("  - " + describe_sandbox_call(c))
    other_calls = [
        c
        for c in diag.get("tool_calls") or []
        if "sandbox_exec" not in str(c.get("tool") or "")
    ]
    if other_calls:
        rep.log(
            "other tool calls (errors only): "
        )
        for c in other_calls:
            if c.get("status") not in ("ok", None):
                rep.log(
                    "  - "
                    + json.dumps(
                        {
                            "tool": c.get("tool"),
                            "status": c.get("status"),
                            "error": one_line(c.get("error"), 300),
                            "result_excerpt": one_line(c.get("result_excerpt"), 400),
                        },
                        ensure_ascii=False,
                    )
                )
    if not diag.get("tool_calls_endpoint_ok"):
        rep.log(
            "note: /api/runs/:id/tool-calls unavailable ("
            + str(diag.get("tool_calls_endpoint_error"))
            + "); used run detail tool_calls"
        )


def emit_success_report(rep, diag, summary):
    run = diag.get("run") or {}
    rep.log("")
    rep.log("== run ==")
    rep.log(
        json.dumps(
            {
                "id": run.get("id"),
                "status": run.get("status"),
                "kind": run.get("kind"),
                "goal_mode": run.get("goal_mode"),
                "planner": run.get("planner"),
                "network_default": run.get("network_default"),
                "allow_nix": run.get("allow_nix"),
                "tokens_used": run.get("tokens_used"),
                "token_budget": run.get("token_budget"),
                "started_at": run.get("started_at"),
                "finished_at": run.get("finished_at"),
                "elapsed_secs": summary.get("elapsed_secs"),
            },
            ensure_ascii=False,
        )
    )
    if run.get("summary"):
        rep.log("summary:\n" + truncate(run.get("summary"), 3000))
    if summary.get("server"):
        rep.log("server: " + json.dumps(summary["server"], ensure_ascii=False))
    rep.log("")
    rep.log("== goals ==")
    for g in diag.get("goals") or []:
        rep.log("  - " + describe_goal(g))
    rep.log("== intents ==")
    for i in diag.get("intents") or []:
        rep.log("  - " + describe_intent(i))
    rep.log("== agents ==")
    for a in diag.get("agents") or []:
        rep.log("  - " + describe_agent(a))
    rep.log("== facts ==")
    for f in diag.get("facts") or []:
        rep.log("  - " + describe_fact(f))
    rep.log("== sandbox_exec tool calls ==")
    for c in diag.get("sandbox_calls") or []:
        rep.log("  - " + describe_sandbox_call(c))
    rep.log("== checks ==")
    for name, ok in (summary.get("checks") or {}).items():
        rep.log(f"  [{'OK' if ok else 'FAIL'}] {name}")
    rep.log("")
    rep.log(summary["ok_line"])


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def evaluate(base, run_id, detail, timeout, marker):
    """Build checks, issues and a serializable summary from the collected data."""
    diag = collect_diagnostics(base, run_id, detail, Reporter(False))
    read_sandbox_outputs(base, diag["sandbox_calls"], marker)

    run = diag.get("run") or {}
    status = run.get("status")
    goals = diag.get("goals") or []
    intents = diag.get("intents") or []
    facts = diag.get("facts") or []
    approvals = diag.get("approvals") or []
    sandbox = diag.get("sandbox_calls") or []

    ok_calls = [
        c
        for c in sandbox
        if c.get("status") == "ok" and c.get("exit_code") == 0 and not c.get("timed_out")
    ]
    verified = [c for c in ok_calls if c.get("marker_found")]
    verified_with_toolbox = [c for c in verified if c.get("toolbox_ok")]
    verified_call = verified_with_toolbox[0] if verified_with_toolbox else (verified[0] if verified else None)

    # Evidence ids belonging to the marker-verified sandbox call (fall back to
    # all successful sandbox calls).
    target_ev = set()
    if verified_call:
        for key in ("stdout_evidence_id", "stderr_evidence_id"):
            v = verified_call.get(key)
            if isinstance(v, str) and v:
                target_ev.add(v)
        for v in verified_call.get("artifact_ids") or []:
            if isinstance(v, str) and v:
                target_ev.add(v)
    if not target_ev:
        target_ev = set(diag.get("all_sandbox_evidence_ids") or [])

    cited_facts = [
        f for f in facts if target_ev and set(f.get("evidence_ids") or []) & target_ev
    ]
    proven_goals = [g for g in goals if g.get("status") == "proven"]
    proven_subgoals = [g for g in proven_goals if g.get("source") != "operator"]
    abandoned_goals = [g for g in goals if g.get("status") in ("abandoned", "exhausted")]
    open_goals = [g for g in goals if g.get("status") not in CLOSED_GOAL_STATUSES]
    open_intents = [i for i in intents if i.get("status") in OPEN_INTENT_STATUSES]
    pending_approvals = [a for a in approvals if a.get("status") == "pending"]

    checks = {
        "run_completed": status == "completed",
        "sandbox_exec_succeeded": bool(ok_calls),
        "sandbox_marker_in_output": bool(verified),
        "sandbox_toolbox_metadata": bool(verified_with_toolbox),
        "facts_recorded": bool(facts),
        "fact_cites_sandbox_evidence": bool(cited_facts),
        "recon_goal_proven": bool(proven_subgoals),
        "all_goals_closed": bool(goals) and not open_goals,
        "no_open_intents": not open_intents,
        "no_pending_approvals": not pending_approvals,
    }

    issues = []
    if status != "completed":
        detail_msg = run.get("error") or run.get("summary") or ""
        issues.append(
            f"run {run_id} ended with status {status!r} (expected 'completed')"
            + (f": {one_line(detail_msg, 300)}" if detail_msg else "")
        )
    if not sandbox:
        issues.append("no tools.sandbox_exec tool call was recorded")
    elif not ok_calls:
        issues.append(
            "no tools.sandbox_exec call succeeded with exit_code 0 "
            "(see diagnostics below)"
        )
    elif not verified:
        issues.append(
            f"tools.sandbox_exec succeeded but its stdout output did not contain "
            f"the marker {marker!r}"
        )
    elif not verified_with_toolbox:
        issues.append(
            "sandbox_exec succeeded with the marker, but its sandbox metadata has "
            "no Nix FHS toolbox information (sandbox.toolbox.name missing)"
        )
    if not facts:
        issues.append("no facts were recorded by the run")
    elif not cited_facts:
        issues.append(
            "no recorded fact cites the sandbox_exec stdout/stderr evidence ids "
            f"(sandbox evidence ids: {sorted(target_ev)})"
        )
    if not proven_subgoals:
        issues.append("no agent-created goal was proven (expected at least one proven recon goal)")
    if goals and open_goals:
        issues.append(
            "goals are still open: "
            + ", ".join(f"{g.get('id')}({g.get('status')})" for g in open_goals)
        )
    if not goals:
        issues.append("the run has no goals")
    if open_intents:
        issues.append(
            "intents are still open: "
            + ", ".join(f"{i.get('id')}({i.get('status')})" for i in open_intents)
        )
    if pending_approvals:
        issues.append(
            f"{len(pending_approvals)} approval(s) are still pending "
            "(the smoke run is designed to need no operator approvals)"
        )

    sandbox_ok_count = len(verified)
    abandoned_count = len(abandoned_goals)
    ok_line = (
        f"FULL_RUN_OK run={run_id} status={status} "
        f"goals_proven={len(proven_goals)} goals_abandoned={abandoned_count} "
        f"sandbox_ok={sandbox_ok_count} facts={len(facts)} marker={marker}"
    )

    summary = {
        "ok": not issues,
        "run_id": run_id,
        "status": status,
        "marker": marker,
        "issues": issues,
        "checks": checks,
        "ok_line": ok_line,
        "goals_proven": len(proven_goals),
        "goals_abandoned": abandoned_count,
        "sandbox_ok": sandbox_ok_count,
        "facts": len(facts),
        "facts_citing_sandbox_evidence": [f.get("id") for f in cited_facts],
        "sandbox_evidence_ids": sorted(target_ev),
        "verified_call": verified_call,
        "goals": [
            {
                "id": g.get("id"),
                "title": g.get("title"),
                "status": g.get("status"),
                "source": g.get("source"),
                "finding_id": g.get("finding_id"),
                "evidence_ids": g.get("evidence_ids"),
                "close_reason": g.get("close_reason"),
            }
            for g in goals
        ],
        "facts_detail": [
            {
                "id": f.get("id"),
                "text": f.get("text"),
                "evidence_ids": f.get("evidence_ids"),
                "goal_id": f.get("goal_id"),
                "intent_id": f.get("intent_id"),
                "confidence": f.get("confidence"),
                "source": f.get("source"),
            }
            for f in facts
        ],
        "intents": [
            {
                "id": i.get("id"),
                "title": i.get("title"),
                "status": i.get("status"),
                "outcome": i.get("outcome"),
                "assigned_agent_id": i.get("assigned_agent_id"),
                "result_summary": i.get("result_summary"),
            }
            for i in intents
        ],
        "agents": [
            {
                "agent_id": a.get("agent_id"),
                "role": a.get("role"),
                "type": a.get("type") or a.get("type_name"),
                "status": a.get("status"),
                "report": truncate(a.get("report") or "", 3000),
            }
            for a in diag.get("agents") or []
        ],
        "sandbox_calls": [
            {
                "call_id": c.get("call_id"),
                "status": c.get("status"),
                "exit_code": c.get("exit_code"),
                "network": c.get("network"),
                "duration_ms": c.get("duration_ms"),
                "stdout_evidence_id": c.get("stdout_evidence_id"),
                "stderr_evidence_id": c.get("stderr_evidence_id"),
                "marker_found": c.get("marker_found"),
                "stdout_source": c.get("stdout_source"),
                "toolbox": c.get("toolbox"),
                "toolbox_ok": c.get("toolbox_ok"),
                "mounts": c.get("mounts"),
                "nix": c.get("nix"),
                "freenet_src": c.get("freenet_src"),
                "error": c.get("error"),
                "result_excerpt": c.get("result_excerpt"),
                "stdout_text": c.get("stdout_text"),
            }
            for c in sandbox
        ],
        "diagnostics": diag,
    }
    return summary


def build_result_json(summary, diag, server_info, elapsed):
    """Create the JSON output (without duplicating large raw internals unnecessarily)."""
    return {
        "ok": summary["ok"],
        "run_id": summary["run_id"],
        "status": summary["status"],
        "elapsed_secs": round(elapsed, 2),
        "marker": summary["marker"],
        "issues": summary["issues"],
        "checks": summary["checks"],
        "ok_line": summary["ok_line"],
        "goals_proven": summary["goals_proven"],
        "goals_abandoned": summary["goals_abandoned"],
        "sandbox_ok": summary["sandbox_ok"],
        "facts": summary["facts"],
        "facts_citing_sandbox_evidence": summary["facts_citing_sandbox_evidence"],
        "sandbox_evidence_ids": summary["sandbox_evidence_ids"],
        "server": server_info,
        "goals": summary["goals"],
        "facts_detail": summary["facts_detail"],
        "intents": summary["intents"],
        "agents": summary["agents"],
        "sandbox_calls": summary["sandbox_calls"],
        "tool_calls": diag.get("tool_calls") or [],
        "approvals": diag.get("approvals") or [],
        "run": diag.get("run") or {},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Create an autonomous freenet-loophole run via the workbench HTTP API "
            "and assert that tools.sandbox_exec ran successfully (bwrap + Nix FHS "
            "toolbox) with the LOOPHOLE_SANDBOX_OK marker."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("LOOPHOLE_URL", "http://127.0.0.1:8787"),
        help="workbench base URL (default $LOOPHOLE_URL or http://127.0.0.1:8787)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=900.0,
        help="max seconds to wait for the run to become terminal (default 900)",
    )
    parser.add_argument(
        "--health-timeout",
        type=float,
        default=60.0,
        help="max seconds to wait for /api/health (default 60)",
    )
    parser.add_argument(
        "--poll", type=float, default=2.0, help="run poll interval in seconds (default 2)"
    )
    parser.add_argument(
        "--goal",
        default=os.environ.get("LOOPHOLE_TEST_GOAL", DEFAULT_GOAL),
        help="operator goal text for the run",
    )
    parser.add_argument(
        "--marker",
        default=os.environ.get("LOOPHOLE_SANDBOX_MARKER", DEFAULT_MARKER),
        help=f"expected sandbox stdout marker (default {DEFAULT_MARKER})",
    )
    parser.add_argument(
        "--llm-base-url",
        default=None,
        help="optional: PUT this llm_base_url to /api/settings before the run",
    )
    parser.add_argument(
        "--llm-api-key",
        default=None,
        help="optional: PUT this llm_api_key to /api/settings before the run",
    )
    parser.add_argument(
        "--llm-model",
        default=None,
        help="optional: PUT this llm_model to /api/settings before the run",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print one JSON result object to stdout (progress/diagnostics to stderr)",
    )
    parser.add_argument(
        "--dump-dir",
        default=None,
        help="optional directory to dump run detail, tool calls and transcripts",
    )
    args = parser.parse_args(argv)

    if args.poll < 0.1:
        args.poll = 0.1
    if args.timeout < 1:
        args.timeout = 1.0
    marker = args.marker
    if not marker:
        sys.stderr.write("full_run: --marker must be non-empty\n")
        return 2
    base = args.base_url.rstrip("/")
    rep = Reporter(args.json)
    started = time.monotonic()
    run_id = None
    detail = None
    server_info = {}
    summary = None
    diag = None

    def fail_with(reason, summary_obj=None, diag_obj=None):
        """Print/emit failure and return exit code 1."""
        nonlocal summary, diag
        if summary_obj is None:
            summary_obj = summary or {
                "ok": False,
                "run_id": run_id,
                "status": (detail or {}).get("run", {}).get("status") if isinstance(detail, dict) else None,
                "marker": marker,
                "issues": [reason],
                "checks": {},
                "ok_line": "FULL_RUN_FAILED: " + reason,
            }
        if not summary_obj.get("issues"):
            summary_obj["issues"] = [reason]
        if diag_obj is None:
            diag = diag or {}
        else:
            diag = diag_obj
        elapsed = time.monotonic() - started
        result = build_result_json(
            {
                **summary_obj,
                "issues": summary_obj.get("issues") or [reason],
                "checks": summary_obj.get("checks") or {},
                "goals": summary_obj.get("goals") or [],
                "facts_detail": summary_obj.get("facts_detail") or [],
                "intents": summary_obj.get("intents") or [],
                "agents": summary_obj.get("agents") or [],
                "sandbox_calls": summary_obj.get("sandbox_calls") or [],
                "facts_citing_sandbox_evidence": summary_obj.get("facts_citing_sandbox_evidence") or [],
                "sandbox_evidence_ids": summary_obj.get("sandbox_evidence_ids") or [],
                "goals_proven": summary_obj.get("goals_proven", 0),
                "goals_abandoned": summary_obj.get("goals_abandoned", 0),
                "sandbox_ok": summary_obj.get("sandbox_ok", 0),
                "facts": summary_obj.get("facts", 0),
                "ok_line": summary_obj.get("ok_line") or ("FULL_RUN_FAILED: " + reason),
            },
            diag or {},
            server_info,
            elapsed,
        )
        if args.dump_dir and run_id:
            dump_artifacts(args, base, run_id, detail, diag or {}, result)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False), flush=True)
        else:
            if diag:
                emit_diagnostics(rep, diag, summary_obj)
            rep.log("")
            rep.log(f"FULL_RUN_FAILED: {'; '.join(summary_obj.get('issues') or [reason])}")
            if run_id:
                rep.log(f"(run={run_id}; re-run with --dump-dir DIR for transcripts)")
        return 1

    try:
        rep.log(f"workbench: {base}")
        health = wait_for_health(base, args.health_timeout, rep)
        rep.log(
            "health: "
            + json.dumps(
                {
                    "ok": health.get("ok"),
                    "version": health.get("version"),
                    "llm_configured": health.get("llm_configured"),
                    "llm_model": health.get("llm_model"),
                    "active_testnets": health.get("active_testnets"),
                    "data_dir": health.get("data_dir"),
                },
                ensure_ascii=False,
            )
        )

        configure_llm_if_requested(base, args, rep)
        health = wait_for_health(base, min(args.health_timeout, 30.0), rep)
        server_info = fetch_settings_summary(base)
        server_info["health"] = {
            "ok": health.get("ok"),
            "version": health.get("version"),
            "llm_configured": health.get("llm_configured"),
            "llm_model": health.get("llm_model"),
            "data_dir": health.get("data_dir"),
        }
        if not health.get("llm_configured"):
            return fail_with(
                "workbench LLM is not configured (health.llm_configured=false): set "
                "LOOPHOLE_LLM_BASE_URL / LOOPHOLE_LLM_API_KEY / LOOPHOLE_LLM_MODEL on the "
                "server, or pass --llm-base-url/--llm-api-key/--llm-model"
            )
        rep.log("server LLM settings: " + json.dumps(server_info, ensure_ascii=False))

        rep.log("creating autonomous run (mode=autonomous goal_mode=decompose network_default=none) ...")
        try:
            run = create_run(base, args.goal, args.timeout)
        except ApiError as exc:
            return fail_with(f"could not create run: {exc}")
        run_id = run.get("id")
        rep.log(
            "created run: "
            + json.dumps(
                {
                    "id": run_id,
                    "status": run.get("status"),
                    "kind": run.get("kind"),
                    "goal_mode": run.get("goal_mode"),
                    "network_default": run.get("network_default"),
                    "allow_nix": run.get("allow_nix"),
                    "target_testnet_id": run.get("target_testnet_id"),
                },
                ensure_ascii=False,
            )
        )
        rep.log(f"watch: {base}/#/runs/{run_id}")

        rep.log(f"waiting for run (timeout {args.timeout:g}s, poll {args.poll:g}s) ...")
        detail, timed_out, poll_error = poll_run(base, run_id, args.timeout, args.poll, rep)
        elapsed = time.monotonic() - started

        if timed_out:
            rep.log("timed out; cancelling run best-effort ...")
            try:
                post_json(url_join(base, f"/api/runs/{q(run_id)}/cancel"), {}, timeout=15.0)
            except ApiError as exc:
                rep.log(f"cancel failed: {exc}")
            try:
                detail = get_json(url_join(base, f"/api/runs/{q(run_id)}"), timeout=20.0)
            except ApiError:
                pass
            reason = f"run {run_id} did not finish within {args.timeout:g}s"
            if poll_error:
                reason += f" (last poll error: {poll_error})"
            # Build diagnostic summary via evaluate() so the output is useful.
            try:
                summary = evaluate(base, run_id, detail, args.timeout, marker)
            except Exception as exc:  # noqa: BLE001 - diagnostics must never mask the timeout
                summary = {
                    "ok": False,
                    "run_id": run_id,
                    "status": (detail or {}).get("run", {}).get("status") if isinstance(detail, dict) else None,
                    "marker": marker,
                    "issues": [reason],
                    "checks": {},
                    "goals": [],
                    "facts_detail": [],
                    "intents": [],
                    "agents": [],
                    "sandbox_calls": [],
                    "facts_citing_sandbox_evidence": [],
                    "sandbox_evidence_ids": [],
                    "goals_proven": 0,
                    "goals_abandoned": 0,
                    "sandbox_ok": 0,
                    "facts": 0,
                    "ok_line": "FULL_RUN_FAILED: " + reason,
                    "diagnostics_error": str(exc),
                }
                diag = {}
            return fail_with(reason, summary_obj=summary, diag_obj=summary.get("diagnostics") if summary else diag)

        summary = evaluate(base, run_id, detail, args.timeout, marker)
        diag = summary.get("diagnostics") or {}
        elapsed = time.monotonic() - started
        summary["elapsed_secs"] = round(elapsed, 2)
        summary["ok_line"] = summary.get("ok_line") or ""
        result = build_result_json(summary, diag, server_info, elapsed)

        if args.dump_dir:
            dumped = dump_artifacts(args, base, run_id, detail, diag, result)
            if dumped:
                rep.log(f"dumped diagnostics to {dumped}")

        if not summary.get("ok"):
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False), flush=True)
            else:
                emit_diagnostics(rep, diag, summary)
                rep.log("")
                rep.log(f"FULL_RUN_FAILED: {'; '.join(summary.get('issues') or ['assertions failed'])}")
                rep.log(f"(run={run_id}; re-run with --dump-dir DIR for transcripts)")
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False), flush=True)
        else:
            emit_success_report(rep, diag, summary)
        return 0

    except ApiError as exc:
        return fail_with(str(exc))
    except KeyboardInterrupt:
        if run_id:
            try:
                post_json(url_join(base, f"/api/runs/{q(run_id)}/cancel"), {}, timeout=5.0)
            except ApiError:
                pass
        rep.log("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
