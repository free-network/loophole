#!/usr/bin/env python3
"""Standalone scripted OpenAI-compatible mock LLM for freenet-loophole tests.

This mock is intentionally a *process* (stdlib only) so it can run outside the
workbench container / in a NixOS test VM.  It implements the small subset of
the OpenAI API that the subagent-net LLM client uses:

    POST /v1/chat/completions   (streaming SSE; also plain JSON when stream=false)
    GET  /v1/models             (informational)
    GET  /health                (readiness probe; returns the marker + counters)

The server scripts a complete autonomous run of the real workbench:

  goals agent  (system prompt contains "goals agent"):
      control__run_context
      -> control__goal_add (one recon goal that is NOT oracle-worded)
         + control__constraint_add
      -> final report text

  planner agent (system prompt contains "planner agent"):
      control__run_context + control__goal_list
      -> control__intent_add for the recon goal
      -> spawn_agent(type="worker", prompt="Intent <intent_id> (recon): ...")
      -> control__intent_assign + wait_for(ids=[<child>])
      -> control__facts_list + control__goal_list + control__findings_list
         + control__intent_list
      -> control__goal_prove(recon goal, evidence_ids from the recorded fact)
         + control__goal_abandon(operator root goal, honest reason)
         + control__intent_complete (fallback; usually already done by the worker)
      -> final "Final planner report" text

  worker agent (system prompt contains "worker agent"):
      tools__run_context(intent_id=...)
      -> tools__sandbox_exec(command=..., network="none", intent_id=...)
      -> tools__record_fact(evidence_ids=<stdout/stderr evidence ids>, ...)
      -> tools__intent_complete(intent_id=..., outcome="done")
      -> final worker report text

Why the operator root goal is abandoned
---------------------------------------
`pipeline::create_run` creates the immutable operator root goal with the
acceptance text "Operator goal (root). Prove it via the goal tree: oracle goals
need a confirmed finding; recon goals need verified evidence."  The server's
`goal_prove` classifies a goal as oracle-worded when its title/description/
acceptance mentions "oracle", "vector" or "confirmed", so the operator root is
always oracle-worded and can only be proven by a Confirmed finding produced by
`tools.vector_run` on a live testnet.  This smoke test deliberately runs no
testnet and no oracle vector, so the planner proves the agent-created recon
subgoal with the sandbox evidence and closes the root goal with
`control__goal_abandon` and an honest reason.  The supervisor considers a run
Completed when every goal is closed and no intents/approvals are open, so the
run still completes with a proven goal and full evidence/fact/audit trail.

The sandbox marker
------------------
Both this server and `nix/tests/full_run.py` use the marker
`LOOPHOLE_SANDBOX_OK` by default (override with `--marker` /
`$LOOPHOLE_SANDBOX_MARKER`; pass the same value to both).  The scripted worker
runs:

    printf '%s\\n' LOOPHOLE_SANDBOX_OK && id -u &&
    freenet --version && fdev --version &&
    test -x /usr/bin/fdev && echo FDEV_OK &&
    test -d /workspace && echo WORKSPACE_OK

with `network: "none"`, so success proves that `tools.sandbox_exec` actually
started bubblewrap and the Nix FHS toolbox (its `freenet`/`fdev` binaries,
`/usr/bin/fdev` and the `/workspace` mount) inside the workbench container.
No Freenet testnet, LLM key or network is required.

Tool-result robustness
----------------------
Production tool results reach the model as MCP text content: the workbench
returns `{content:[{type:"text",text:"<json>"}], isError:...}` and the
subagent-net node prefixes tool errors with `error: ` (sometimes twice:
`error: error: ...`; a non-zero `sandbox_exec` arrives as
`error: {"tool_call_id":...}`).  This server parses the tool-result messages
in the request itself (`role: "tool"`), strips `error: ` prefixes, and keys
its script on the observed results, so it is robust to parallel calls
completing out of order.  If the sandbox step fails the worker completes its
intent as `failed` (no fabricated fact/evidence); the planner then abandons
the goals and reports the failure, and `full_run.py` fails with diagnostics.

Usage
-----
    python3 nix/tests/mock_llm.py --host 0.0.0.0 --port 8099 \
        [--marker LOOPHOLE_SANDBOX_OK] [--log-file /tmp/mock-llm.jsonl] \
        [--delay-ms 0] [--quiet]

Point the workbench at it with:

    LOOPHOLE_LLM_BASE_URL=http://127.0.0.1:8099/v1
    LOOPHOLE_LLM_API_KEY=test
    LOOPHOLE_LLM_MODEL=mock

Environment fallbacks: MOCK_LLM_HOST, MOCK_LLM_PORT, MOCK_LLM_LOG,
MOCK_LLM_DELAY_MS, LOOPHOLE_SANDBOX_MARKER.

The server logs one concise line per request to stderr (`--quiet` silences
summary lines; errors are always logged).  `--log-file` appends one JSON object
per request (role, turn, messages, offered tools, response summary) for
debugging a failed test.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# Shared scenario constants (keep in sync with nix/tests/full_run.py)
# ---------------------------------------------------------------------------

MARKER = "LOOPHOLE_SANDBOX_OK"

GOAL_TITLE = "Verify the sandbox execution path inside the container"
GOAL_DESCRIPTION = (
    "Run a read-only smoke command through tools.sandbox_exec inside the "
    "bubblewrap sandbox and the Nix FHS toolbox, and record the observed result "
    "as evidence-backed facts."
)
# NOTE: the word "oracle", "vector" or "confirmed" must NOT appear in the goal
# text: the server treats goals whose text mentions them as oracle goals
# requiring a Confirmed finding from tools.vector_run.
def goal_acceptance(marker):
    return (
        "At least one tools.sandbox_exec call exits 0, its stdout contains "
        f"{marker}, and a recorded fact cites the call's stdout/stderr "
        "evidence ids."
    )


GOAL_ACCEPTANCE = goal_acceptance(MARKER)
CONSTRAINT_TEXT = (
    "Sandbox verification scope: restrict this run to a network=none sandbox "
    "smoke check; do not start or modify any testnet."
)

INTENT_TITLE = "Run the sandbox smoke check and record evidence-backed facts"
INTENT_DESCRIPTION = (
    "Call tools.sandbox_exec with network=none and the exact smoke command from "
    "the prompt, inside the bubblewrap sandbox and Nix FHS toolbox. Then record a "
    "fact citing the returned stdout/stderr evidence ids and complete the intent. "
    "Do not run oracle vectors or create a testnet."
)
INTENT_SUCCESS = (
    "tools.sandbox_exec exits 0, stdout contains LOOPHOLE_SANDBOX_OK plus the "
    "freenet/fdev version lines and FDEV_OK/WORKSPACE_OK, and a recorded fact "
    "cites the sandbox stdout/stderr evidence ids."
)

ROOT_ABANDON_REASON = (
    "Operator root goal is oracle-worded (its acceptance requires a confirmed "
    "finding from tools.vector_run). This sandbox verification run deliberately "
    "uses network=none and runs no oracle vector; the sandbox subgoal was proven "
    "with recorded evidence and facts instead."
)

CLOSED_GOAL_STATUSES = ("proven", "abandoned", "exhausted")
OPEN_INTENT_STATUSES = ("pending", "running")
MAX_TURNS = 24


def sh_single_quote(s: str) -> str:
    """Single-quote a string for bash (POSIX shell)."""
    return "'" + s.replace("'", "'\\''") + "'"


def sandbox_command(marker: str) -> str:
    """The command the worker runs through tools.sandbox_exec (network=none)."""
    return (
        "printf '%s\\n' " + sh_single_quote(marker) + " && id -u && "
        "freenet --version && fdev --version && "
        "test -x /usr/bin/fdev && echo FDEV_OK && "
        "test -d /workspace && echo WORKSPACE_OK"
    )


def build_worker_prompt(intent_id: str, marker: str) -> str:
    """Planner -> worker prompt.  Starts with "Intent <id> (...)" per the planner prompt."""
    command = sandbox_command(marker)
    return (
        f"Intent {intent_id} (recon: sandbox verification):\n"
        f"Call tools.run_context(intent_id=\"{intent_id}\") first.\n"
        "Then call tools.sandbox_exec exactly once with:\n"
        f"  command: {json.dumps(command)}\n"
        "  network: \"none\"\n"
        f"  intent_id: \"{intent_id}\"\n"
        "  timeout_secs: 120\n"
        "  _reason: \"verify bwrap + Nix FHS toolbox inside the container\"\n"
        "Then call tools.record_fact with the returned stdout/stderr evidence ids, "
        f"text describing that the sandbox ran and stdout contained {marker} plus the "
        "freenet/fdev versions and FDEV_OK/WORKSPACE_OK, intent_id, confidence=\"high\" "
        "and source=\"tool\".\n"
        f"Then call tools.intent_complete(intent_id=\"{intent_id}\", outcome=\"done\", "
        "summary=\"...\").\n"
        "Do not call tools.vector_run and do not create or use a testnet; use network=none only.\n"
        f"Finish with a concise report that includes the evidence ids and {marker}."
    )


# ---------------------------------------------------------------------------
# Message / tool-result helpers
# ---------------------------------------------------------------------------


def msg_text(message):
    """Extract plain text from a chat message content (string or content parts)."""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return "\n".join(parts)
    return ""


def first_user_text(messages):
    """All user-message text joined in order (used to find the worker intent id)."""
    return "\n".join(
        msg_text(m) for m in messages if isinstance(m, dict) and m.get("role") == "user"
    )


def detect_role(messages):
    """Detect goals / planner / worker from the system + opening user prompts."""
    texts = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        if m.get("role") in ("system", "user"):
            texts.append(msg_text(m))
        if len(texts) >= 3:
            break
    hay = "\n".join(texts).lower()
    # Planner first: the planner's user prompt can mention "goals agent"
    # ("Goals were decomposed by the goals agent ...").
    if "planner agent" in hay:
        return "planner"
    if "worker agent" in hay:
        return "worker"
    if "goals agent" in hay:
        return "goals"
    if "reverse-engineering worker" in hay or "reverse agent" in hay:
        return "reverse"
    if "retester" in hay:
        return "retester"
    return "unknown"


def error_snippet(text, limit=400):
    s = " ".join(str(text or "").split())
    if len(s) > limit:
        s = s[: limit - 3] + "..."
    return s


def decode_tool_result(name, call_id, content):
    """Parse one `role: "tool"` message into a normalized result dict.

    Handles:
      * success: content is JSON text (`{"...": ...}` or `[...]`)
      * ToolFailure: `error: error: <message>`
      * sandbox_exec non-zero: `error: {"tool_call_id": ..., "exit_code": 1, ...}`
    """
    raw = content.strip() if isinstance(content, str) else json.dumps(content)
    prefix_error = False
    stripped = raw
    # The node may add one `error: `; the workbench content may add another.
    for _ in range(3):
        if stripped.startswith("error:"):
            prefix_error = True
            stripped = stripped[len("error:") :].strip()
        else:
            break
    parsed = None
    for candidate in (stripped, raw):
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
            break
        except ValueError:
            continue
    is_error = prefix_error
    if isinstance(parsed, dict):
        if parsed.get("isError") is True:
            is_error = True
        if parsed.get("error") and not parsed.get("ok", False):
            is_error = True
    return {
        "name": name,
        "call_id": call_id,
        "content": raw,
        "parsed": parsed,
        "is_error": is_error,
        "prefix_error": prefix_error,
    }


def compute_tool_results(messages):
    """All tool results in conversation order, named with their wire tool name."""
    names = {}
    results = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role == "assistant":
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") or {}
                cid = tc.get("id") or ""
                name = fn.get("name") or ""
                if cid and name:
                    names[cid] = name
        elif role == "tool":
            cid = m.get("tool_call_id") or ""
            name = names.get(cid) or m.get("name") or ""
            content = m.get("content")
            if not isinstance(content, str):
                content = json.dumps(content, ensure_ascii=False)
            results.append(decode_tool_result(name, cid, content))
    return results


def assistant_turns(messages):
    return sum(1 for m in messages if isinstance(m, dict) and m.get("role") == "assistant")


def results_named(results, name):
    return [r for r in results if r["name"] == name]


def last_result(results, name):
    for r in reversed(results):
        if r["name"] == name:
            return r
    return None


def succeeded(result):
    return bool(result) and not result["is_error"] and isinstance(result["parsed"], dict)


def parsed_dict(result):
    if isinstance(result, dict) and isinstance(result.get("parsed"), dict):
        return result["parsed"]
    return {}


def call(name, args=None):
    return (name, args if args is not None else {})


def action_text(text):
    return {"text": text}


def action_calls(calls):
    return {"calls": list(calls)}


# ---------------------------------------------------------------------------
# Scenario state helpers
# ---------------------------------------------------------------------------


def is_oracle_worded(goal):
    if not isinstance(goal, dict):
        return False
    hay = " ".join(
        str(goal.get(k) or "") for k in ("title", "description", "acceptance")
    ).lower()
    return any(word in hay for word in ("oracle", "vector", "confirmed"))


def extract_goals(results):
    """Newest goal list from goal_list (preferred) or run_context."""
    for name in ("control__goal_list", "control__run_context"):
        for r in reversed(results):
            if r["name"] != name or not succeeded(r):
                continue
            goals = parsed_dict(r).get("goals")
            if isinstance(goals, list):
                return [g for g in goals if isinstance(g, dict)]
    return []


def extract_intents(results):
    """Newest intent list from intent_list (preferred) or run_context."""
    for name in ("control__intent_list", "control__run_context"):
        for r in reversed(results):
            if r["name"] != name or not succeeded(r):
                continue
            intents = parsed_dict(r).get("intents")
            if isinstance(intents, list):
                return [i for i in intents if isinstance(i, dict)]
    return []


def extract_facts(results):
    for name in ("control__facts_list", "control__run_context"):
        for r in reversed(results):
            if r["name"] != name or not succeeded(r):
                continue
            facts = parsed_dict(r).get("facts")
            if isinstance(facts, list):
                return [f for f in facts if isinstance(f, dict)]
    return []


def extract_findings(results):
    for name in ("control__findings_list", "control__run_context"):
        for r in reversed(results):
            if r["name"] != name or not succeeded(r):
                continue
            findings = parsed_dict(r).get("findings")
            if isinstance(findings, list):
                return [f for f in findings if isinstance(f, dict)]
    return []


def intent_id_from_results(results):
    for r in reversed(results_named(results, "control__intent_add")):
        if succeeded(r):
            p = parsed_dict(r)
            v = p.get("intent_id")
            if not v and isinstance(p.get("intent"), dict):
                v = p["intent"].get("id")
            if isinstance(v, str) and v:
                return v
    return None


def find_our_intent(intents, goal_id):
    for it in intents:
        if it.get("title") == INTENT_TITLE:
            return it
    for it in intents:
        if (
            goal_id
            and it.get("goal_id") == goal_id
            and it.get("status") in OPEN_INTENT_STATUSES
        ):
            return it
    return None


def child_id_from_results(results):
    for r in reversed(results_named(results, "spawn_agent")):
        if succeeded(r):
            p = parsed_dict(r)
            for key in ("id", "agent_id", "child_agent_id"):
                v = p.get(key)
                if isinstance(v, str) and v:
                    return v
    return None


def gather_evidence(facts, intent_id=None, goal_id=None):
    """Select evidence ids from facts, preferring facts of this intent/goal."""
    matching = []
    for f in facts:
        if intent_id and f.get("intent_id") == intent_id:
            matching.append(f)
        elif goal_id and f.get("goal_id") == goal_id:
            matching.append(f)
    chosen = matching or facts
    ev_ids = []
    fact_ids = []
    for f in chosen:
        if isinstance(f.get("id"), str):
            fact_ids.append(f["id"])
        for e in f.get("evidence_ids") or []:
            if isinstance(e, str) and e and e not in ev_ids:
                ev_ids.append(e)
    return ev_ids, fact_ids


def goal_close_attempts(results, goal_id):
    """Close results (prove/abandon) whose content belongs to goal_id."""
    out = []
    for r in results:
        if r["name"] not in ("control__goal_prove", "control__goal_abandon"):
            continue
        gid = None
        p = r.get("parsed")
        if isinstance(p, dict):
            gid = p.get("goal_id")
            if not gid and isinstance(p.get("goal"), dict):
                gid = p["goal"].get("id")
        if not gid:
            m = re.search(r"goal_[0-9a-z]+", r["content"])
            if m:
                gid = m.group(0)
        if gid == goal_id:
            out.append(r)
    return out


def goal_is_closed(goal):
    return str(goal.get("status") or "open") in CLOSED_GOAL_STATUSES


def error_result_text(result):
    """Human-readable error from a failed tool result."""
    if not result:
        return "no result"
    p = result.get("parsed")
    if isinstance(p, dict):
        for key in ("error", "message", "detail"):
            if isinstance(p.get(key), str) and p[key]:
                return error_snippet(p[key])
    return error_snippet(result.get("content", "unknown error"))


def sandbox_success(result, marker):
    """Return (ok, reason, parsed_result) for a tools__sandbox_exec result."""
    p = result.get("parsed")
    if result.get("is_error"):
        return False, error_result_text(result), p if isinstance(p, dict) else None
    if not isinstance(p, dict):
        return False, "sandbox_exec result was not JSON: " + error_snippet(result.get("content")), None
    if p.get("error"):
        return False, error_snippet(str(p.get("error"))), p
    if p.get("timed_out"):
        return False, "sandbox_exec timed out", p
    if p.get("cancelled"):
        return False, "sandbox_exec was cancelled", p
    exit_code = p.get("exit_code")
    if exit_code != 0:
        return False, f"sandbox_exec exited with code {exit_code}", p
    stdout = p.get("stdout") or ""
    if marker not in stdout:
        return False, f"marker {marker} missing from sandbox stdout: {error_snippet(stdout, 200)}", p
    return True, "", p


def sandbox_evidence_ids(parsed):
    ev = []
    if not isinstance(parsed, dict):
        return ev
    for key in ("stdout_evidence_id", "stderr_evidence_id"):
        v = parsed.get(key)
        if isinstance(v, str) and v and v not in ev:
            ev.append(v)
    for key in ("artifact_ids", "evidence_ids"):
        arr = parsed.get(key)
        if isinstance(arr, list):
            for v in arr:
                if isinstance(v, str) and v and v not in ev:
                    ev.append(v)
    sandbox = parsed.get("sandbox")
    if isinstance(sandbox, dict):
        arr = sandbox.get("evidence_ids")
        if isinstance(arr, list):
            for v in arr:
                if isinstance(v, str) and v and v not in ev:
                    ev.append(v)
    return ev


def fact_text_from_sandbox(parsed, marker):
    stdout = parsed.get("stdout") or ""
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    shown = " | ".join(lines[:16])[:1500]
    return (
        "Sandbox verification: tools.sandbox_exec with network=none exited 0 "
        "inside the bubblewrap sandbox with the Nix FHS toolbox. stdout contained "
        f"the marker {marker}; observed lines: {shown}. The toolbox binaries "
        "(freenet, fdev, /usr/bin/fdev) and the /workspace mount were available "
        "inside the sandbox."
    )


def extract_intent_id_from_text(text):
    """Find the intent id in the planner's spawn prompt (Intent <id> ...)."""
    m = re.search(r"\bintent_[0-9a-zA-Z]+\b", text)
    if m:
        return m.group(0)
    m = re.search(r"Intent\s+([A-Za-z0-9_-]+)", text)
    if m:
        return m.group(1)
    return None


# ---------------------------------------------------------------------------
# Scripts
# ---------------------------------------------------------------------------


def script_goals(messages, results, turns, marker):
    run_ctx = results_named(results, "control__run_context")
    if not run_ctx:
        return action_calls(
            [
                call("control__run_context", {}),
            ]
        )
    goal_adds = results_named(results, "control__goal_add")
    if not goal_adds:
        return action_calls(
            [
                call(
                    "control__goal_add",
                    {
                        "title": GOAL_TITLE,
                        "description": GOAL_DESCRIPTION,
                        "acceptance": goal_acceptance(marker),
                        "priority": 10,
                    },
                ),
                call("control__constraint_add", {"kind": "allow", "text": CONSTRAINT_TEXT}),
            ]
        )
    goal_ok = any(succeeded(r) for r in goal_adds)
    constraint = last_result(results, "control__constraint_add")
    if goal_ok:
        constraint_note = (
            "Constraint added: sandbox verification scope (network=none)."
            if succeeded(constraint)
            else "Constraint add failed: " + error_result_text(constraint)
        )
        return action_text(
            "Goals proposed: (1) " + GOAL_TITLE + ". " + constraint_note +
            " The planner can now assign a worker to run tools.sandbox_exec inside "
            "the bwrap + Nix FHS toolbox and record evidence-backed facts."
        )
    # No successful goal_add.  Maybe the goal already exists from a retry.
    if extract_goals(results):
        return action_text(
            "Goals already recorded for this run (goal_add returned an error but the "
            "goal tree is non-empty): " + error_result_text(goal_adds[-1])
        )
    return action_text(
        "MOCK ERROR: goals agent failed to add the recon goal: " + error_result_text(goal_adds[-1])
    )


def script_planner(messages, results, turns, marker):
    # ---- stage 1: read the run state -------------------------------------
    if not results_named(results, "control__run_context"):
        return action_calls(
            [
                call("control__run_context", {}),
                call("control__goal_list", {}),
            ]
        )

    goals = extract_goals(results)
    root = next((g for g in goals if g.get("source") == "operator"), None)
    subgoals = [g for g in goals if g.get("source") != "operator"]
    recon = next((g for g in subgoals if not is_oracle_worded(g)), None)

    # Fallback: if the goals agent did not leave a usable recon subgoal, add one.
    fallback_adds = results_named(results, "control__goal_add")
    if recon is None:
        if not fallback_adds:
            return action_calls(
                [
                    call(
                        "control__goal_add",
                        {
                            "title": GOAL_TITLE,
                            "description": GOAL_DESCRIPTION,
                            "acceptance": goal_acceptance(marker),
                            "priority": 10,
                        },
                    )
                ]
            )
        for r in reversed(fallback_adds):
            if succeeded(r):
                p = parsed_dict(r)
                g = p.get("goal") if isinstance(p.get("goal"), dict) else None
                gid = p.get("goal_id") or (g or {}).get("id")
                if gid:
                    recon = g or {
                        "id": gid,
                        "source": "planner",
                        "title": GOAL_TITLE,
                        "description": GOAL_DESCRIPTION,
                        "acceptance": goal_acceptance(marker),
                        "status": "open",
                    }
                    subgoals.append(recon)
                    goals.append(recon)
                    break

    # ---- stage 2: ensure an intent exists for the recon goal -------------
    intent_id = intent_id_from_results(results)
    intents = extract_intents(results)
    if not intent_id and recon is not None:
        existing = find_our_intent(intents, recon.get("id"))
        if existing and isinstance(existing.get("id"), str):
            intent_id = existing["id"]

    intent_adds = results_named(results, "control__intent_add")
    if recon is not None and not intent_id:
        if not intent_adds:
            return action_calls(
                [
                    call(
                        "control__intent_add",
                        {
                            "title": INTENT_TITLE,
                            "description": INTENT_DESCRIPTION,
                            "success_criteria": INTENT_SUCCESS,
                            "goal_id": recon["id"],
                            "priority": 10,
                        },
                    )
                ]
            )
        # intent_add failed (e.g. duplicate after a re-prompt): refresh and find it.
        if not results_named(results, "control__intent_list"):
            return action_calls([call("control__intent_list", {})])

    # ---- stage 3: spawn the worker ---------------------------------------
    spawns = results_named(results, "spawn_agent")
    child_id = child_id_from_results(results)
    if intent_id and not child_id and not spawns:
        return action_calls(
            [
                call(
                    "spawn_agent",
                    {"type": "worker", "prompt": build_worker_prompt(intent_id, marker)},
                )
            ]
        )

    # ---- stage 4: assign + wait for the worker report --------------------
    waits = results_named(results, "wait_for")
    if child_id and not waits:
        return action_calls(
            [
                call("control__intent_assign", {"intent_id": intent_id, "agent_id": child_id}),
                call(
                    "wait_for",
                    {
                        "ids": [child_id],
                        "_reason": "wait for the sandbox worker to report before proving goals",
                    },
                ),
            ]
        )

    # If we never got a child or intent, skip waiting and go close/abandon.
    can_wait = bool(child_id and intent_id and waits)

    # ---- stage 5: inspect facts / goals / findings / intents -------------
    inspect_done = bool(results_named(results, "control__facts_list"))
    if can_wait and not inspect_done:
        return action_calls(
            [
                call("control__facts_list", {}),
                call("control__goal_list", {}),
                call("control__findings_list", {}),
                call("control__intent_list", {}),
            ]
        )

    facts = extract_facts(results)
    findings = extract_findings(results)
    intents = extract_intents(results)
    # Refresh the derived state after inspection; on the failure path (no
    # facts_list call) keep the goals/recon discovered from the initial read
    # (including a fallback goal_add result).
    if inspect_done:
        goals = extract_goals(results)
        root = next((g for g in goals if g.get("source") == "operator"), None)
        subgoals = [g for g in goals if g.get("source") != "operator"]
        recon = next((g for g in subgoals if not is_oracle_worded(g)), None)

    close_attempted = bool(
        results_named(results, "control__goal_prove")
        or results_named(results, "control__goal_abandon")
    )

    # ---- stage 6: prove recon goals / abandon oracle goals and close intents
    if not close_attempted:
        open_goals = [g for g in goals if not goal_is_closed(g)]
        open_intent_ids = []
        for it in intents:
            iid = it.get("id")
            if isinstance(iid, str) and iid and it.get("status") in OPEN_INTENT_STATUSES:
                open_intent_ids.append(iid)
        if intent_id and not any(it.get("id") == intent_id for it in intents):
            # We created an intent but never refreshed intent_list (failure path).
            open_intent_ids.append(intent_id)
        # de-dup
        seen = set()
        open_intent_ids = [x for x in open_intent_ids if not (x in seen or seen.add(x))]

        if not open_goals and not open_intent_ids:
            if close_attempted:
                pass  # fall through to stage 7 / final
            else:
                return action_text(planner_final_report(results, goals, facts, findings, marker))

        calls = []
        confirmed = [f for f in findings if f.get("status") == "confirmed"]
        for g in open_goals:
            gid = g.get("id")
            if not isinstance(gid, str) or not gid:
                continue
            if is_oracle_worded(g):
                if confirmed:
                    fid = confirmed[0].get("id")
                    calls.append(
                        call(
                            "control__goal_prove",
                            {
                                "goal_id": gid,
                                "finding_id": fid,
                                "summary": f"Goal {gid} proven by the confirmed finding {fid}.",
                            },
                        )
                    )
                else:
                    reason = ROOT_ABANDON_REASON if g.get("source") == "operator" else (
                        f"Goal {gid} is oracle-worded but no Confirmed finding exists in "
                        "this run; this sandbox verification run intentionally ran no "
                        "oracle vector."
                    )
                    calls.append(
                        call(
                            "control__goal_abandon",
                            {"goal_id": gid, "reason": reason, "status": "abandoned"},
                        )
                    )
                continue
            ev_ids, fact_ids = gather_evidence(facts, intent_id=intent_id, goal_id=gid)
            if ev_ids:
                calls.append(
                    call(
                        "control__goal_prove",
                        {
                            "goal_id": gid,
                            "evidence_ids": ev_ids,
                            "intent_id": intent_id,
                            "summary": (
                                "Sandbox verification proven: tools.sandbox_exec exited 0 "
                                f"inside bwrap + Nix FHS toolbox and printed {marker}; "
                                f"facts {', '.join(fact_ids) or '(recorded)'} cite evidence "
                                f"{', '.join(ev_ids)}."
                            ),
                        },
                    )
                )
            else:
                calls.append(
                    call(
                        "control__goal_abandon",
                        {
                            "goal_id": gid,
                            "reason": (
                                "No evidence-backed fact was recorded by the worker, so "
                                "this sandbox verification goal cannot be proven. See the "
                                "worker report and sandbox tool-call diagnostics."
                            ),
                            "status": "abandoned",
                        },
                    )
                )

        for iid in open_intent_ids:
            calls.append(
                call(
                    "control__intent_complete",
                    {
                        "intent_id": iid,
                        "summary": (
                            "Planner fallback: worker finished; closing intent."
                            if facts
                            else "Planner fallback: no evidence-backed fact was recorded; closing intent as failed."
                        ),
                        "outcome": "done" if facts else "failed",
                    },
                )
            )

        if calls:
            return action_calls(calls)
        return action_text(planner_final_report(results, goals, facts, findings, marker))

    # ---- stage 7: any goal_prove that failed -> abandon it, then report --
    retry_calls = []
    for g in goals:
        if goal_is_closed(g):
            continue
        gid = g.get("id")
        if not isinstance(gid, str) or not gid:
            continue
        attempts = goal_close_attempts(results, gid)
        if not attempts:
            retry_calls.append(
                call(
                    "control__goal_abandon",
                    {
                        "goal_id": gid,
                        "reason": "Fallback close: goal was still open after the planner's close step.",
                        "status": "abandoned",
                    },
                )
            )
            continue
        if any(a["name"] == "control__goal_abandon" for a in attempts):
            continue
        latest = attempts[-1]
        if latest["name"] == "control__goal_prove" and latest["is_error"]:
            retry_calls.append(
                call(
                    "control__goal_abandon",
                    {
                        "goal_id": gid,
                        "reason": (
                            "Goal proof failed: "
                            + error_result_text(latest)
                            + ". Closing the goal honestly."
                        ),
                        "status": "abandoned",
                    },
                )
            )
    if retry_calls:
        return action_calls(retry_calls)
    return action_text(planner_final_report(results, goals, facts, findings, marker))


def planner_final_report(results, goals, facts, findings, marker):
    proven = []
    abandoned = []
    for g in goals:
        gid = g.get("id")
        if not isinstance(gid, str) or not gid:
            continue
        attempts = goal_close_attempts(results, gid)
        if any(a["name"] == "control__goal_prove" and not a["is_error"] for a in attempts):
            proven.append(gid)
        elif any(a["name"] == "control__goal_abandon" and not a["is_error"] for a in attempts):
            abandoned.append(gid)
        elif goal_is_closed(g):
            if g.get("status") == "proven":
                proven.append(gid)
            else:
                abandoned.append(gid)
    ev_ids, fact_ids = gather_evidence(facts)
    marker_observed = any(marker in str(f.get("text") or "") for f in facts)
    parts = [
        "Final planner report:",
        f"  - proven goal(s): {', '.join(proven) if proven else 'none'}",
        f"  - abandoned/exhausted goal(s): {', '.join(abandoned) if abandoned else 'none'}",
        f"  - facts recorded: {len(facts)}" + (f" ({', '.join(fact_ids)})" if fact_ids else ""),
        f"  - facts evidence ids: {', '.join(ev_ids) if ev_ids else 'none'}",
        f"  - confirmed findings: {sum(1 for f in findings if f.get('status') == 'confirmed')}",
        f"  - sandbox marker: {marker}"
        + (" (observed in recorded fact)" if marker_observed else " (not observed in recorded facts)"),
    ]
    if abandoned:
        parts.append(
            "  - The operator root goal is oracle-worded and this run intentionally ran "
            "no testnet/oracle vector; the sandbox verification subgoal carries the "
            "evidence-backed proof. No open intents remain."
        )
    else:
        parts.append("  - No open intents remain.")
    return "\n".join(parts)


def script_worker(messages, results, turns, marker):
    user_text = first_user_text(messages)
    intent_id = extract_intent_id_from_text(user_text)

    run_ctx = results_named(results, "tools__run_context")
    if not run_ctx:
        if not intent_id:
            return action_text(
                "MOCK ERROR: worker prompt did not contain an intent id; cannot call tools.run_context."
            )
        return action_calls([call("tools__run_context", {"intent_id": intent_id})])

    # If the prompt had no intent id, try to recover it from the run_context result.
    if not intent_id:
        p = parsed_dict(run_ctx[-1])
        it = p.get("intent") if isinstance(p.get("intent"), dict) else None
        if it and isinstance(it.get("id"), str):
            intent_id = it["id"]
        elif isinstance(p.get("intent_id"), str):
            intent_id = p["intent_id"]
        if not intent_id:
            return action_text(
                "MOCK ERROR: worker could not determine its intent id from the prompt or run_context."
            )

    complete_results = results_named(results, "tools__intent_complete")

    if run_ctx[-1]["is_error"]:
        if not complete_results:
            return action_calls(
                [
                    call(
                        "tools__intent_complete",
                        {
                            "intent_id": intent_id,
                            "summary": "Worker could not read run_context: "
                            + error_result_text(run_ctx[-1]),
                            "outcome": "failed",
                        },
                    )
                ]
            )
        return action_text(
            "Worker report (recon): FAILED before running any command; tools.run_context "
            "returned an error: " + error_result_text(run_ctx[-1])
        )

    sandbox_runs = results_named(results, "tools__sandbox_exec")
    if not sandbox_runs:
        return action_calls(
            [
                call(
                    "tools__sandbox_exec",
                    {
                        "command": sandbox_command(marker),
                        "network": "none",
                        "intent_id": intent_id,
                        "timeout_secs": 120,
                        "_reason": "verify bwrap + Nix FHS toolbox inside the container",
                    },
                )
            ]
        )

    sandbox = sandbox_runs[-1]
    ok, reason, parsed = sandbox_success(sandbox, marker)

    if ok:
        fact_results = results_named(results, "tools__record_fact")
        if not fact_results:
            ev_ids = sandbox_evidence_ids(parsed)
            if not ev_ids:
                reason = "sandbox_exec succeeded but returned no stdout/stderr evidence ids"
            else:
                return action_calls(
                    [
                        call(
                            "tools__record_fact",
                            {
                                "text": fact_text_from_sandbox(parsed, marker),
                                "intent_id": intent_id,
                                "evidence_ids": ev_ids,
                                "confidence": "high",
                                "source": "tool",
                            },
                        )
                    ]
                )
        else:
            fact_ok = any(succeeded(r) for r in fact_results)
            if fact_ok:
                if not complete_results:
                    ev_ids = sandbox_evidence_ids(parsed)
                    fact_ids = []
                    for r in fact_results:
                        if succeeded(r):
                            p = parsed_dict(r)
                            fid = p.get("fact_id")
                            if not fid and isinstance(p.get("fact"), dict):
                                fid = p["fact"].get("id")
                            if isinstance(fid, str) and fid:
                                fact_ids.append(fid)
                    return action_calls(
                        [
                            call(
                                "tools__intent_complete",
                                {
                                    "intent_id": intent_id,
                                    "summary": (
                                        "Sandbox smoke check passed: tools.sandbox_exec exited 0 "
                                        f"with marker {marker} in stdout; evidence "
                                        f"{', '.join(ev_ids) if ev_ids else '(none)'}; "
                                        f"fact {', '.join(fact_ids) if fact_ids else '(recorded)'}."
                                    ),
                                    "outcome": "done",
                                },
                            )
                        ]
                    )
                return action_text(
                    worker_success_report(parsed, fact_results, complete_results, intent_id, marker)
                )
            if not complete_results:
                return action_calls(
                    [
                        call(
                            "tools__intent_complete",
                            {
                                "intent_id": intent_id,
                                "summary": "tools.record_fact failed after a successful sandbox run: "
                                + error_result_text(fact_results[-1]),
                                "outcome": "failed",
                            },
                        )
                    ]
                )
            return action_text(
                "Worker report (recon): FAILED after the sandbox command succeeded; "
                "tools.record_fact returned an error: " + error_result_text(fact_results[-1])
            )

    # Sandbox command failed: do not fabricate evidence/facts. Complete the intent failed.
    if not complete_results:
        return action_calls(
            [
                call(
                    "tools__intent_complete",
                    {
                        "intent_id": intent_id,
                        "summary": "Sandbox verification failed: " + reason,
                        "outcome": "failed",
                    },
                )
            ]
        )
    return action_text(
        "Worker report (recon): FAILED - the sandbox smoke check did not succeed: "
        + reason
        + ". No fact or evidence was fabricated; intent completed with outcome failed."
    )


def worker_success_report(parsed, fact_results, complete_results, intent_id, marker):
    ev_ids = sandbox_evidence_ids(parsed)
    fact_ids = []
    for r in fact_results:
        if succeeded(r):
            p = parsed_dict(r)
            fid = p.get("fact_id")
            if not fid and isinstance(p.get("fact"), dict):
                fid = p["fact"].get("id")
            if isinstance(fid, str) and fid:
                fact_ids.append(fid)
    complete_note = "intent completed (outcome done)"
    if complete_results and complete_results[-1]["is_error"]:
        complete_note = "intent_complete reported: " + error_result_text(complete_results[-1])
    stdout = parsed.get("stdout") or ""
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    return (
        "Worker report (recon): the sandbox smoke check passed. tools.sandbox_exec ran "
        f"with network=none and exited 0; stdout contained {marker} plus "
        + " | ".join(lines[:12])
        + f". Evidence ids: {', '.join(ev_ids) if ev_ids else '(none)'}. "
        f"Fact ids: {', '.join(fact_ids) if fact_ids else '(none)'}. "
        f"Intent {intent_id}: {complete_note}."
    )


# ---------------------------------------------------------------------------
# Action selection + OpenAI-compatible response encoding
# ---------------------------------------------------------------------------


def choose_action(messages, marker):
    role = detect_role(messages)
    results = compute_tool_results(messages)
    turns = assistant_turns(messages)
    if turns >= MAX_TURNS:
        return {
            "text": (
                f"MOCK STOP: turn cap ({MAX_TURNS}) reached for role {role}; "
                "stopping to avoid an infinite mock loop."
            )
        }
    if role == "goals":
        return script_goals(messages, results, turns, marker)
    if role == "planner":
        return script_planner(messages, results, turns, marker)
    if role == "worker":
        return script_worker(messages, results, turns, marker)
    return {
        "text": (
            "mock model: unknown role (no goals agent / planner agent / worker agent "
            "marker found in the system or opening user message)"
        )
    }


def usage_chunk(turn, prompt_tokens=100, completion_tokens=20):
    return {
        "id": f"mock-{turn}",
        "object": "chat.completion.chunk",
        "choices": [],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def sse_text(turn, text):
    def ev(payload):
        return "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"

    body = []
    body.append(
        ev(
            {
                "id": f"mock-{turn}",
                "object": "chat.completion.chunk",
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": text},
                        "finish_reason": None,
                    }
                ],
            }
        )
    )
    body.append(
        ev(
            {
                "id": f"mock-{turn}",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
        )
    )
    body.append(ev(usage_chunk(turn)))
    body.append("data: [DONE]\n\n")
    return "".join(body)


def sse_tools(turn, calls):
    def ev(payload):
        return "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"

    body = []
    body.append(
        ev(
            {
                "id": f"mock-{turn}",
                "object": "chat.completion.chunk",
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": None},
                        "finish_reason": None,
                    }
                ],
            }
        )
    )
    for i, (name, args) in enumerate(calls):
        tc = {
            "index": i,
            "id": f"call_t{turn}_{i}",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
        }
        body.append(
            ev(
                {
                    "id": f"mock-{turn}",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"tool_calls": [tc]},
                            "finish_reason": None,
                        }
                    ],
                }
            )
        )
    body.append(
        ev(
            {
                "id": f"mock-{turn}",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
            }
        )
    )
    body.append(ev(usage_chunk(turn)))
    body.append("data: [DONE]\n\n")
    return "".join(body)


def json_completion(model, turn, action):
    text = action.get("text")
    calls = action.get("calls") or []
    message = {"role": "assistant", "content": text if not calls else None}
    if calls:
        message["tool_calls"] = [
            {
                "id": f"call_t{turn}_{i}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)},
            }
            for i, (name, args) in enumerate(calls)
        ]
    return {
        "id": f"mock-{turn}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model or "mock",
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": "tool_calls" if calls else "stop",
            }
        ],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


def action_summary(action):
    calls = action.get("calls")
    if calls:
        return "tool_calls: " + ", ".join(name for name, _ in calls)
    return "text: " + error_snippet(action.get("text", ""), 160)


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


class MockLlmState:
    def __init__(self, marker, log_file=None, quiet=False, delay_ms=0):
        self.marker = marker
        self.log_file = log_file
        self.quiet = quiet
        self.delay_ms = delay_ms
        self.lock = threading.Lock()
        self.requests = 0

    def record(self, entry):
        with self.lock:
            self.requests += 1
            if self.log_file:
                try:
                    with open(self.log_file, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                except OSError as exc:
                    sys.stderr.write(f"[mock_llm] could not write log file: {exc}\n")
                    sys.stderr.flush()

    def log(self, line, force=False):
        if self.quiet and not force:
            return
        sys.stderr.write("[mock_llm] " + line + "\n")
        sys.stderr.flush()


class MockLlmHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "loophole-mock-llm/1"

    def log_message(self, fmt, *args):  # silence the default per-request stderr log
        return

    @property
    def state(self):
        return self.server.state

    def _send_json(self, status, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_body(self, status, content_type, body, extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return None
        if length > 64 * 1024 * 1024:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        return raw

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/health", "/healthz"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "loophole-mock-llm",
                    "marker": self.state.marker,
                    "requests": self.state.requests,
                },
            )
            return
        if path in ("/v1/models", "/models"):
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [
                        {"id": "mock", "object": "model", "owned_by": "loophole-test"}
                    ],
                },
            )
            return
        self._send_json(404, {"error": {"message": f"no route for GET {path}"}})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if not (path.rstrip("/") == "/chat/completions" or path.endswith("/chat/completions")):
            self._send_json(404, {"error": {"message": f"no route for POST {path}"}})
            return
        try:
            raw = self._read_body()
            if raw is None:
                self._send_json(400, {"error": {"message": "empty request body"}})
                return
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(400, {"error": {"message": f"invalid JSON body: {exc}"}})
            return
        try:
            self._handle_completion(body)
        except Exception as exc:  # noqa: BLE001 - report any mock bug as a clear 500
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            self._send_json(
                500,
                {"error": {"message": f"mock_llm internal error: {exc}", "type": "mock_error"}},
            )

    def _handle_completion(self, body):
        state = self.state
        if state.delay_ms > 0:
            time.sleep(state.delay_ms / 1000.0)
        messages = body.get("messages")
        if not isinstance(messages, list):
            self._send_json(400, {"error": {"message": "messages must be an array"}})
            return
        model = body.get("model") or "mock"
        stream = bool(body.get("stream", False))
        tools = body.get("tools") if isinstance(body.get("tools"), list) else []
        tool_names = []
        for t in tools:
            if isinstance(t, dict):
                fn = t.get("function") if isinstance(t.get("function"), dict) else {}
                name = fn.get("name")
                if isinstance(name, str):
                    tool_names.append(name)
        role = detect_role(messages)
        turn = assistant_turns(messages)
        action = choose_action(messages, state.marker)
        summary = action_summary(action)
        # Compact log line: role, turn, message count, response.
        state.log(f"role={role} turn={turn} msgs={len(messages)} tools={len(tool_names)} -> {summary}")
        if state.log_file:
            state.record(
                {
                    "ts": time.time(),
                    "role": role,
                    "turn": turn,
                    "model": model,
                    "stream": stream,
                    "messages": messages,
                    "tools": tool_names,
                    "response": action,
                }
            )
        else:
            with state.lock:
                state.requests += 1

        if not stream:
            self._send_json(200, json_completion(model, turn, action))
            return
        calls = action.get("calls")
        if calls:
            sse = sse_tools(turn, calls)
        else:
            sse = sse_text(turn, action.get("text", ""))
        self._send_body(200, "text/event-stream; charset=utf-8", sse)


class MockLlmServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, state):
        self.state = state
        super().__init__(addr, MockLlmHandler)


def env_or(name, default):
    val = os.environ.get(name)
    return val if val not in (None, "") else default


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Standalone scripted OpenAI-compatible mock LLM for freenet-loophole tests.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--host",
        default=env_or("MOCK_LLM_HOST", "127.0.0.1"),
        help="listen address (default 127.0.0.1; use 0.0.0.0 in the NixOS test)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=int(env_or("MOCK_LLM_PORT", "8099")),
        help="listen port (default 8099)",
    )
    p.add_argument(
        "--marker",
        default=env_or("LOOPHOLE_SANDBOX_MARKER", MARKER),
        help=f"sandbox stdout marker (default {MARKER})",
    )
    p.add_argument(
        "--log-file",
        default=env_or("MOCK_LLM_LOG", ""),
        help="append one JSON request/response record per line to this file",
    )
    p.add_argument(
        "--delay-ms",
        type=int,
        default=int(env_or("MOCK_LLM_DELAY_MS", "0")),
        help="optional delay before answering each request (default 0)",
    )
    p.add_argument("--quiet", action="store_true", help="suppress per-request summary lines")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    marker = args.marker.strip()
    if not marker:
        sys.stderr.write("mock_llm: --marker must be non-empty\n")
        return 2
    if any(ch in marker for ch in ("\n", "\r", " ", "\t")):
        sys.stderr.write("mock_llm: --marker must not contain whitespace\n")
        return 2
    state = MockLlmState(
        marker=marker,
        log_file=args.log_file or None,
        quiet=bool(args.quiet),
        delay_ms=max(0, args.delay_ms),
    )
    server = MockLlmServer((args.host, args.port), state)
    host, port = server.server_address[0], server.server_address[1]
    state.log(
        f"listening on http://{host}:{port} (OpenAI base URL http://{host}:{port}/v1, "
        f"marker={marker}, log_file={state.log_file or 'none'})",
        force=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        state.log("shutting down", force=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
