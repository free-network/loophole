---
name: evidence-and-findings
description: "Invoke this skill when recording, linking, reviewing or correcting evidence and findings for a freenet-loophole run: capturing before/after states, request/response pairs and controls, then confirming, marking false_positive, or importing findings with full provenance."
category: workflow
tags: [evidence, findings, provenance, verification, false-positive, confidence]
vector_ids: []
version: "1.0.0"
updated_at: 2026-12-26
---

# Evidence and Findings

A freenet-loophole result is only as good as the bytes behind it. This skill defines how to capture evidence,
how a finding is constructed, and the review gates that separate a proven exploit from a false positive.

## When to use

- A vector run or manual probe produced an observation and you need to attach proof.
- You are reviewing existing findings before generating a report.
- A vector's premise was disproven (for example the thread State-replacement lead) and the record must
  be corrected rather than repeated.

## Evidence model

`Evidence = {id, run_id?, intent_id?, finding_id?, kind, label, content_type, sha256, size, path, metadata}`
with `kind` in `request | response | state_before | state_after | wasm | log | note | artifact`. Bytes are
content-addressed under `<data>/evidence/`, so identical captures deduplicate. API:

```bash
BASE=http://127.0.0.1:8787
curl -s "$BASE/api/evidence" | jq '.[] | {id,kind,label,sha256,size}'
curl -s "$BASE/api/evidence/$EID" | jq
curl -s "$BASE/api/evidence/$EID/raw" -o /tmp/capture.bin
```

Use **roles** from the architecture when labelling: `baseline` (state before the attack, per node),
`attack` (crafted bytes + wire request), `result` (state/response after), `counterevidence` (negative
control or disproven expectation), `environment` (binary version, testnet, node ids, seed), `log` (node
log excerpt). A useful bundle for any vector is: before state hash per node → crafted input (params,
state/delta bytes, node index, request kind) → exact node response → after state hash per node → summary
→ control result.

## Finding model and workflow

`Finding = {id, vector_id?, code, run_id?, instance_id?, title, severity, class, confidence, status, target,
summary, root_cause, exploit_steps[], evidence_ids[], remediation, details, tags, source}`.
`status` is `open | confirmed | fixed | false_positive`; `confidence` is `high | medium | low`.

```bash
# list and inspect
curl -s "$BASE/api/findings?run_id=$RUN" | jq '.[] | {id,code,title,severity,confidence,status,evidence_ids}'
curl -s "$BASE/api/findings/$FID" | jq '{finding: ., evidence: [.evidence[]|{id,kind,label,sha256}]}'

# confirm only after the evidence gate below; otherwise record the negative result
curl -s -X PATCH "$BASE/api/findings/$FID" -H 'content-type: application/json' \
  -d '{"status":"confirmed"}'
curl -s -X PATCH "$BASE/api/findings/$FID" -H 'content-type: application/json' \
  -d '{"status":"false_positive","summary":"Re-probe shows State merges like Delta; original lead not reproducible."}'

# manual import of an externally proven finding (keep the raw captures as evidence)
curl -s -X POST "$BASE/api/findings" -H 'content-type: application/json' \
  -d '{"vector_id":"calliope.thread-cap-eviction","code":"FDA-C-01","title":"...","severity":"critical",
       "class":"authorization","confidence":"high","status":"open","target":"...",
       "summary":"...","root_cause":"...","exploit_steps":["..."],"remediation":"...","source":"manual"}'
```

`POST /api/findings` gets an id if omitted. Never hand-edit a finding to `confirmed` without rerunning the
reproducer or re-checking the cited evidence.

## Confirmation gate

Mark `confirmed` only when all of the following hold:

1. **Real artifact, real acceptance**: the deployed WASM (or `freenet-loophole` lab instance of it) accepted
   the crafted input, or a real node stored it. A local model, a reconstruction, or a rejected update is
   not a proof.
2. **Before and after**: state hashes for the affected node(s) before and after, plus the response that
   shows success (`PutResponse`/`UpdateResponse`) or the exact error when the claim is about rejection.
3. **Input provenance**: params hex, state/delta hex or audit JSON path, node index, request kind
   (`State` vs `Delta`), and the evidence id for the raw bytes.
4. **Coverage of the claim**: e.g. for divergence, at least two nodes or two delivery orders; for
   first-PUT, a node that did not already host the contract; for "unauthenticated", a fresh unrelated key
   or no signature at all.
5. **A control**: a rejection or no-op on the safe path (v3 vs legacy, signed vs forged, valid blob vs
   tampered blob). Controls are evidence too (`counterevidence`).
6. **Consistency check**: the summary text and root cause match the bytes; do not copy a stale vector
   description over what the probe actually showed.

## When the premise is disproven

Some catalog entries are negative controls by design (thread State merge parity, board pin join, feed
legacy profile, blob/web controls). If a probe contradicts a vector's claim, record it as
`false_positive` or as evidence on the control vector, state what was believed vs observed, and link the
disproof bytes. Do not delete the trail; reports must not repeat a disproven lead as an exploit. Check the
current `src/vectors.rs` descriptions and the matching `research/*/FINDINGS.md` before writing.

## Evidence checklist per finding

- [ ] Vector id/code and target instance (artifact id, params hex, instance id, code hash).
- [ ] Environment: freenet binary/version, testnet id, node count/ws URLs, data dir.
- [ ] `state_before` hashes for every node cited; `attack` bytes and wire request.
- [ ] Node responses (`PutResponse`/`UpdateResponse`/error) and `state_after` hashes on every cited node.
- [ ] Summary(s) where the vector relies on summary/delta behavior.
- [ ] Counterevidence/control capture.
- [ ] Repro command or script path + exact case name.
- [ ] Every `evidence_ids` entry resolves via `GET /api/evidence/:id`; matching `sha256` in the finding.

## Pitfalls

- **Transport failure ≠ exploit.** A timeout, refused WS, or `failed` testnet says nothing about the
  contract; retry on a healthy network.
- **Wrong instance/params.** Comparing a lab instance against production state, or reusing an artifact's
  params with a different `state_hex`, invalidates the comparison. Capture `params_hex` and instance id.
- **Comparing hashes across differing encoding.** The same logical board/thread state can serialize
  differently if you hand-edit CBOR; use the contract output or canonical encoding.
- **Stale catalog prose.** Several earlier claims (thread `State` replacement, board pin replay, profile
  enc_pub) are disproven; the vector text may lag the evidence. Trust the bytes and the FINDINGS files.
- **Deduplicated evidence.** Content addressing means two captures with identical bytes share one id;
  that is expected, not a lost recording.
- **Zero-evidence findings.** A finding with an empty `evidence_ids` cannot be confirmed; attach captures
  or leave it `open`.

## Related

`exploit-report-authoring`, `freenet-vector-catalog`, `freenet-testnet-harness`, and every per-vector
skill's "Evidence checklist" section.
