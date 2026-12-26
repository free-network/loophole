#!/usr/bin/env python3
"""Calliope thread contract probes against the REAL calliope_thread.wasm.

Outputs: evidence/thread/*  + evidence/thread/results.json

Findings covered:
  FDA-C-01  300-post cap eviction via one unauthenticated Delta.
  FDA-C-03  validate_state accepts fake zero-signature tombstones (fresh install).
  FDA-C-07  fresh state with first seq = 2^32 freezes future appends.
  N-01      DISPROVEN: UpdateData::State does NOT replace and does NOT skip
            removal-signature verification; it merges exactly like Delta.
  N-03      DISPROVEN: seq=2^32 cannot be installed by an update on an existing
            thread (the delta seq ceiling = max+256 filters it).
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(__file__))
import probe_lib as L

E = 'thread'
REAL_PARAMS = open(L.PARAMS_REAL['thread'], 'rb').read()
REAL_STATE = open(L.STATE_REAL['thread_3rS9sW'], 'rb').read()
REAL_JSON = L.dec(REAL_STATE)
POSTS = REAL_JSON['posts']
PIDS = [L.post_id(p) for p in POSTS]
EMPTY = L.enc(L.TR([], []))

results = {}


def rec(name, **kw):
    results[name] = kw
    print(f'[{name}]', json.dumps(kw, default=str)[:400])


def write_state_evidence(relbase, label, raw, params):
    """Save output state + validate + summary evidence for a raw state."""
    out = {'label': label, 'contract': 'thread',
           'wasm_blake3': L.b3(open(L.WASM['thread'], 'rb').read()).hex(),
           'params_blake3': L.b3(params).hex(),
           'output_state_len': len(raw), 'output_state_blake3': L.b3(raw).hex(),
           'output_state_sha256': L.sha256(raw)}
    L.write_ev(f'{relbase}/{label}.state.cbor', raw)
    v, vraw = L.validate('thread', params, raw)
    out['validate_output'] = v
    out['validate_raw'] = vraw.hex()
    (s, sraw), _ = L.summarize('thread', params, raw)
    out['summarize_output'] = s
    if sraw is not None:
        L.write_ev(f'{relbase}/{label}.summary.cbor', sraw)
        out['summary_json'] = L.jbytes(L.dec(sraw))
        out['summary_cbor_len'] = len(sraw)
        out['summary_cbor_blake3'] = L.b3(sraw).hex()
    L.write_ev(f'{relbase}/{label}.json', out)
    if raw is not None:
        try:
            out['state_json'] = L.jbytes(L.dec(raw))
        except Exception:
            pass
    rec(label, result=out.get('result', 'standalone'), validate=v,
        state_b3=out['output_state_blake3'], state_len=len(raw),
        summary_blake3=out.get('summary_cbor_blake3'))
    return out


def run_update(label, params, base, obj, variant=1, evidence=True):
    cb = L.enc(obj)
    payload = struct.pack('<Q', 1) + struct.pack('<I', variant) + struct.pack('<Q', len(cb)) + cb
    (res, raw), rawres = L.update_raw('thread', params, base, payload)
    L.write_ev(f'{E}/{label}.update.cbor', cb)
    L.write_ev(f'{E}/{label}.update.bincode', payload)
    L.write_ev(f'{E}/{label}.base_state.cbor', base)
    out = {'label': label, 'contract': 'thread',
           'wasm_blake3': L.b3(open(L.WASM['thread'], 'rb').read()).hex(),
           'params_blake3': L.b3(params).hex(),
           'base_state_blake3': L.b3(base).hex(),
           'update_variant_index': variant,
           'update_variant_name': {0: 'State', 1: 'Delta', 2: 'StateAndDelta'}.get(variant, 'other'),
           'update_cbor_len': len(cb), 'update_cbor_blake3': L.b3(cb).hex(),
           'update_bincode_len': len(payload), 'update_bincode_blake3': L.b3(payload).hex(),
           'update_bincode_hex_head': payload[:32].hex(),
           'update_result': res}
    if raw is not None:
        out.update({'output_state_len': len(raw), 'output_state_blake3': L.b3(raw).hex(),
                    'output_state_sha256': L.sha256(raw)})
        L.write_ev(f'{E}/{label}.output.state.cbor', raw)
        out['output_state_json'] = L.jbytes(L.dec(raw))
        v, vraw = L.validate('thread', params, raw)
        out['validate_output'] = v
        L.write_ev(f'{E}/{label}.validate_raw.bin', vraw)
        (s, sraw), _ = L.summarize('thread', params, raw)
        out['summarize_output'] = s
        if sraw is not None:
            L.write_ev(f'{E}/{label}.summary.cbor', sraw)
            out['summary_json'] = L.jbytes(L.dec(sraw))
            out['summary_cbor_len'] = len(sraw)
            out['summary_cbor_blake3'] = L.b3(sraw).hex()
    L.write_ev(f'{E}/{label}.json', out)
    rec(label, variant=out['update_variant_name'], result=res,
        out_b3=out.get('output_state_blake3'), validate=out.get('validate_output'))
    return out, raw


# ======================================================================= N-01
# State-vs-Delta mapping, on a fresh own-key instance with 2 posts.
admin_pem = L.ensure_key('thread_admin')
admin_pub = L.pubkey(admin_pem)
own_params = L.thread_params(admin_pub, b'\x11' * 16, 'probe')
P1 = L.post(seq=1, body='post one', nonce=b'\x01' * 8, name='u')
P2 = L.post(seq=2, body='post two', nonce=b'\x02' * 8, name='u')
P3 = L.post(seq=3, body='post three', nonce=b'\x03' * 8, name='u')
P4 = L.post(seq=4, body='post four', nonce=b'\x04' * 8, name='u')
P5 = L.post(seq=5, body='post five', nonce=b'\x05' * 8, name='u')
ID1 = L.post_id(P1)
valid_rem = L.TRem(ID1, 1, 1700000000000, L.sign(L.thread_rm_msg(own_params, ID1, 1, 1700000000000), admin_pem))
bad_rem = L.TRem(ID1, 1, 1700000000000, b'\x00' * 64)
(_, base2), _ = L.update('thread', own_params, EMPTY, [(1, L.enc(L.TR([P1, P2], [])))])
L.write_ev(f'{E}/n01_base_2posts.state.cbor', base2)
rec('n01_base', base_posts=[p['body'] for p in L.dec(base2)['posts']],
    params_hex=own_params.hex(), instance_hint=None)

# variant 0 (State) with a payload containing only P3: real wasm MERGES (P1,P2,P3)
out, raw = run_update('n01_state_v0_p3_only', own_params, base2, L.TR([P3], []), variant=0)
rec('n01_state_v0_p3_only_check', posts=[p['body'] for p in L.dec(raw)['posts']])
# variant 1 (Delta) same payload
out, raw = run_update('n01_delta_v1_p3_only', own_params, base2, L.TR([P3], []), variant=1)
rec('n01_delta_v1_p3_only_check', posts=[p['body'] for p in L.dec(raw)['posts']])
# variant 0 (State) with zero-sig removal of P1: real wasm DROPS it (P1 stays)
out, raw = run_update('n01_state_v0_zero_sig_removal', own_params, base2, L.TR([], [bad_rem]), variant=0)
rec('n01_state_v0_zero_sig_removal_check', posts=[p['body'] for p in L.dec(raw)['posts']],
    removals=len(L.dec(raw)['removals']))
# variant 1 (Delta) with zero-sig removal: dropped
out, raw = run_update('n01_delta_v1_zero_sig_removal', own_params, base2, L.TR([], [bad_rem]), variant=1)
rec('n01_delta_v1_zero_sig_removal_check', posts=[p['body'] for p in L.dec(raw)['posts']],
    removals=len(L.dec(raw)['removals']))
# variant 0 (State) with valid signed removal of P1: applied (P1 deleted, tombstone stored)
out, raw = run_update('n01_state_v0_valid_removal', own_params, base2, L.TR([], [valid_rem]), variant=0)
rec('n01_state_v0_valid_removal_check', posts=[p['body'] for p in L.dec(raw)['posts']],
    removals=len(L.dec(raw)['removals']))
# variant 1 (Delta) with valid signed removal of P1: applied identically
out, raw = run_update('n01_delta_v1_valid_removal', own_params, base2, L.TR([], [valid_rem]), variant=1)
rec('n01_delta_v1_valid_removal_check', posts=[p['body'] for p in L.dec(raw)['posts']],
    removals=len(L.dec(raw)['removals']))
# variant 0 (State) with empty posts: existing posts remain (no replacement)
out, raw = run_update('n01_state_v0_empty_posts', own_params, base2, L.TR([], []), variant=0)
rec('n01_state_v0_empty_posts_check', posts=[p['body'] for p in L.dec(raw)['posts']],
    unchanged=(raw == base2))
# variant 2 StateAndDelta: state part merges; delta part observed ignored
cb_state = L.enc(L.TR([P4], []))
cb_delta = L.enc(L.TR([P5], []))
payload2 = struct.pack('<Q', 1) + struct.pack('<I', 2) + struct.pack('<Q', len(cb_state)) + cb_state + \
           struct.pack('<Q', len(cb_delta)) + cb_delta
(res2, raw2), _ = L.update_raw('thread', own_params, base2, payload2)
L.write_ev(f'{E}/n01_stateanddelta_v2.bincode', payload2)
rec('n01_stateanddelta_v2', result=res2, posts=[p['body'] for p in L.dec(raw2)['posts']],
    note='state part merged; delta part not applied by this build (P5 absent)')
# related variants 3/4/5 with related_to (32 raw bytes): Err(InvalidUpdate), not usable
rel = b'\xab' * 32


def rel_payload(v, fields):
    return struct.pack('<Q', 1) + struct.pack('<I', v) + rel + fields


cases = {
    'related_state_v3': rel_payload(3, struct.pack('<Q', len(cb_state)) + cb_state),
    'related_delta_v4': rel_payload(4, struct.pack('<Q', len(cb_delta)) + cb_delta),
    'related_stateanddelta_v5': rel_payload(5, struct.pack('<Q', len(cb_state)) + cb_state + struct.pack('<Q', len(cb_delta)) + cb_delta),
}
for k, p in cases.items():
    (r, b), _ = L.update_raw('thread', own_params, base2, p)
    L.write_ev(f'{E}/n01_{k}.bincode', p)
    rec('n01_' + k, result=r)
with open(f'{L.EVID}/{E}/n01_results.json', 'w') as f:
    json.dump({k: v for k, v in results.items() if k.startswith('n01')}, f, indent=2)

# ======================================================================= FDA-C-01
# One unauthenticated Delta with 300 posts at seq = max+256 evicts all 15 real posts.
base_thread = L.dec(REAL_STATE)
maxseq = max(p['seq'] for p in base_thread['posts'])
ceiling = min(maxseq + 256, 2 ** 32)
att = [L.post(seq=ceiling, body=f'spam {i}', nonce=i.to_bytes(8, 'big'), name='att',
              created_ms=1700000000000 + i) for i in range(300)]
delta = L.TR(posts=att, removals=[])
out, raw = run_update('fda_c01_flood_300posts', REAL_PARAMS, REAL_STATE, delta, variant=1)
raw = open(f'{L.EVID}/{E}/fda_c01_flood_300posts.output.state.cbor', 'rb').read()
st = L.dec(raw)
base_ids = {L.post_id(p) for p in base_thread['posts']}
out_ids = {L.post_id(p) for p in st['posts']}
rec('fda_c01_flood_300posts_check',
    base_posts=len(base_thread['posts']), base_maxseq=maxseq, delta_seq=ceiling,
    delta_cbor_len=len(L.enc(delta)), out_posts=len(st['posts']),
    real_posts_remaining=len(base_ids & out_ids), all_attacker=(out_ids == {L.post_id(p) for p in att}),
    out_state_blake3=L.b3(raw).hex(), validate=L.validate('thread', REAL_PARAMS, raw)[0])
# legit append at seq=271 succeeds but a second flood at 527 erases it
legit = L.post(seq=271, body='legit reply', nonce=b'\x99' * 8, name='user', created_ms=1700000001000)
out_l, raw_l = run_update('fda_c01_legit_append_seq271', REAL_PARAMS, raw, L.TR(posts=[legit], removals=[]), variant=1)
raw_l = open(f'{L.EVID}/{E}/fda_c01_legit_append_seq271.output.state.cbor', 'rb').read()
rec('fda_c01_legit_append_check', legit_present=(L.post_id(legit) in {L.post_id(p) for p in L.dec(raw_l)['posts']}),
    posts=len(L.dec(raw_l)['posts']))
att2 = [L.post(seq=527, body=f'spam2 {i}', nonce=(1000 + i).to_bytes(8, 'big'), name='att',
               created_ms=1700000002000 + i) for i in range(300)]
out_f2, raw_f2 = run_update('fda_c01_second_flood_527', REAL_PARAMS, raw_l, L.TR(posts=att2, removals=[]), variant=1)
raw_f2 = open(f'{L.EVID}/{E}/fda_c01_second_flood_527.output.state.cbor', 'rb').read()
rec('fda_c01_second_flood_check', legit_present=(L.post_id(legit) in {L.post_id(p) for p in L.dec(raw_f2)['posts']}),
    posts=len(L.dec(raw_f2)['posts']))

# FDA-C-01 extension A: over-ceiling posts still evict. The 300-post truncation
# runs BEFORE the seq-ceiling filter: 300 posts at seq=2^32 (all > ceiling
# max+256) push out all 15 real posts and are then themselves filtered out,
# leaving a completely empty thread in one unauthenticated Delta.
over_posts = [L.post(seq=2 ** 32, body=f'over {i}', nonce=i.to_bytes(8, 'big'), name='att',
                     created_ms=1700000000000 + i) for i in range(300)]
out_ov, raw_ov = run_update('fda_c01_over_ceiling_wipe_300at2pow32', REAL_PARAMS, REAL_STATE,
                            L.TR(posts=over_posts, removals=[]), variant=1)
raw_ov = open(f'{L.EVID}/{E}/fda_c01_over_ceiling_wipe_300at2pow32.output.state.cbor', 'rb').read()
st_ov = L.dec(raw_ov)
rec('fda_c01_over_ceiling_wipe_check', posts=len(st_ov['posts']), removals=len(st_ov['removals']),
    state_len=len(raw_ov), state_blake3=L.b3(raw_ov).hex(),
    validate=L.validate('thread', REAL_PARAMS, raw_ov)[0],
    note='300 over-ceiling posts evict all 15 posts, then are filtered -> empty valid state')
# 299 over-ceiling posts => truncates 14 oldest, filters 299, leaves 1 post (seq 14)
over299 = [L.post(seq=5000, body=f'o {i}', nonce=i.to_bytes(8, 'big'), name='att',
                  created_ms=1700000000000 + i) for i in range(299)]
out_o2, raw_o2 = run_update('fda_c01_over_ceiling_299at5000', REAL_PARAMS, REAL_STATE,
                            L.TR(posts=over299, removals=[]), variant=1)
raw_o2 = open(f'{L.EVID}/{E}/fda_c01_over_ceiling_299at5000.output.state.cbor', 'rb').read()
st_o2 = L.dec(raw_o2)
rec('fda_c01_over_ceiling_299_check', posts=len(st_o2['posts']),
    seqs=[p['seq'] for p in st_o2['posts']], state_blake3=L.b3(raw_o2).hex(),
    note='truncation-before-filter proof: 14 real posts evicted, 299 filtered, 1 real post kept')
# FDA-C-01 extension B: the same post-cap trim drops removal tombstones whose seq
# is below the minimum retained post seq (retention horizon).
Q = [L.post(seq=i, body=f'q{i}', nonce=bytes([i]) * 8, name='u') for i in (2, 3, 4)]
def qrem(i, seq):
    return L.TRem(bytes([0xee]) * 15 + bytes([i]), seq, 1700000000000, b'\x00' * 64)
horizon_base = L.enc(L.TR(posts=Q, removals=[qrem(1, 1), qrem(2, 100), qrem(3, 259), qrem(4, 260)]))
rec('fda_c01_trim_base_validate', validate=L.validate('thread', REAL_PARAMS, horizon_base)[0])
L.write_ev(f'{E}/fda_c01_trim_removals_horizon.base_state.cbor', horizon_base)
# 298 posts at seq 260 (within ceiling): base 3 posts + 298 = 301 -> drop 1 oldest
# post (seq 2); retained min post seq = 3 -> removals with seq < 3 (1, 2) dropped.
att298 = [L.post(seq=260, body=f'spam {i}', nonce=i.to_bytes(8, 'big'), name='att',
                 created_ms=1700000000000 + i) for i in range(298)]
out_tr, raw_tr = run_update('fda_c01_trim_removals_horizon', REAL_PARAMS, horizon_base,
                            L.TR(posts=att298, removals=[]), variant=1)
raw_tr = open(f'{L.EVID}/{E}/fda_c01_trim_removals_horizon.output.state.cbor', 'rb').read()
st_tr = L.dec(raw_tr)
rec('fda_c01_trim_removals_horizon_check', posts=len(st_tr['posts']),
    min_post_seq=min(p['seq'] for p in st_tr['posts']),
    retained_removal_seqs=[r['seq'] for r in st_tr['removals']],
    note='removals with seq < min retained post seq (3) dropped; seq 100/259/260 kept')

# ======================================================================= FDA-C-03
# validate_state accepts a full state with zero-signature removals (fresh install).
rem_list = [L.TRem(PIDS[i], POSTS[i]['seq'], 1700000000000, b'\x00' * 64) for i in range(len(POSTS))]
fake_state = L.TR(posts=[], removals=rem_list)
fake_raw = L.enc(fake_state)
L.write_ev(f'{E}/fda_c03_fake_tombstones_fresh.state.cbor', fake_raw)
v, vraw = L.validate('thread', REAL_PARAMS, fake_raw)
L.write_ev(f'{E}/fda_c03_fake_tombstones_fresh.validate.bin', vraw)
rec('fda_c03_validate_fake_tombstones', validate=v, removals=len(rem_list),
    all_zero_sigs=all(bytes(r['sig']) == b'\x00' * 64 for r in rem_list),
    state_len=len(fake_raw), state_blake3=L.b3(fake_raw).hex())
# one fake tombstone (targets a real post id) also validates
one_fake = L.enc(L.TR(posts=[], removals=[L.TRem(PIDS[0], 1, 1700000000000, b'\x00' * 64)]))
v2, _ = L.validate('thread', REAL_PARAMS, one_fake)
rec('fda_c03_validate_one_fake_tombstone', validate=v2)
# control: the same tombstone through Delta is dropped -> state unchanged
out_ctl, raw_ctl = run_update('fda_c03_control_delta_zero_sig', REAL_PARAMS, REAL_STATE,
                              L.TR(posts=[], removals=[L.TRem(PIDS[0], 1, 1700000000000, b'\x00' * 64)]), variant=1)
rec('fda_c03_control_delta_zero_sig_check', unchanged=(raw_ctl == REAL_STATE))

# ======================================================================= FDA-C-07
# Fresh state installed with a first post at seq = 2^32; future appends (seq 2^32+1) are filtered.
freeze_post = L.post(seq=2 ** 32, body='seq ceiling freeze', nonce=b'\x33' * 8, name='attacker',
                     created_ms=1700000003000)
freeze_state = L.TR(posts=[freeze_post], removals=[])
freeze_raw = L.enc(freeze_state)
L.write_ev(f'{E}/fda_c07_fake_fresh_seq2pow32.state.cbor', freeze_raw)
v3, vraw3 = L.validate('thread', REAL_PARAMS, freeze_raw)
L.write_ev(f'{E}/fda_c07_fake_fresh_seq2pow32.validate.bin', vraw3)
rec('fda_c07_validate_fresh_seq_2pow32', validate=v3, state_len=len(freeze_raw),
    state_blake3=L.b3(freeze_raw).hex())
# also seq first=5000 valid (gap rule has no first-seq bound)
v4, _ = L.validate('thread', REAL_PARAMS, L.enc(L.TR(posts=[L.post(seq=5000, body='jump', nonce=b'\x77' * 8)], removals=[])))
rec('fda_c07_validate_fresh_first_seq_5000', validate=v4)
# validate rejects seq 2^32+1
v5, _ = L.validate('thread', REAL_PARAMS, L.enc(L.TR(posts=[L.post(seq=2 ** 32 + 1, body='over', nonce=b'\x66' * 8)], removals=[])))
rec('fda_c07_validate_fresh_seq_2pow32_plus1', validate=v5)
# From the installed freeze state, a client append at seq 2^32+1 is filtered by ceiling=2^32
append1 = L.post(seq=2 ** 32 + 1, body='legit user reply', nonce=b'\x44' * 8, name='user', created_ms=1700000004000)
out_a1, raw_a1 = run_update('fda_c07_delta_append_2pow32_plus1', REAL_PARAMS, freeze_raw,
                            L.TR(posts=[append1], removals=[]), variant=1)
rec('fda_c07_delta_append_check', unchanged=(raw_a1 == freeze_raw),
    posts=[p['body'] for p in L.dec(raw_a1)['posts']])
# same seq 2^32 with different content is still accepted (seq <= ceiling)
append_same = L.post(seq=2 ** 32, body='same seq different post', nonce=b'\x55' * 8, name='user', created_ms=1700000005000)
out_as, raw_as = run_update('fda_c07_delta_append_same_seq', REAL_PARAMS, freeze_raw,
                            L.TR(posts=[append_same], removals=[]), variant=1)
rec('fda_c07_delta_append_same_seq_check', posts=len(L.dec(raw_as)['posts']),
    unchanged=(raw_as == freeze_raw))
# N-03: cannot install seq=2^32 through update on the existing real thread (ceiling=max+256)
out_n3, raw_n3 = run_update('n03_state_seq_2pow32_on_real_rejected', REAL_PARAMS, REAL_STATE,
                            L.TR(posts=[freeze_post], removals=[]), variant=0)
rec('n03_state_seq_2pow32_on_real_check', unchanged=(raw_n3 == REAL_STATE))

# ======================================================================= baseline
v, _ = L.validate('thread', REAL_PARAMS, REAL_STATE)
(s, sraw), _ = L.summarize('thread', REAL_PARAMS, REAL_STATE)
L.write_ev(f'{E}/baseline_real_summary.cbor', sraw or b'')
rec('baseline_real_state_validate', validate=v, posts=len(POSTS), removals=len(REAL_JSON['removals']),
    state_bytes=len(REAL_STATE), state_blake3=L.b3(REAL_STATE).hex(),
    summary_bytes=len(sraw or b''), summary_blake3=L.b3(sraw or b'').hex())

with open(f'{L.EVID}/{E}/results.json', 'w') as f:
    json.dump(results, f, indent=2)
print('wrote evidence/thread/results.json')
