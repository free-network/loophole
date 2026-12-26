#!/usr/bin/env python3
"""Calliope board contract probes against the REAL calliope_board.wasm.

Outputs: evidence/board/* + evidence/board/results.json

Findings covered:
  FDA-C-02  unauthenticated 150-thread bump=2^40 flood: wipes all real threads,
            blocks future legit threads, and (cap trim) drops all removals older
            than the retained-thread horizon and pins on evicted threads.
  FDA-C-03  validate_state accepts zero-signature removals and pins (fresh
            install), while update_state State/Delta verify them.
  FDA-C-04  equal-bump thread metadata merge is non-commutative and invisible to
            summaries: permanent split-brain, not healed by full-state merge.
  FDA-C-06  unauthenticated thread metadata hijack at bump=2^40 (title/preview/
            thumb/created_ms + replies::u32::MAX) is permanent.
  N-02      DISPROVEN: pin replay. Pin merge is a commutative max-join on
            (at_ms, pinned); an older signed pin never overwrites a newer one.
  N-04      DISPROVEN: State replacement on the board (board State merges and
            verifies removal signatures like Delta).
"""
import itertools
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(__file__))
import probe_lib as L

E = 'board'
P = open(L.PARAMS_REAL['board_general'], 'rb').read()
S = open(L.STATE_REAL['board_general'], 'rb').read()
SB = L.dec(S)
EMPTY = L.enc(L.BS())

results = {}


def rec(name, **kw):
    results[name] = kw
    print(f'[{name}]', json.dumps(kw, default=str)[:420])


def save_state(label, raw, params, extra=None):
    out = {'label': label, 'contract': 'board',
           'wasm_blake3': L.b3(open(L.WASM['board'], 'rb').read()).hex(),
           'params_blake3': L.b3(params).hex(),
           'output_state_len': len(raw), 'output_state_blake3': L.b3(raw).hex(),
           'output_state_sha256': L.sha256(raw)}
    L.write_ev(f'{E}/{label}.state.cbor', raw)
    v, vraw = L.validate('board', params, raw)
    out['validate_output'] = v
    L.write_ev(f'{E}/{label}.validate.bin', vraw)
    (s, sraw), _ = L.summarize('board', params, raw)
    out['summarize_output'] = s
    if sraw is not None:
        L.write_ev(f'{E}/{label}.summary.cbor', sraw)
        out['summary_json'] = L.jbytes(L.dec(sraw))
        out['summary_cbor_len'] = len(sraw)
        out['summary_cbor_blake3'] = L.b3(sraw).hex()
    if extra:
        out.update(extra)
    L.write_ev(f'{E}/{label}.json', out)
    return out


def upd(label, params, base, obj, variant=1, save=True):
    cb = L.enc(obj)
    payload = struct.pack('<Q', 1) + struct.pack('<I', variant) + struct.pack('<Q', len(cb)) + cb
    (res, raw), _ = L.update_raw('board', params, base, payload)
    if save:
        L.write_ev(f'{E}/{label}.update.cbor', cb)
        L.write_ev(f'{E}/{label}.update.bincode', payload)
        L.write_ev(f'{E}/{label}.base_state.cbor', base)
    return res, raw, payload, cb


# ======================================================================= baseline
v, _ = L.validate('board', P, S)
(s, sraw), _ = L.summarize('board', P, S)
rec('baseline_real_board', validate=v, threads=len(SB['threads']), removals=len(SB['removals']),
    pins=len(SB['pins']), state_bytes=len(S), state_blake3=L.b3(S).hex(),
    summary_bytes=len(sraw), summary_blake3=L.b3(sraw).hex())

# ======================================================================= FDA-C-06
# Unauthenticated metadata hijack of an existing thread at bump=2^40 (max).
t0 = SB['threads'][0]
TID = bytes(t0['thread'])
B0 = t0['bump']
rec('fda_c06_target', thread=TID.hex(), base_bump=B0, base_title=t0['title'],
    base_nonce=bytes(t0['nonce']).hex(), base_replies=t0['replies'])
hij = L.T(TID, nonce=b'\xaa' * 16, bump=2 ** 40, replies=2 ** 32 - 1, created=2 ** 64 - 1,
          title='HIJACKED', preview='pwned-by-anyone', thumb=b'\xbb' * 32)
res_h, raw_h, p_h, cb_h = upd('fda_c06_metadata_hijack', P, S, L.BS(threads=[hij]))
st_h = L.dec(raw_h)
ent = [x for x in st_h['threads'] if bytes(x['thread']) == TID][0]
save_state('fda_c06_metadata_hijack', raw_h, P)
rec('fda_c06_metadata_hijack_check', result=res_h, threads=len(st_h['threads']),
    entry_bump=ent['bump'], title=ent['title'], preview=ent['preview'],
    replies=ent['replies'], created_ms=ent['created_ms'],
    thumb=bytes(ent['thumb']).hex(), nonce=bytes(ent['nonce']).hex(),
    nonce_kept=(bytes(ent['nonce']) == bytes(t0['nonce'])),
    state_blake3=L.b3(raw_h).hex(), validate=L.validate('board', P, raw_h)[0])
# attempt to restore metadata at the same bump: title/preview unchanged, replies max stays
restore = L.T(TID, bump=2 ** 40, replies=0, created=123, title='RESTORED', preview='')
res_r, raw_r, _, _ = upd('fda_c06_restore_attempt_same_bump', P, raw_h, L.BS(threads=[restore]))
ent_r = [x for x in L.dec(raw_r)['threads'] if bytes(x['thread']) == TID][0]
save_state('fda_c06_restore_attempt_same_bump', raw_r, P)
rec('fda_c06_restore_attempt_check', result=res_r, title=ent_r['title'], replies=ent_r['replies'],
    bump=ent_r['bump'], unchanged=(raw_r == raw_h))
# attempt with bump 2^40+1: filtered by entry_ok (bump above ceiling), silently dropped
over = L.T(TID, bump=2 ** 40 + 1, title='RESTORED2', preview='')
res_o, raw_o, _, _ = upd('fda_c06_bump_above_ceiling_attempt', P, raw_r, L.BS(threads=[over]))
save_state('fda_c06_bump_above_ceiling_attempt', raw_o, P)
ent_o = [x for x in L.dec(raw_o)['threads'] if bytes(x['thread']) == TID][0]
rec('fda_c06_bump_above_ceiling_check', result=res_o, title=ent_o['title'],
    unchanged=(raw_o == raw_r), note='bump>2^40 entry filtered by entry_ok, no error')
# replies freeze without bumping: same bump, replies=u32::MAX -> maxed, title kept
rep = L.T(TID, bump=B0, replies=2 ** 32 - 1, title='ignored-title', preview='ignored')
# use a fresh base thread with low replies for clarity: target t0 in original state
t_base_rep = [x for x in SB['threads'] if bytes(x['thread']) == TID][0]
rep_entry = L.T(TID, bump=t_base_rep['bump'], replies=2 ** 32 - 1, title='ignored-title', preview='ignored')
res_rp, raw_rp, _, _ = upd('fda_c06_replies_max_equal_bump', P, S, L.BS(threads=[rep_entry]))
ent_rp = [x for x in L.dec(raw_rp)['threads'] if bytes(x['thread']) == TID][0]
save_state('fda_c06_replies_max_equal_bump', raw_rp, P)
rec('fda_c06_replies_max_equal_bump_check', result=res_rp, replies=ent_rp['replies'],
    title=ent_rp['title'], bump=ent_rp['bump'],
    note='replies max-joined even at equal bump; title/preview ignored')

# ======================================================================= FDA-C-02
# 150-thread flood at bump=2^40 with the top 150 thread ids: wipes the real board
# and blocks every future legitimate thread (any lower bump or lower id is dropped
# by the keep-last-150 truncation).
att = []
for i in range(150):
    tid = b'\xff' * 31 + bytes([255 - i])
    att.append(L.T(tid, nonce=bytes([i % 256]) * 16, bump=2 ** 40, replies=0,
                   created=1700000000000 + i, title='attacker', preview=''))
flood = L.BS(threads=att, removals=[], pins=[])
res_f, raw_f, p_f, cb_f = upd('fda_c02_flood_150_threads', P, S, flood)
st_f = L.dec(raw_f)
real_ids = {bytes(t['thread']) for t in SB['threads']}
out_ids = {bytes(t['thread']) for t in st_f['threads']}
save_state('fda_c02_flood_150_threads', raw_f, P, extra={
    'flood_delta_len': len(cb_f), 'flood_delta_blake3': L.b3(cb_f).hex(),
    'real_threads_remaining': len(real_ids & out_ids), 'out_threads': len(st_f['threads']),
    'out_removals': len(st_f['removals']), 'out_pins': len(st_f['pins'])})
rec('fda_c02_flood_check', result=res_f, delta_bytes=len(cb_f), delta_blake3=L.b3(cb_f).hex(),
    base_threads=len(SB['threads']), base_removals=len(SB['removals']), base_pins=len(SB['pins']),
    out_threads=len(st_f['threads']), real_threads_remaining=len(real_ids & out_ids),
    out_removals=len(st_f['removals']), out_pins=len(st_f['pins']),
    state_blake3=L.b3(raw_f).hex(), validate=L.validate('board', P, raw_f)[0])
# future legit threads are silently dropped: bump=2^40 with a normal id, and a low bump
legit_hi = L.T(b'\x12' * 32, nonce=b'\x34' * 16, bump=2 ** 40, replies=0, created=1700000000000,
               title='legit new thread', preview='')
res_l1, raw_l1, _, _ = upd('fda_c02_legit_after_flood_bump2pow40', P, raw_f, L.BS(threads=[legit_hi]))
legit_lo = L.T(b'\x13' * 32, nonce=b'\x35' * 16, bump=10 ** 6, title='legit low bump', preview='')
res_l2, raw_l2, _, _ = upd('fda_c02_legit_after_flood_lowbump', P, raw_f, L.BS(threads=[legit_lo]))
rec('fda_c02_legit_after_flood_check', result_hi=res_l1, hi_present=(b'\x12' * 32 in {bytes(t['thread']) for t in L.dec(raw_l1)['threads']}),
    hi_unchanged=(raw_l1 == raw_f), result_lo=res_l2,
    lo_present=(b'\x13' * 32 in {bytes(t['thread']) for t in L.dec(raw_l2)['threads']}),
    lo_unchanged=(raw_l2 == raw_f), note='both updates Ok with state unchanged: silently dropped by cap')
# retention-horizon trim of removals (synthetic, clean demonstration):
# state with 150 threads bumps 1000..1149; removal bump 999 dropped, removal bump 1000 kept.
def mt(i, bump):
    return L.T(bytes([i]) * 32, nonce=bytes([i]) * 16, bump=bump, title=f't{i}', preview='')
for rb, tag in [(999, 'below_horizon'), (1000, 'at_horizon')]:
    base = L.BS(threads=[mt(i + 1, 1000 + i) for i in range(150)],
                removals=[L.R(b'\xee' * 32, bump=rb, at=1)], pins=[])
    res_t, raw_t, _, _ = upd(f'fda_c02_trim_removal_{tag}', P, L.enc(base), L.BS(threads=[]))
    save_state(f'fda_c02_trim_removal_{tag}', raw_t, P)
    rec(f'fda_c02_trim_removal_{tag}', result=res_t,
        rem_bumps=[r['bump'] for r in L.dec(raw_t)['removals']], threads=len(L.dec(raw_t)['threads']))
# pins: pin on an evicted thread is dropped; pin on an absent thread is kept
base_pin_present = L.BS(threads=[mt(i + 1, 1000 + i) for i in range(150)],
                        removals=[], pins=[L.P(bytes([1]) * 32, pinned=True, at=10)])
res_pp, raw_pp, _, _ = upd('fda_c02_trim_pin_evicted_thread', P, L.enc(base_pin_present),
                           L.BS(threads=[L.T(b'\xff' * 32, bump=2 ** 40, title='att')]))
save_state('fda_c02_trim_pin_evicted_thread', raw_pp, P)
rec('fda_c02_trim_pin_evicted_thread', result=res_pp,
    pins=[(bytes(x['thread']).hex()[:8]) for x in L.dec(raw_pp)['pins']],
    note='pin whose target thread is evicted by trim is dropped')
base_pin_absent = L.BS(threads=[mt(i + 1, 1000 + i) for i in range(150)],
                       removals=[], pins=[L.P(b'\x77' * 32, pinned=True, at=10)])
res_pa, raw_pa, _, _ = upd('fda_c02_trim_pin_absent_thread', P, L.enc(base_pin_absent),
                           L.BS(threads=[L.T(b'\xff' * 32, bump=2 ** 40, title='att')]))
rec('fda_c02_trim_pin_absent_thread', result=res_pa,
    pins=[(bytes(x['thread']).hex()[:8]) for x in L.dec(raw_pa)['pins']],
    note='pin for a thread absent from the state survives trim')

# ======================================================================= FDA-C-04
# Equal-bump non-commutativity. Two deltas both raise the target thread bump to
# B0+1 but carry different titles/previews.
A = L.T(TID, nonce=b'\x0a' * 16, bump=B0 + 1, replies=0, created=1700000000001,
        title='TITLE-A', preview='preview-A', thumb=None)
B = L.T(TID, nonce=b'\x0b' * 16, bump=B0 + 1, replies=0, created=1700000000002,
        title='TITLE-B', preview='preview-B', thumb=None)


def apply_seq(base, entries, prefix):
    b = base
    for i, (e, nm) in enumerate(entries):
        res, b, _, _ = upd(f'{prefix}_{i}_{nm}', P, b, L.BS(threads=[e]))
        assert res.startswith('Ok'), res
    return b


AB = apply_seq(S, [(A, 'A'), (B, 'B')], 'fda_c04_order_AB')
BA = apply_seq(S, [(B, 'B'), (A, 'A')], 'fda_c04_order_BA')
save_state('fda_c04_order_AB_final', AB, P)
save_state('fda_c04_order_BA_final', BA, P)
eAB = [x for x in L.dec(AB)['threads'] if bytes(x['thread']) == TID][0]
eBA = [x for x in L.dec(BA)['threads'] if bytes(x['thread']) == TID][0]
rec('fda_c04_order_dependence', AB_state_blake3=L.b3(AB).hex(), BA_state_blake3=L.b3(BA).hex(),
    states_differ=(AB != BA), AB_title=eAB['title'], BA_title=eBA['title'],
    AB_preview=eAB['preview'], BA_preview=eBA['preview'], bump=eAB['bump'])
(sAB, raw_sAB), _ = L.summarize('board', P, AB)
(sBA, raw_sBA), _ = L.summarize('board', P, BA)
L.write_ev(f'{E}/fda_c04_summary_AB.cbor', raw_sAB)
L.write_ev(f'{E}/fda_c04_summary_BA.cbor', raw_sBA)
rec('fda_c04_summaries', summary_AB_len=len(raw_sAB), summary_BA_len=len(raw_sBA),
    summaries_byte_identical=(raw_sAB == raw_sBA), summary_blake3=L.b3(raw_sAB).hex())
(dAB_label, dAB_payload), dAB_resp = L.delta('board', P, AB, raw_sBA)
(dBA_label, dBA_payload), dBA_resp = L.delta('board', P, BA, raw_sAB)
L.write_ev(f'{E}/fda_c04_delta_AB_vs_summaryBA.cbor', dAB_payload or b'')
L.write_ev(f'{E}/fda_c04_delta_BA_vs_summaryAB.cbor', dBA_payload or b'')
rec('fda_c04_summary_blind', delta_AB_vs_summary_BA=dAB_label, delta_BA_vs_summary_AB=dBA_label,
    delta_len=len(dAB_payload or b''), delta_hex=(dAB_payload or b'').hex())
# full-state heal cannot fix it: merging the other state keeps local equal-bump metadata
res_h1, raw_h1, _, _ = upd('fda_c04_fullstate_merge_AB_into_BA', P, BA, L.BS(threads=[eAB]))
res_h2, raw_h2, _, _ = upd('fda_c04_fullstate_merge_BA_into_AB', P, AB, L.BS(threads=[eBA]))
rec('fda_c04_fullstate_merge', AB_into_BA_title=[x for x in L.dec(raw_h1)['threads'] if bytes(x['thread']) == TID][0]['title'],
    BA_into_AB_title=[x for x in L.dec(raw_h2)['threads'] if bytes(x['thread']) == TID][0]['title'],
    AB_into_BA_unchanged=(raw_h1 == BA), BA_into_AB_unchanged=(raw_h2 == AB),
    note='State merge is non-commutative on equal bump; neither node adopts the other title')
# different bumps converge (control): A2 bump B0+2, B2 bump B0+3 -> B wins either order
A2 = L.T(TID, bump=B0 + 2, title='TITLE-A2', preview='p2')
B2 = L.T(TID, bump=B0 + 3, title='TITLE-B2', preview='p3')
ab2 = apply_seq(S, [(A2, 'A2'), (B2, 'B2')], 'fda_c04_ctrl_diffbump_AB')
ba2 = apply_seq(S, [(B2, 'B2'), (A2, 'A2')], 'fda_c04_ctrl_diffbump_BA')
rec('fda_c04_control_different_bumps', converged=(ab2 == ba2),
    title=[x for x in L.dec(ab2)['threads'] if bytes(x['thread']) == TID][0]['title'],
    state_blake3=L.b3(ab2).hex())

# ======================================================================= N-02
# Pin replay is NOT possible: pin merge = commutative max-join on (at_ms, pinned).
pin_pem = L.ensure_key('board_admin')
pin_pub = L.pubkey(pin_pem)
pin_params = L.board_params(pin_pub, 'pinprobe')
PTID = b'\x55' * 32
_, pbase, _, _ = upd('n02_pin_base_add_thread', pin_params, EMPTY,
                     L.BS(threads=[L.T(PTID, bump=1, title='pinned thread')]))


def mkpin(pinned, at):
    return L.P(PTID, pinned=pinned, at=at,
               sig=L.sign(L.board_pin_msg(pin_params, PTID, pinned, at), pin_pem))


def papply(base, pinned, at):
    res, raw, _, _ = upd('n02_tmp', pin_params, base, L.BS(threads=[], removals=[], pins=[mkpin(pinned, at)]), save=False)
    return res, raw


def pins_of(raw):
    return [(x['pinned'], x['at_ms']) for x in L.dec(raw)['pins']]


# key replay sequence
b = pbase
seq_res = []
for pinned, at in [(True, 1000), (False, 2000), (True, 1000)]:
    r, b = papply(b, pinned, at)
    seq_res.append((r, pins_of(b)))
# save the three-step sequence states explicitly
b2 = pbase
for i, (pinned, at) in enumerate([(True, 1000), (False, 2000), (True, 1000)]):
    r, raw, _, _ = upd(f'n02_replay_step{i}_pinned{pinned}_at{at}', pin_params, b2,
                       L.BS(threads=[], removals=[], pins=[mkpin(pinned, at)]))
    save_state(f'n02_replay_step{i}_pinned{pinned}_at{at}', raw, pin_params)
    b2 = raw
rec('n02_pin_replay_sequence', steps=seq_res,
    old_pin_replay_overwrote_newer=(pins_of(b2) == [(True, 1000)]),
    final_pins=pins_of(b2), note='FALSE: newer (False,2000) kept; old (True,1000) replay ignored')
# 16-pair commutativity matrix
vals = [(True, 100), (False, 100), (True, 200), (False, 200)]
matrix = []
all_comm = True
for a1, a2 in itertools.product(vals, vals):
    _, x = papply(papply(pbase, *a1)[1], *a2)
    _, y = papply(papply(pbase, *a2)[1], *a1)
    all_comm &= (x == y)
    matrix.append({'a': a1, 'b': a2, 'result': pins_of(x), 'commutative': x == y})
rec('n02_pin_merge_matrix', all_commutative=all_comm, matrix=matrix,
    equal_at_ms_case='(True,200) wins over (False,200) in both orders -> max by (at_ms, pinned)')
# also show an older pin never wins
b = pbase
_, b = papply(b, False, 2000)
_, b_old = papply(b, True, 1999)
rec('n02_older_true_pin_vs_newer_false', pins=pins_of(b_old),
    older_rejected=(pins_of(b_old) == [(False, 2000)]))
# unsigned pin control: dropped
bad = L.P(PTID, pinned=True, at=9999, sig=b'\x00' * 64)
r_bad, b_bad, _, _ = upd('n02_control_zero_sig_pin', pin_params, pbase,
                         L.BS(threads=[], removals=[], pins=[bad]))
rec('n02_control_zero_sig_pin', result=r_bad, pins=pins_of(b_bad), unchanged=(b_bad == pbase))

# ======================================================================= FDA-C-03
# Board validate_state accepts a full state with a fake zero-signature removal of a
# real thread and a fake zero-signature pin.
target = SB['threads'][10]
TTID = bytes(target['thread'])
TTB = target['bump']
threads_f = [t for t in SB['threads'] if bytes(t['thread']) != TTID]
rems_f = [dict(r) for r in SB['removals']] + [L.R(TTID, bump=TTB, at=1700000000000, sig=b'\x00' * 64)]
rems_f = sorted(rems_f, key=lambda r: (r['bump'], bytes(r['thread'])))
pin_target = bytes(threads_f[0]['thread'])
pins_f = [dict(p) for p in SB['pins']] + [L.P(pin_target, pinned=False, at=1700000000001, sig=b'\x00' * 64)]
pins_f = sorted(pins_f, key=lambda p: bytes(p['thread']))
fake_board = L.BS(threads=threads_f, removals=rems_f, pins=pins_f)
fake_raw = L.enc(fake_board)
L.write_ev(f'{E}/fda_c03_fake_board_state.cbor', fake_raw)
vf, vrawf = L.validate('board', P, fake_raw)
L.write_ev(f'{E}/fda_c03_fake_board_state.validate.bin', vrawf)
rec('fda_c03_validate_fake_tombstone_pin', validate=vf, threads=len(threads_f),
    removals=len(rems_f), pins=len(pins_f), removed_thread=TTID.hex(), removed_bump=TTB,
    fake_removal_sig_zero=True, fake_pin_sig_zero=True,
    state_len=len(fake_raw), state_blake3=L.b3(fake_raw).hex())
# minimal all-fake state validates
mini = L.enc(L.BS(threads=[], removals=[L.R(TTID, bump=1, at=1, sig=b'\x00' * 64)],
                  pins=[L.P(TTID, pinned=True, at=1, sig=b'\x00' * 64)]))
vm, _ = L.validate('board', P, mini)
rec('fda_c03_validate_minimal_fake', validate=vm, state_hex=mini.hex())
# control: same removal through update_state State/Delta is dropped (signature verified)
res_c1, raw_c1, _, _ = upd('fda_c03_control_delta_zero_sig_removal', P, S,
                           L.BS(threads=[], removals=[L.R(TTID, bump=TTB, at=1700000000000)], pins=[]))
res_c2, raw_c2, _, _ = upd('fda_c03_control_state_zero_sig_removal', P, S,
                           L.BS(threads=[], removals=[L.R(TTID, bump=TTB, at=1700000000000)], pins=[]), variant=0)
rec('fda_c03_control_update_drops_zero_sig', delta_result=res_c1, delta_unchanged=(raw_c1 == S),
    state_result=res_c2, state_unchanged=(raw_c2 == S),
    note='both UpdateData::Delta and UpdateData::State verify removal signatures')
# control: a valid state cannot keep the removed thread present
bad_present = L.enc(L.BS(threads=[t for t in SB['threads']], removals=rems_f, pins=[]))
rec('fda_c03_control_removed_thread_present_invalid', validate=L.validate('board', P, bad_present)[0])

# ======================================================================= N-04
# Board UpdateData::State merges (does not replace) and verifies signatures like Delta.
newthread = L.T(b'\x77' * 32, nonce=b'\x78' * 16, bump=5, title='new thread', preview='')
res_sm, raw_sm, _, _ = upd('n04_state_v0_add_thread', P, S, L.BS(threads=[newthread]))
rec('n04_state_v0_add_thread', result=res_sm, threads=len(L.dec(raw_sm)['threads']),
    unchanged=(raw_sm == S), note='43 -> 44 threads: State merges, does not replace')
# valid own-key removal applied via State (verifies sigs) and via Delta equally
rem_pem = pin_pem
rem_params = pin_params
_, rbase, _, _ = upd('n04_rem_base_add_thread', rem_params, EMPTY,
                     L.BS(threads=[L.T(b'\x88' * 32, bump=3, title='to remove', preview='')]))
rid = b'\x88' * 32
rsig = L.sign(L.board_rm_msg(rem_params, rid, 3, 1700000000000), rem_pem)
removal = L.R(rid, bump=3, at=1700000000000, sig=rsig)
res_rs, raw_rs, _, _ = upd('n04_removal_via_state', rem_params, rbase,
                           L.BS(threads=[], removals=[removal], pins=[]), variant=0)
res_rd, raw_rd, _, _ = upd('n04_removal_via_delta', rem_params, rbase,
                           L.BS(threads=[], removals=[removal], pins=[]), variant=1)
rec('n04_removal_via_state_and_delta', state_result=res_rs,
    state_threads=len(L.dec(raw_rs)['threads']), state_removals=len(L.dec(raw_rs)['removals']),
    delta_result=res_rd, identical=(raw_rs == raw_rd),
    note='State and Delta both verify the removal signature and apply it identically')
# State with zero-sig removal above already shown in fda_c03_control_update_drops_zero_sig

with open(f'{L.EVID}/{E}/results.json', 'w') as f:
    json.dump(results, f, indent=2)
print('wrote evidence/board/results.json')
