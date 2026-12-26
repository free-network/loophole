#!/usr/bin/env python3
"""On-node confirmation of the Calliope findings on two PRIVATE local nodes.

Node 1: ws 7535, network 31375.  Node 2: ws 7536, network 31376 (both `freenet local`,
local-only mode; never touches the live node on 7509 or any network peer).

Evidence: evidence/node/ (state files, full fdev logs, results.json)
"""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import probe_lib as L

# Sandbox-adapted: point at the lab testnet nodes' WS ports (from
# /workspace/testnet.json) with CALLIOPE_NODE_PORTS=port1,port2. The defaults
# match the private host nodes started by start_private_nodes.sh.
_PORTS = [p.strip() for p in os.environ.get('CALLIOPE_NODE_PORTS', '7535,7536').split(',') if p.strip()]
N1 = int(_PORTS[0])
N2 = int(_PORTS[1])
E = 'node'
WORK = L.BASE + '/private/work'
LOGD = L.EVID + '/' + E + '/logs'
os.makedirs(WORK, exist_ok=True)
os.makedirs(LOGD, exist_ok=True)

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58e(b):
    n = int.from_bytes(b, 'big')
    s = ''
    while n:
        n, r = divmod(n, 58)
        s = ALPHABET[r] + s
    return '1' * (len(b) - len(b.lstrip(b'\0'))) + s


def inst_id(wasm_path, params):
    return b58e(L.b3(L.b3(open(wasm_path, 'rb').read()) + params))


results = {}
_logseq = [0]


def rec(name, **kw):
    results[name] = kw
    print(f'[{name}]', json.dumps(kw, default=str)[:420])


def run_fdev(port, args, label):
    _logseq[0] += 1
    cmd = ['fdev', '--port', str(port), 'execute'] + args
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=L.BASE, timeout=180)
    logpath = f'{LOGD}/{_logseq[0]:02d}_{label}.log'
    with open(logpath, 'w') as f:
        f.write('CMD: ' + ' '.join(cmd) + '\n')
        f.write('EXIT: %d\n--- STDOUT ---\n%s\n--- STDERR ---\n%s\n' % (p.returncode, p.stdout, p.stderr))
    out = (p.stdout + '\n' + p.stderr).strip()
    tail = '\n'.join([ln for ln in out.split('\n') if ln.strip()][-6:])
    rec('fdev_' + label, port=port, exit=p.returncode, log=logpath, output_tail=tail[:500])
    return p


def save_work(name, data):
    path = f'{WORK}/{name}'
    with open(path, 'wb') as f:
        f.write(data)
    return path


PUT_WASM = {'thread': L.WASM['thread'], 'board': L.WASM['board']}


def put(port, contract, params, state, label):
    pp = save_work(label + '.params.bin', params)
    sp = save_work(label + '.state.cbor', state)
    return run_fdev(port, ['put', '--code', PUT_WASM[contract], '--parameters', pp, 'contract', '--state', sp], label)


def update(port, key, payload, label, as_state=False):
    pp = save_work(label + '.update.cbor', payload)
    args = ['update', key, pp] + (['--as-state'] if as_state else [])
    return run_fdev(port, args, label)


def get(port, key, label):
    outpath = f'{WORK}/{label}.state.cbor'
    run_fdev(port, ['get', key, '-o', outpath], label)
    if os.path.exists(outpath):
        raw = open(outpath, 'rb').read()
        L.write_ev(f'{E}/{label}.state.cbor', raw)
        return raw
    return None


# ---------------------------------------------------------------- key/params setup
t_pem = L.ensure_key('thread_admin')
t_pub = L.pubkey(t_pem)
b_pem = L.ensure_key('board_admin')
b_pub = L.pubkey(b_pem)

# ======================================================================= NODE 1
# ---- 1. Thread UpdateData::State vs Delta on-node (own key/params) ----------
params = L.thread_params(t_pub, b'\x44' * 16, 'probe')
tid = inst_id(L.WASM['thread'], params)
P1 = L.post(seq=1, body='post one', nonce=b'\x01' * 8, name='u')
P2 = L.post(seq=2, body='post two', nonce=b'\x02' * 8, name='u')
P3 = L.post(seq=3, body='post three', nonce=b'\x03' * 8, name='u')
P4 = L.post(seq=4, body='post four', nonce=b'\x04' * 8, name='u')
ID1 = L.post_id(P1)
put(N1, 'thread', params, L.enc(L.TR(posts=[P1, P2], removals=[])), 'th_put_2posts')
st_b = get(N1, tid, 'th_after_put')
rec('node_th_put', instance=tid, params_hex=params.hex(),
    posts=[p['body'] for p in L.dec(st_b)['posts']],
    state_blake3=L.b3(st_b).hex())
# UpdateData::State with a P3-only state
update(N1, tid, L.enc(L.TR(posts=[P3], removals=[])), 'th_update_as_state_p3', as_state=True)
st = get(N1, tid, 'th_after_state_p3')
rec('node_th_state_p3', posts=[p['body'] for p in L.dec(st)['posts']], state_blake3=L.b3(st).hex(),
    note='P1,P2,P3 -> State MERGES on the real node (no replacement)')
# UpdateData::Delta with P4-only delta
update(N1, tid, L.enc(L.TR(posts=[P4], removals=[])), 'th_update_delta_p4')
st = get(N1, tid, 'th_after_delta_p4')
rec('node_th_delta_p4', posts=[p['body'] for p in L.dec(st)['posts']], state_blake3=L.b3(st).hex())
# State with zero-signature removal of P1: dropped
bad_rem = L.TRem(ID1, 1, 1700000000000, b'\x00' * 64)
update(N1, tid, L.enc(L.TR(posts=[], removals=[bad_rem])), 'th_update_as_state_badrem', as_state=True)
st = get(N1, tid, 'th_after_state_badrem')
rec('node_th_state_badrem', posts=[p['body'] for p in L.dec(st)['posts']],
    removals=len(L.dec(st)['removals']), state_blake3=L.b3(st).hex(),
    note='zero-sig removal sent via --as-state is DROPPED on-node')
base_badrem = st
# Delta with zero-signature removal of P1: dropped
update(N1, tid, L.enc(L.TR(posts=[], removals=[bad_rem])), 'th_update_delta_badrem')
st = get(N1, tid, 'th_after_delta_badrem')
rec('node_th_delta_badrem', posts=[p['body'] for p in L.dec(st)['posts']],
    removals=len(L.dec(st)['removals']), unchanged=(st == base_badrem))
# Delta with valid signed removal of P1: applied (post deleted, tombstone stored)
sig = L.sign(L.thread_rm_msg(params, ID1, 1, 1700000000000), t_pem)
good_rem = L.TRem(ID1, 1, 1700000000000, sig)
update(N1, tid, L.enc(L.TR(posts=[], removals=[good_rem])), 'th_update_delta_goodrem')
st = get(N1, tid, 'th_after_delta_goodrem')
rec('node_th_delta_goodrem', posts=[p['body'] for p in L.dec(st)['posts']],
    removals=len(L.dec(st)['removals']), state_blake3=L.b3(st).hex())

# ---- 2. Thread fresh-PUT fake zero-sig tombstone (FDA-C-03) ------------------
params_fake = L.thread_params(t_pub, b'\x55' * 16, 'probe')
tid_fake = inst_id(L.WASM['thread'], params_fake)
# fake tombstone targeting the id of the P1-style post; no posts present
fake_id = L.post_id(L.post(seq=1, body='secret removed post', nonce=b'\x09' * 8, name='u'))
fake_state = L.enc(L.TR(posts=[], removals=[L.TRem(fake_id, 1, 1700000000000, b'\x00' * 64)]))
put(N1, 'thread', params_fake, fake_state, 'th_put_fake_tombstone_fresh')
st = get(N1, tid_fake, 'th_fake_tombstone_installed')
rec('node_th_fresh_fake_tombstone', instance=tid_fake,
    accepted=(st is not None), posts=(len(L.dec(st)['posts']) if st else None),
    removals=(len(L.dec(st)['removals']) if st else None),
    sig_zero=(all(bytes(r['sig']) == b'\x00' * 64 for r in L.dec(st)['removals']) if st else None),
    state_blake3=(L.b3(st).hex() if st else None))

# ---- 3. Thread fresh-PUT seq=2^32 + blocked append (FDA-C-07) ----------------
params_seq = L.thread_params(t_pub, b'\x66' * 16, 'probe')
tid_seq = inst_id(L.WASM['thread'], params_seq)
freeze = L.post(seq=2 ** 32, body='seq ceiling freeze', nonce=b'\x33' * 8, name='attacker', created_ms=1700000003000)
put(N1, 'thread', params_seq, L.enc(L.TR(posts=[freeze], removals=[])), 'th_put_seq2pow32_fresh')
st = get(N1, tid_seq, 'th_seq2pow32_installed')
rec('node_th_fresh_seq2pow32', instance=tid_seq, accepted=(st is not None),
    state_blake3=(L.b3(st).hex() if st else None), seqs=[p['seq'] for p in L.dec(st)['posts']] if st else None)
append1 = L.post(seq=2 ** 32 + 1, body='legit user reply', nonce=b'\x44' * 8, name='user', created_ms=1700000004000)
update(N1, tid_seq, L.enc(L.TR(posts=[append1], removals=[])), 'th_update_seq2pow32_plus1')
st2 = get(N1, tid_seq, 'th_after_append_2pow32_plus1')
rec('node_th_append_after_freeze', posts=(len(L.dec(st2)['posts']) if st2 else None),
    unchanged=(st2 == st), note='seq 2^32+1 append silently filtered (ceiling=2^32)')

# ---- 4. Board real params/state: metadata hijack + 150-thread flood ----------
REAL_P = open(L.PARAMS_REAL['board_general'], 'rb').read()
REAL_S = open(L.STATE_REAL['board_general'], 'rb').read()
board_real_id = inst_id(L.WASM['board'], REAL_P)
rec('node_real_board_instance', instance=board_real_id, expected='9RHRiFk4vRy9zKxQNMjubJopgUG9WbQBCfDxnGYUXtsu')
put(N1, 'board', REAL_P, REAL_S, 'board_put_real')
st_b0 = get(N1, board_real_id, 'board_baseline')
rec('node_board_baseline', threads=len(L.dec(st_b0)['threads']), removals=len(L.dec(st_b0)['removals']),
    pins=len(L.dec(st_b0)['pins']), state_blake3=L.b3(st_b0).hex(),
    matches_real=(st_b0 == REAL_S))
# metadata hijack delta (already serialized by probe_board.py)
hij_delta = open(f'{L.EVID}/board/fda_c06_metadata_hijack.update.cbor', 'rb').read()
update(N1, board_real_id, hij_delta, 'board_update_metadata_hijack')
st_b1 = get(N1, board_real_id, 'board_after_hijack')
t0id = bytes(L.dec(REAL_S)['threads'][0]['thread'])
e = [x for x in L.dec(st_b1)['threads'] if bytes(x['thread']) == t0id][0]
rec('node_board_hijack', threads=len(L.dec(st_b1)['threads']), title=e['title'], bump=e['bump'],
    replies=e['replies'], created_ms=e['created_ms'], nonce_kept=(bytes(e['nonce']) == bytes(L.dec(REAL_S)['threads'][0]['nonce'])),
    state_blake3=L.b3(st_b1).hex())
# 150-thread flood delta
flood_delta = open(f'{L.EVID}/board/fda_c02_flood_150_threads.update.cbor', 'rb').read()
update(N1, board_real_id, flood_delta, 'board_update_flood150')
st_b2 = get(N1, board_real_id, 'board_after_flood')
real_ids = {bytes(t['thread']) for t in L.dec(REAL_S)['threads']}
out_ids = {bytes(t['thread']) for t in L.dec(st_b2)['threads']}
rec('node_board_flood', threads=len(L.dec(st_b2)['threads']), removals=len(L.dec(st_b2)['removals']),
    pins=len(L.dec(st_b2)['pins']), real_remaining=len(real_ids & out_ids),
    state_blake3=L.b3(st_b2).hex(), validate=L.validate('board', REAL_P, st_b2)[0])
# legit new thread after flood -> silently dropped
legit_delta = open(f'{L.EVID}/board/fda_c02_legit_after_flood_bump2pow40.update.cbor', 'rb').read()
update(N1, board_real_id, legit_delta, 'board_update_legit_after_flood')
st_b3 = get(N1, board_real_id, 'board_after_legit_attempt')
rec('node_board_legit_after_flood', unchanged=(st_b3 == st_b2),
    present=(b'\x12' * 32 in {bytes(t['thread']) for t in L.dec(st_b3)['threads']}))

# ---- 5. Board State vs Delta on-node (own params) ----------------------------
bp = L.board_params(b_pub, 'bprobe')
bid = inst_id(L.WASM['board'], bp)
T1 = L.T(b'\x31' * 32, nonce=b'\x01' * 16, bump=1, title='thread one')
T2 = L.T(b'\x32' * 32, nonce=b'\x02' * 16, bump=2, title='thread two')
put(N1, 'board', bp, L.enc(L.BS(threads=[T1])), 'board_probe_put')
st = get(N1, bid, 'board_probe_after_put')
rec('node_boardprobe_put', instance=bid, threads=len(L.dec(st)['threads']))
update(N1, bid, L.enc(L.BS(threads=[T2])), 'board_probe_state_add', as_state=True)
st = get(N1, bid, 'board_probe_after_state_add')
rec('node_boardprobe_state_add', threads=len(L.dec(st)['threads']),
    titles=[t['title'] for t in L.dec(st)['threads']], note='State merges T2 into T1')
bad_rm_board = L.R(bytes([0x31]) * 32, bump=1, at=1700000000000, sig=b'\x00' * 64)
update(N1, bid, L.enc(L.BS(threads=[], removals=[bad_rm_board], pins=[])), 'board_probe_state_badrem', as_state=True)
st2 = get(N1, bid, 'board_probe_after_state_badrem')
rec('node_boardprobe_state_badrem', threads=len(L.dec(st2)['threads']), removals=len(L.dec(st2)['removals']),
    unchanged=(st2 == st), note='zero-sig removal via --as-state dropped on-node')

# ======================================================================= NODE 2
# ---- 6. FDA-C-03: fresh PUT of fake-sig state at the REAL board instance id ----
STOP = os.path.exists(L.BASE + '/private/node2/stop_fake')
# wait for node2
for _ in range(30):
    p = subprocess.run(['curl', '-s', '-m', '1', '-o', '/dev/null', '-w', '%{http_code}', f'http://127.0.0.1:{N2}/'],
                       capture_output=True, text=True)
    if p.stdout.strip() == '200':
        break
    time.sleep(1)
fake_board_state = open(f'{L.EVID}/board/fda_c03_fake_board_state.cbor', 'rb').read()
put(N2, 'board', REAL_P, fake_board_state, 'n2_board_put_fake_real_params')
st_fake = get(N2, board_real_id, 'n2_board_fake_installed')
if st_fake:
    ff = L.dec(st_fake)
    fake_rem_ids = [bytes(r['thread']).hex() for r in ff['removals'] if bytes(r['sig']) == b'\x00' * 64]
    fake_pin_ids = [bytes(p['thread']).hex() for p in ff['pins'] if bytes(p['sig']) == b'\x00' * 64]
    rec('node2_fda_c03_fake_state_installed', instance=board_real_id, threads=len(ff['threads']),
        removals=len(ff['removals']), pins=len(ff['pins']),
        fake_removal_ids=fake_rem_ids, fake_pin_ids=fake_pin_ids,
        state_blake3=L.b3(st_fake).hex(), validate=L.validate('board', REAL_P, st_fake)[0])
    # then PUT the real state at the existing poisoned contract: merges; fake tombstone persists
    put(N2, 'board', REAL_P, REAL_S, 'n2_board_put_real_over_fake')
    st_merge = get(N2, board_real_id, 'n2_board_real_over_fake')
    if st_merge:
        fm = L.dec(st_merge)
        rec('node2_fda_c03_fake_persists_after_real_put', threads=len(fm['threads']),
            removals=len(fm['removals']), pins=len(fm['pins']),
            fake_removal_ids=[bytes(r['thread']).hex() for r in fm['removals'] if bytes(r['sig']) == b'\x00' * 64],
            state_blake3=L.b3(st_merge).hex())
else:
    rec('node2_fda_c03_fake_state_installed', error='GET returned no state')

# ---- 7. FDA-C-04 two-node order dependence (own params, fresh instance) ------
eqp = L.board_params(b_pub, 'eqbump')
eqid = inst_id(L.WASM['board'], eqp)
T = b'\x41' * 32
base_eq = L.enc(L.BS(threads=[L.T(T, nonce=b'\x01' * 16, bump=1, title='orig', preview='orig-preview')]))
A = L.T(T, nonce=b'\x0a' * 16, bump=2, title='TITLE-A', preview='preview-A')
B = L.T(T, nonce=b'\x0b' * 16, bump=2, title='TITLE-B', preview='preview-B')
# install identical base on both private nodes
put(N1, 'board', eqp, base_eq, 'eq_put_base_node1')
put(N2, 'board', eqp, base_eq, 'eq_put_base_node2')
# node1: A then B; node2: B then A
update(N1, eqid, L.enc(L.BS(threads=[A])), 'eq_n1_update_A')
update(N1, eqid, L.enc(L.BS(threads=[B])), 'eq_n1_update_B')
update(N2, eqid, L.enc(L.BS(threads=[B])), 'eq_n2_update_B')
update(N2, eqid, L.enc(L.BS(threads=[A])), 'eq_n2_update_A')
s1 = get(N1, eqid, 'eq_node1_final')
s2 = get(N2, eqid, 'eq_node2_final')
e1 = [x for x in L.dec(s1)['threads'] if bytes(x['thread']) == T][0]
e2 = [x for x in L.dec(s2)['threads'] if bytes(x['thread']) == T][0]
(s1sum, sum1raw), _ = L.summarize('board', eqp, s1)
(s2sum, sum2raw), _ = L.summarize('board', eqp, s2)
L.write_ev(f'{E}/eq_node1_summary.cbor', sum1raw)
L.write_ev(f'{E}/eq_node2_summary.cbor', sum2raw)
rec('node2_fda_c04_two_node_divergence', instance=eqid,
    node1_title=e1['title'], node2_title=e2['title'],
    node1_state_blake3=L.b3(s1).hex(), node2_state_blake3=L.b3(s2).hex(),
    states_differ=(s1 != s2), summaries_byte_identical=(sum1raw == sum2raw),
    summary_blake3=L.b3(sum1raw).hex())
# full-state heal: PUT node1's state to node2 and vice-versa? (PUT existing = update_state(State) merge)
put(N2, 'board', eqp, s1, 'eq_put_n1_state_to_node2')
s2b = get(N2, eqid, 'eq_node2_after_fullstate_heal')
e2b = [x for x in L.dec(s2b)['threads'] if bytes(x['thread']) == T][0]
put(N1, 'board', eqp, s2, 'eq_put_n2_state_to_node1')
s1b = get(N1, eqid, 'eq_node1_after_fullstate_heal')
e1b = [x for x in L.dec(s1b)['threads'] if bytes(x['thread']) == T][0]
rec('node2_fda_c04_fullstate_heal_ineffective',
    node2_title_after=e2b['title'], node1_title_after=e1b['title'],
    node2_unchanged=(s2b == s2), node1_unchanged=(s1b == s1),
    note='full-state PUT merges via update_state(State); equal bump keeps local metadata')

with open(f'{L.EVID}/{E}/results.json', 'w') as f:
    json.dump(results, f, indent=2)
print('wrote evidence/node/results.json')
