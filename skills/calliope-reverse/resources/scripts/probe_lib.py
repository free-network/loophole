#!/usr/bin/env python3
"""Shared helpers for Calliope board/thread exploit probes.

* Drives the REAL deployed wasm through the existing direct ABI harness
  (analysis/board/tests/harness.mjs, freenet-stdlib 0.8.5 FFI).
* CBOR via tools/cbor.py; blake3 via scripts/b3cli-bin (Rust blake3 1.8.9, built
  offline from scripts/b3cli); ed25519 via openssl CLI.
* Everything written under research/calliope/.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

# Sandbox-adapted copy: the layout under ROOT is assembled by
# fixtures/setup-sandbox.sh (e.g. CALLIOPE_ROOT=/workspace/calliope-run).
# On the operator host the defaults match /home/maciej/freenet-rev.
ROOT = os.environ.get('CALLIOPE_ROOT', '/home/maciej/freenet-rev')
BASE = os.environ.get('CALLIOPE_BASE', ROOT + '/freenet-loophole/research/calliope')
EVID = os.environ.get('CALLIOPE_EVID', BASE + '/evidence')
KEYS = os.environ.get('CALLIOPE_KEYS', BASE + '/keys')
B3 = os.environ.get('CALLIOPE_B3', BASE + '/scripts/b3cli-bin')
HARNESS = os.environ.get('CALLIOPE_HARNESS', ROOT + '/analysis/board/tests/harness.mjs')
TC = os.environ.get('CALLIOPE_TC', ROOT + '/target-contract')
WASM = {
    'board': TC + '/site/contracts/calliope_board.wasm',
    'thread': TC + '/site/contracts/calliope_thread.wasm',
    'blob': TC + '/site/contracts/freepic_blob.wasm',
}
PARAMS_REAL = {
    'board_general': TC + '/board_general_params.bin',
    'board_rooms': TC + '/board_rooms_params.bin',
    'thread': TC + '/thread_params.bin',
}
STATE_REAL = {
    'board_general': TC + '/board_general.state',
    'board_rooms': TC + '/board_rooms.state',
    'thread_3rS9sW': TC + '/thread_3rS9sW.state',
    'thread_general1': TC + '/thread_general1.state',
    'thread_D63Jhz': TC + '/thread_D63Jhz.state',
    'thread_EEUNNH': TC + '/thread_EEUNNH.state',
}

sys.path.insert(0, ROOT + '/tools')
import cbor  # noqa: E402


# ------------------------------------------------------------------ hashing
def b3(data: bytes) -> bytes:
    p = subprocess.run([B3, '-'], input=data, capture_output=True, check=True)
    return bytes.fromhex(p.stdout.split()[0].decode())


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ ed25519
def ensure_key(name='admin', force=False):
    path = os.path.join(KEYS, name + '.pem')
    os.makedirs(KEYS, exist_ok=True)
    if force or not os.path.exists(path):
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', path],
                       check=True, capture_output=True)
    return path


def pubkey(pem_path):
    der = subprocess.run(['openssl', 'pkey', '-in', pem_path, '-pubout', '-outform', 'DER'],
                         check=True, capture_output=True).stdout
    return der[-32:]


_MSG = os.path.join(KEYS, '_msg.bin')


def sign(msg: bytes, pem_path):
    with open(_MSG, 'wb') as f:
        f.write(msg)
    return subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', pem_path, '-rawin', '-in', _MSG],
                          check=True, capture_output=True).stdout


# ------------------------------------------------------------------ bincode decode
def _u32(b, i):
    return struct.unpack_from('<I', b, i)[0], i + 4


def _u64(b, i):
    return struct.unpack_from('<Q', b, i)[0], i + 8


def _rbytes(b, i):
    n, i = _u64(b, i)
    return b[i:i + n], i + n


def _rstr(b, i):
    raw, i = _rbytes(b, i)
    return raw.decode('utf-8', 'replace'), i


ERRNAMES = {0: 'Deser', 1: 'InvalidUpdate', 2: 'InvalidUpdateWithInfo', 3: 'InvalidState',
            4: 'InvalidDelta', 5: 'Other'}


def _dec_error(b, i):
    variant, i = _u32(b, i)
    n = ERRNAMES.get(variant, f'unk{variant}')
    if n in ('InvalidUpdate', 'InvalidState', 'InvalidDelta'):
        return n
    s, i = _rstr(b, i)
    return f'{n}({s})'


def dec_validate(b):
    tag, i = _u32(b, 0)
    if tag == 0:
        v, _ = _u32(b, i)
        return 'Ok(Valid)' if v == 0 else ('Ok(Invalid)' if v == 1 else f'Ok(RequestRelated#{i})')
    return 'Err(' + _dec_error(b, i) + ')'


def dec_update(b):
    tag, i = _u32(b, 0)
    if tag != 0:
        return 'Err(' + _dec_error(b, i) + ')', None
    opt, i = b[i], i + 1
    state = None
    if opt:
        state, i = _rbytes(b, i)
    nrel, i = _u64(b, i)
    label = f'Ok(new_state {len(state) if state is not None else "None"} bytes)'
    if nrel:
        label += f' related={nrel}'
    return label, state


def dec_summary(b):
    tag, i = _u32(b, 0)
    if tag != 0:
        return 'Err(' + _dec_error(b, i) + ')', None
    data, i = _rbytes(b, i)
    return f'Ok(summary {len(data)} bytes)', data


def dec_delta(b):
    tag, i = _u32(b, 0)
    if tag != 0:
        return 'Err(' + _dec_error(b, i) + ')', None
    data, i = _rbytes(b, i)
    return f'Ok(delta {len(data)} bytes)', data


# ------------------------------------------------------------------ wasm runner
def run_wasm(contract, cases):
    """cases: list of {fn, params(hex), state(hex), extra(hex)}; returns decoded list."""
    tmp = os.path.join(BASE, 'scripts', f'_cases_{os.getpid()}.json')
    try:
        with open(tmp, 'w') as f:
            json.dump(cases, f)
        env = dict(os.environ, BOARD_WASM=WASM[contract])
        p = subprocess.run(['node', HARNESS, 'batch', tmp], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError('harness failed: ' + p.stderr[:2000])
        return json.loads(p.stdout)
    finally:
        # Always remove the per-process case file, even if the harness failed or the
        # process was interrupted (a leftover `_cases_<pid>.json` is not evidence).
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _mk(fn, params, state, extra=b''):
    return {'fn': fn, 'params': params.hex() if isinstance(params, (bytes, bytearray)) else params,
            'state': state.hex() if isinstance(state, (bytes, bytearray)) else state,
            'extra': extra.hex() if isinstance(extra, (bytes, bytearray)) else extra}


EMPTY_RELATED = struct.pack('<Q', 0)


def validate(contract, params, state):
    r = run_wasm(contract, [_mk('validate', params, state, EMPTY_RELATED)])[0]
    raw = bytes.fromhex(r['hex'])
    return dec_validate(raw), raw


def update(contract, params, state, updates):
    """updates: list of (variant, cbor_bytes); variant 0=State, 1=Delta."""
    payload = struct.pack('<Q', len(updates))
    for variant, cb in updates:
        payload += struct.pack('<I', variant) + struct.pack('<Q', len(cb)) + cb
    r = run_wasm(contract, [_mk('update', params, state, payload)])[0]
    raw = bytes.fromhex(r['hex'])
    return dec_update(raw), raw


def update_raw(contract, params, state, payload):
    r = run_wasm(contract, [_mk('update', params, state, payload)])[0]
    raw = bytes.fromhex(r['hex'])
    return dec_update(raw), raw


def summarize(contract, params, state):
    r = run_wasm(contract, [_mk('summarize', params, state)])[0]
    raw = bytes.fromhex(r['hex'])
    return dec_summary(raw), raw


def delta(contract, params, state, summary):
    r = run_wasm(contract, [_mk('delta', params, state, summary)])[0]
    raw = bytes.fromhex(r['hex'])
    return dec_delta(raw), raw


# ------------------------------------------------------------------ cbor helpers
def enc(obj):
    return cbor.encode(obj)


def dec(data):
    return cbor.decode(data)


def jbytes(o):
    """Convert cbor-decoded bytes recursively to JSON-friendly (hex objects / lists)."""
    if isinstance(o, bytes):
        return {'$hex': o.hex()}
    if isinstance(o, bytearray):
        return {'$hex': bytes(o).hex()}
    if isinstance(o, list):
        return [jbytes(x) for x in o]
    if isinstance(o, dict):
        def _k(k):
            if isinstance(k, tuple):
                try:
                    return bytes(k).hex()
                except Exception:
                    return str(k)
            if isinstance(k, (bytes, bytearray)):
                return bytes(k).hex()
            return k
        return {_k(k): jbytes(v) for k, v in o.items()}
    return o


# ------------------------------------------------------------------ board builders
B32 = lambda n: bytes([n]) * 32


def T(thread, nonce=b'\x00' * 16, bump=1, replies=0, created=1000, title='t', preview='p', thumb=None):
    return {'thread': list(thread), 'nonce': list(nonce), 'bump': bump, 'replies': replies,
            'created_ms': created, 'title': title, 'preview': preview,
            'thumb': None if thumb is None else list(thumb)}


def R(thread, bump=1, at=2000, sig=b'\x00' * 64):
    return {'thread': list(thread), 'bump': bump, 'at_ms': at, 'sig': list(sig)}


def P(thread, pinned=True, at=3000, sig=b'\x00' * 64):
    return {'thread': list(thread), 'pinned': pinned, 'at_ms': at, 'sig': list(sig)}


def BS(threads=(), removals=(), pins=()):
    return {'threads': list(threads), 'removals': list(removals), 'pins': list(pins)}


def board_params(owner_pub, slug):
    return bytes([1]) + owner_pub + slug.encode()


def board_rm_msg(params, thread, bump, at):
    return b'calliope-board-remove-v1' + b3(params) + thread + struct.pack('>Q', bump) + struct.pack('>Q', at)


def board_pin_msg(params, thread, pinned, at):
    return b'calliope-board-pin-v1' + b3(params) + thread + bytes([1 if pinned else 0]) + struct.pack('>Q', at)


# ------------------------------------------------------------------ thread builders
def post(seq, body='body', nonce=b'\x00' * 8, kind=1, name='n', trip=None, image=None,
         created_ms=1000):
    return {'seq': seq, 'nonce': list(nonce), 'kind': kind, 'name': name, 'trip': trip,
            'body': body, 'image': image, 'created_ms': created_ms}


def TR(posts=(), removals=()):
    return {"posts": list(posts), "removals": list(removals)}


def TRem(post16, seq, at_ms, sig=b'\x00' * 64):
    return {'post': list(post16), 'seq': seq, 'at_ms': at_ms, 'sig': list(sig)}


def _be(n, l):
    return int(n).to_bytes(l, 'big')


def canon_post(p):
    """Canonical post bytes from thread report §3 / JS ct()."""
    out = _be(p['seq'], 8) + bytes(p['nonce']) + bytes([p['kind']])
    nm = p['name'].encode()
    out += _be(len(nm), 4) + nm
    t = p.get('trip')
    out += b'\x00' if t is None else b'\x01' + (t.encode().ljust(9, b'\x00')[:9] if isinstance(t, str) else bytes(t))
    bd = p['body'].encode()
    out += _be(len(bd), 4) + bd
    im = p.get('image')
    if im is None:
        out += b'\x00'
    else:
        out += b'\x01' + bytes(im['thumb']) + bytes(im['full']) + _be(im['width'], 2) + \
               _be(im['height'], 2) + _be(im['bytes'], 4)
    out += _be(p['created_ms'], 8)
    return out


def post_id(p):
    return b3(canon_post(p))[:16]


def thread_params(owner_pub, nonce, tag):
    return bytes([1]) + owner_pub + nonce + tag.encode()


def thread_rm_msg(params, post16, seq, at):
    return b'calliope-remove-v1' + b3(params) + post16 + struct.pack('>Q', seq) + struct.pack('>Q', at)


# ------------------------------------------------------------------ evidence helpers
def write_ev(relpath, data):
    path = os.path.join(EVID, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, (dict, list)):
        if relpath.endswith('.json'):
            with open(path, 'w') as f:
                json.dump(data, f, indent=2, sort_keys=False)
        else:
            with open(path, 'w') as f:
                json.dump(data, f, indent=2)
    else:
        with open(path, 'wb') as f:
            f.write(data)
    return path


def save_case(relbase, label, contract, params, state, update_obj=None, variant=1,
              base_state=None, extra=None):
    """Serialize one probe to evidence/<relbase>/ with inputs, hashes, output.

    update_obj: CBOR-able delta/state object; variant 1=Delta, 0=State.
    Returns a dict description, also saved as label.json.
    """
    d = os.path.join(EVID, relbase)
    os.makedirs(d, exist_ok=True)
    params_b = params if isinstance(params, (bytes, bytearray)) else open(params, 'rb').read()
    state_b = state if isinstance(state, (bytes, bytearray)) else open(state, 'rb').read()
    out = {
        'label': label,
        'contract': contract,
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'wasm_blake3': b3(open(WASM[contract], 'rb').read()).hex(),
        'params_blake3': b3(params_b).hex(),
        'params_len': len(params_b),
        'base_state_blake3': b3(state_b).hex(),
        'base_state_len': len(state_b),
    }
    write_ev(os.path.join(relbase, label + '.params.bin'), params_b)
    write_ev(os.path.join(relbase, label + '.base_state.cbor'), state_b)
    extra_b = extra
    if update_obj is not None:
        cb = enc(update_obj)
        out['update_variant'] = 'State' if variant == 0 else 'Delta'
        out['update_cbor_len'] = len(cb)
        out['update_cbor_blake3'] = b3(cb).hex()
        write_ev(os.path.join(relbase, label + '.update.cbor'), cb)
        payload = struct.pack('<Q', 1) + struct.pack('<I', variant) + struct.pack('<Q', len(cb)) + cb
        out['bincode_update_blake3'] = b3(payload).hex()
        write_ev(os.path.join(relbase, label + '.update.bincode'), payload)
        (res, raw), _ = update(contract, params_b, state_b, [(variant, cb)])
        out['update_result'] = res
        if raw is not None:
            out['output_state_len'] = len(raw)
            out['output_state_blake3'] = b3(raw).hex()
            out['output_state_sha256'] = sha256(raw)
            write_ev(os.path.join(relbase, label + '.output.state.cbor'), raw)
            try:
                out['output_state_json'] = jbytes(dec(raw))
            except Exception as e:
                out['output_state_json_error'] = str(e)
            v, vraw = validate(contract, params_b, raw)
            out['validate_output'] = v
            out['validate_raw'] = vraw.hex()
            try:
                s, sraw = summarize(contract, params_b, raw)
                out['summarize_output'] = s[0] if isinstance(s, tuple) else s
                out['summary_cbor_len'] = None if sraw is None else len(sraw)
                out['summary_cbor_blake3'] = None if sraw is None else b3(sraw).hex()
                if sraw is not None:
                    write_ev(os.path.join(relbase, label + '.summary.cbor'), sraw)
                    out['summary_json'] = jbytes(dec(sraw))
            except Exception as e:
                out['summarize_error'] = str(e)
        else:
            out['update_result_raw'] = b3(raw).hex() if raw else None
        write_ev(os.path.join(relbase, label + '.json'), out)
        return out
    # custom extra path: validate only
    if extra_b is not None:
        v, vraw = validate(contract, params_b, state_b)
        out['validate_output'] = v
        out['validate_raw'] = vraw.hex()
    write_ev(os.path.join(relbase, label + '.json'), out)
    return out
