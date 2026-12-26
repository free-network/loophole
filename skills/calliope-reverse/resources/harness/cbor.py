#!/usr/bin/env python3
"""Minimal CBOR decoder/encoder (subset sufficient for Freenet contract states).

Usage:
  cbor.py decode <file>            # pretty JSON to stdout
  cbor.py encode <json-file> <out> # canonical CBOR map/array/scalars
"""
import json
import struct
import sys


class Tag:
    def __init__(self, tag, value):
        self.tag = tag
        self.value = value

    def __repr__(self):
        return f"Tag({self.tag}, {self.value!r})"


def _read_len(data, i, ai):
    if ai < 24:
        return ai, i
    if ai == 24:
        return data[i], i + 1
    if ai == 25:
        return struct.unpack_from(">H", data, i)[0], i + 2
    if ai == 26:
        return struct.unpack_from(">I", data, i)[0], i + 4
    if ai == 27:
        return struct.unpack_from(">Q", data, i)[0], i + 8
    raise ValueError(f"unsupported additional info {ai} at {i}")


def decode_one(data, i):
    if i >= len(data):
        raise EOFError
    ib = data[i]
    i += 1
    major, ai = ib >> 5, ib & 0x1F
    if major == 0:
        v, i = _read_len(data, i, ai)
        return v, i
    if major == 1:
        v, i = _read_len(data, i, ai)
        return -1 - v, i
    if major == 2:
        n, i = _read_len(data, i, ai)
        return bytes(data[i:i + n]), i + n
    if major == 3:
        n, i = _read_len(data, i, ai)
        return data[i:i + n].decode("utf-8"), i + n
    if major == 4:
        n, i = _read_len(data, i, ai)
        out = []
        for _ in range(n):
            v, i = decode_one(data, i)
            out.append(v)
        return out, i
    if major == 5:
        n, i = _read_len(data, i, ai)
        out = {}
        for _ in range(n):
            k, i = decode_one(data, i)
            v, i = decode_one(data, i)
            if isinstance(k, list):
                k = tuple(tuple(x) if isinstance(x, list) else x for x in k)
            out[k] = v
        return out, i
    if major == 6:
        t, i = _read_len(data, i, ai)
        v, i = decode_one(data, i)
        return Tag(t, v), i
    if major == 7:
        if ai == 20:
            return False, i
        if ai == 21:
            return True, i
        if ai == 22:
            return None, i
        if ai == 25:
            return struct.unpack_from(">e", data, i)[0], i + 2
        if ai == 26:
            return struct.unpack_from(">f", data, i)[0], i + 4
        if ai == 27:
            return struct.unpack_from(">d", data, i)[0], i + 8
        raise ValueError(f"unsupported simple {ai}")
    raise ValueError(f"unsupported major {major}")


def decode(data):
    v, i = decode_one(data, 0)
    if i != len(data):
        raise ValueError(f"trailing {len(data)-i} bytes at {i}")
    return v


# ---- encoder ----
def _enc_head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 2**32:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


def encode(v):
    if isinstance(v, Tag):
        return _enc_head(6, v.tag) + encode(v.value)
    if v is False:
        return b"\xf4"
    if v is True:
        return b"\xf5"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        if v >= 0:
            return _enc_head(0, v)
        return _enc_head(1, -1 - v)
    if isinstance(v, float):
        return b"\xfb" + struct.pack(">d", v)
    if isinstance(v, (bytes, bytearray)):
        return _enc_head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode()
        return _enc_head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _enc_head(4, len(v)) + b"".join(encode(x) for x in v)
    if isinstance(v, dict):
        out = _enc_head(5, len(v))
        for k, val in v.items():
            out += encode(k) + encode(val)
        return out
    raise TypeError(type(v))


def to_jsonable(v):
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, Tag):
        return {"$tag": v.tag, "value": to_jsonable(v.value)}
    if isinstance(v, list):
        return [to_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: to_jsonable(val) for k, val in v.items()}
    return v


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "decode":
        data = open(sys.argv[2], "rb").read()
        print(json.dumps(to_jsonable(decode(data)), indent=2))
    elif cmd == "encode":
        obj = json.load(open(sys.argv[2]))
        open(sys.argv[3], "wb").write(encode(obj))
    else:
        raise SystemExit(__doc__)
