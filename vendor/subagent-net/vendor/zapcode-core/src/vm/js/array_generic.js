// (0028) Array.prototype's methods that change their object, as the
// specification has them, for an object that is no array of the VM's own
// (a proxy of one): every read, write, `in` and `delete` an operation on
// it, so a proxy's traps see each, in JavaScript's order. Each function is
// compiled alone (it names nothing global and makes no closures); `O` is
// the method's `this`, `a` its arguments, `E` the VM's helpers.
function push(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const n = a.length;
  if (len + n > 9007199254740991) throw new E.TypeError("Pushing " + n + " elements on an array-like of length " + len + " is disallowed, as the total surpasses 2**53-1");
  for (let i = 0; i < n; i++) {
    O["" + len] = a[i];
    len++;
  }
  O.length = len;
  return len;
}
function pop(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  if (len === 0) {
    O.length = 0;
    return undefined;
  }
  const k = "" + (len - 1);
  const v = O[k];
  delete O[k];
  O.length = len - 1;
  return v;
}
function shift(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  if (len === 0) {
    O.length = 0;
    return undefined;
  }
  const first = O["0"];
  for (let k = 1; k < len; k++) {
    const from = "" + k, to = "" + (k - 1);
    if (from in O) O[to] = O[from];
    else delete O[to];
  }
  delete O["" + (len - 1)];
  O.length = len - 1;
  return first;
}
function unshift(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const n = a.length;
  if (n > 0) {
    if (len + n > 9007199254740991) throw new E.TypeError("Invalid array length");
    for (let k = len; k > 0; k--) {
      const from = "" + (k - 1), to = "" + (k + n - 1);
      if (from in O) O[to] = O[from];
      else delete O[to];
    }
    for (let j = 0; j < n; j++) O["" + j] = a[j];
  }
  O.length = len + n;
  return len + n;
}
function splice(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let rel = +a[0];
  rel = rel !== rel ? 0 : rel - (rel % 1);
  const start = rel < 0 ? (len + rel > 0 ? len + rel : 0) : rel < len ? rel : len;
  const items = a.length > 2 ? a.length - 2 : 0;
  let del;
  if (a.length === 0) del = 0;
  else if (a.length === 1) del = len - start;
  else {
    let dc = +a[1];
    dc = dc !== dc ? 0 : dc - (dc % 1);
    del = dc < 0 ? 0 : dc > len - start ? len - start : dc;
  }
  if (len + items - del > 9007199254740991) throw new E.TypeError("Invalid array length");
  let C = O.constructor;
  if (C !== null && (typeof C === "object" || typeof C === "function")) {
    C = C[E.species];
    if (C === null) C = undefined;
  }
  let A;
  if (C === undefined || C === E.Array) A = [];
  else if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  else A = new C(del);
  for (let k = 0; k < del; k++) {
    const from = "" + (start + k);
    if (from in O) A["" + k] = O[from];
  }
  A.length = del;
  if (items < del) {
    for (let k = start; k < len - del; k++) {
      const from = "" + (k + del), to = "" + (k + items);
      if (from in O) O[to] = O[from];
      else delete O[to];
    }
    for (let k = len; k > len - del + items; k--) delete O["" + (k - 1)];
  } else if (items > del) {
    for (let k = len - del; k > start; k--) {
      const from = "" + (k + del - 1), to = "" + (k + items - 1);
      if (from in O) O[to] = O[from];
      else delete O[to];
    }
  }
  for (let i = 0; i < items; i++) O["" + (start + i)] = a[i + 2];
  O.length = len - del + items;
  return A;
}
function reverse(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const middle = (len - (len % 2)) / 2;
  for (let lower = 0; lower !== middle; lower++) {
    const lk = "" + lower, uk = "" + (len - lower - 1);
    const lowerExists = lk in O;
    let lv, uv;
    if (lowerExists) lv = O[lk];
    const upperExists = uk in O;
    if (upperExists) uv = O[uk];
    if (lowerExists && upperExists) {
      O[lk] = uv;
      O[uk] = lv;
    } else if (upperExists) {
      O[lk] = uv;
      delete O[uk];
    } else if (lowerExists) {
      delete O[lk];
      O[uk] = lv;
    }
  }
  return O;
}
function fill(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let s = +a[1];
  s = s !== s ? 0 : s - (s % 1);
  let k = s < 0 ? (len + s > 0 ? len + s : 0) : s < len ? s : len;
  let e = a[2] === undefined ? len : +a[2];
  e = e !== e ? 0 : e - (e % 1);
  const end = e < 0 ? (len + e > 0 ? len + e : 0) : e < len ? e : len;
  for (; k < end; k++) O["" + k] = a[0];
  return O;
}
function copyWithin(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let t = +a[0];
  t = t !== t ? 0 : t - (t % 1);
  let to = t < 0 ? (len + t > 0 ? len + t : 0) : t < len ? t : len;
  let s = +a[1];
  s = s !== s ? 0 : s - (s % 1);
  let from = s < 0 ? (len + s > 0 ? len + s : 0) : s < len ? s : len;
  let e = a[2] === undefined ? len : +a[2];
  e = e !== e ? 0 : e - (e % 1);
  const fin = e < 0 ? (len + e > 0 ? len + e : 0) : e < len ? e : len;
  let count = fin - from < len - to ? fin - from : len - to;
  let dir = 1;
  if (from < to && to < from + count) {
    dir = -1;
    from = from + count - 1;
    to = to + count - 1;
  }
  for (; count > 0; count--) {
    const fk = "" + from, tk = "" + to;
    if (fk in O) O[tk] = O[fk];
    else delete O[tk];
    from += dir;
    to += dir;
  }
  return O;
}
function sort(O, a, E) {
  const cmp = a[0];
  if (cmp !== undefined && typeof cmp !== "function") throw new E.TypeError("The comparison function must be either a function or undefined");
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  // (0047) Fewer than two: nothing to sort, nothing written (V8's).
  if (len < 2) return O;
  const items = [];
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O) items.push(O[key]);
  }
  items.sort(cmp);
  let j = 0;
  for (; j < items.length; j++) O["" + j] = items[j];
  for (; j < len; j++) delete O["" + j];
  return O;
}

function forEach(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].forEach(f);
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O) f.call(a[1], O[key], k, O);
  }
  return undefined;
}
function map(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].map(f);
  let C = O.constructor;
  if (C !== null && (typeof C === "object" || typeof C === "function")) {
    C = C[E.species];
    if (C === null) C = undefined;
  }
  let A;
  if (C === undefined || C === E.Array) {
    A = [];
    A.length = len;
  } else if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  else A = new C(len);
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O) A[key] = f.call(a[1], O[key], k, O);
  }
  return A;
}
function filter(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].filter(f);
  let C = O.constructor;
  if (C !== null && (typeof C === "object" || typeof C === "function")) {
    C = C[E.species];
    if (C === null) C = undefined;
  }
  let A;
  if (C === undefined || C === E.Array) A = [];
  else if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  else A = new C(0);
  let to = 0;
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O) {
      const v = O[key];
      if (f.call(a[1], v, k, O)) {
        A["" + to] = v;
        to++;
      }
    }
  }
  return A;
}
function some(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].some(f);
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O && f.call(a[1], O[key], k, O)) return true;
  }
  return false;
}
function every(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].every(f);
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (key in O && !f.call(a[1], O[key], k, O)) return false;
  }
  return true;
}
function find(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].find(f);
  for (let k = 0; k < len; k++) {
    const v = O["" + k];
    if (f.call(a[1], v, k, O)) return v;
  }
  return undefined;
}
function findIndex(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].findIndex(f);
  for (let k = 0; k < len; k++) {
    if (f.call(a[1], O["" + k], k, O)) return k;
  }
  return -1;
}
function findLast(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].findLast(f);
  for (let k = len - 1; k >= 0; k--) {
    const v = O["" + k];
    if (f.call(a[1], v, k, O)) return v;
  }
  return undefined;
}
function findLastIndex(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].findLastIndex(f);
  for (let k = len - 1; k >= 0; k--) {
    if (f.call(a[1], O["" + k], k, O)) return k;
  }
  return -1;
}
function reduce(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].reduce(f);
  let k = 0, acc;
  if (a.length >= 2) acc = a[1];
  else {
    let found = false;
    for (; k < len && !found; k++) {
      const key = "" + k;
      if (key in O) {
        acc = O[key];
        found = true;
      }
    }
    if (!found) throw new E.TypeError("Reduce of empty array with no initial value");
  }
  for (; k < len; k++) {
    const key = "" + k;
    if (key in O) acc = f.call(undefined, acc, O[key], k, O);
  }
  return acc;
}
function reduceRight(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].reduceRight(f);
  let k = len - 1, acc;
  if (a.length >= 2) acc = a[1];
  else {
    let found = false;
    for (; k >= 0 && !found; k--) {
      const key = "" + k;
      if (key in O) {
        acc = O[key];
        found = true;
      }
    }
    if (!found) throw new E.TypeError("Reduce of empty array with no initial value");
  }
  for (; k >= 0; k--) {
    const key = "" + k;
    if (key in O) acc = f.call(undefined, acc, O[key], k, O);
  }
  return acc;
}
function indexOf(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  if (len === 0) return -1;
  let n = +a[1];
  n = n !== n ? 0 : n - (n % 1);
  if (n === Infinity) return -1;
  let k = n >= 0 ? n : len + n > 0 ? len + n : 0;
  for (; k < len; k++) {
    const key = "" + k;
    if (key in O && O[key] === a[0]) return k;
  }
  return -1;
}
function lastIndexOf(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  if (len === 0) return -1;
  let n = a.length > 1 ? +a[1] : len - 1;
  n = n !== n ? 0 : n - (n % 1);
  if (n === -Infinity) return -1;
  let k = n >= 0 ? (n < len - 1 ? n : len - 1) : len + n;
  for (; k >= 0; k--) {
    const key = "" + k;
    if (key in O && O[key] === a[0]) return k;
  }
  return -1;
}
function includes(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  if (len === 0) return false;
  let n = +a[1];
  n = n !== n ? 0 : n - (n % 1);
  if (n === Infinity) return false;
  let k = n >= 0 ? n : len + n > 0 ? len + n : 0;
  const s = a[0];
  for (; k < len; k++) {
    const v = O["" + k];
    if (v === s || (v !== v && s !== s)) return true;
  }
  return false;
}
function at(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let r = +a[0];
  r = r !== r ? 0 : r - (r % 1);
  const k = r >= 0 ? r : len + r;
  if (k < 0 || k >= len) return undefined;
  return O["" + k];
}
function join(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const sep = a[0] === undefined ? "," : `${a[0]}`;
  let r = "";
  for (let k = 0; k < len; k++) {
    if (k > 0) r += sep;
    const v = O["" + k];
    r += v === undefined || v === null ? "" : `${v}`;
  }
  return r;
}

// Typed arrays' methods that make one of their kind, for an instance of a
// script's subclass (TypedArraySpeciesCreate: its own constructor runs), and
// the statics `from`/`of` of such a subclass (`O` is the class). `E.default`
// is the built-in constructor of the kind, `E.check(a, n)` checks what a
// constructor made (a typed array, of at least `n` elements).
function typedMap(O, a, E) {
  const len = O.length;
  const f = a[0];
  if (typeof f !== "function") new E.default(0).map(f);
  let C = O.constructor;
  if (C === undefined) C = E.default;
  else {
    if (C === null || (typeof C !== "object" && typeof C !== "function")) throw new E.TypeError("The .constructor property is not an object");
    const S = C[E.species];
    C = S === undefined || S === null ? E.default : S;
  }
  if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  const A = E.check(new C(len), len, "map");
  for (let k = 0; k < len; k++) A[k] = f.call(a[1], O[k], k, O);
  return A;
}
function typedFilter(O, a, E) {
  const len = O.length;
  const f = a[0];
  if (typeof f !== "function") new E.default(0).filter(f);
  const kept = [];
  for (let k = 0; k < len; k++) {
    const v = O[k];
    if (f.call(a[1], v, k, O)) kept.push(v);
  }
  let C = O.constructor;
  if (C === undefined) C = E.default;
  else {
    if (C === null || (typeof C !== "object" && typeof C !== "function")) throw new E.TypeError("The .constructor property is not an object");
    const S = C[E.species];
    C = S === undefined || S === null ? E.default : S;
  }
  if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  const n = kept.length;
  const A = E.check(new C(n), n, "filter");
  for (let k = 0; k < n; k++) A[k] = kept[k];
  return A;
}
function typedSlice(O, a, E) {
  const len = O.length;
  let s = +a[0];
  s = s !== s ? 0 : s - (s % 1);
  let k = s < 0 ? (len + s > 0 ? len + s : 0) : s < len ? s : len;
  let e = a[1] === undefined ? len : +a[1];
  e = e !== e ? 0 : e - (e % 1);
  const fin = e < 0 ? (len + e > 0 ? len + e : 0) : e < len ? e : len;
  const count = fin - k > 0 ? fin - k : 0;
  let C = O.constructor;
  if (C === undefined) C = E.default;
  else {
    if (C === null || (typeof C !== "object" && typeof C !== "function")) throw new E.TypeError("The .constructor property is not an object");
    const S = C[E.species];
    C = S === undefined || S === null ? E.default : S;
  }
  if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  const A = E.check(new C(count), count, "slice");
  for (let n = 0; k < fin; k++, n++) A[n] = O[k];
  return A;
}
function typedSubarray(O, a, E) {
  const len = O.length;
  let s = +a[0];
  s = s !== s ? 0 : s - (s % 1);
  const b = s < 0 ? (len + s > 0 ? len + s : 0) : s < len ? s : len;
  let e = a[1] === undefined ? len : +a[1];
  e = e !== e ? 0 : e - (e % 1);
  const fin = e < 0 ? (len + e > 0 ? len + e : 0) : e < len ? e : len;
  const n = fin - b > 0 ? fin - b : 0;
  const buffer = O.buffer, offset = O.byteOffset + b * O.BYTES_PER_ELEMENT;
  let C = O.constructor;
  if (C === undefined) C = E.default;
  else {
    if (C === null || (typeof C !== "object" && typeof C !== "function")) throw new E.TypeError("The .constructor property is not an object");
    const S = C[E.species];
    C = S === undefined || S === null ? E.default : S;
  }
  if (typeof C !== "function") throw new E.TypeError("object.constructor[Symbol.species] is not a constructor");
  return E.check(new C(buffer, offset, n), 0, "subarray");
}
function typedFrom(O, a, E) {
  const src = a[0], f = a[1];
  if (f !== undefined && typeof f !== "function") E.default.from([], f);
  const items = [];
  if (src === null || src === undefined) E.default.from(src);
  const it = src[E.iterator];
  if (it !== undefined && it !== null) {
    for (const v of src) items.push(v);
  } else {
    const o = src;
    let len = +o.length;
    len = len !== len || len <= 0 ? 0 : len - (len % 1);
    for (let k = 0; k < len; k++) items.push(o[k]);
  }
  const len = items.length;
  const A = E.check(new O(len), len, "from");
  for (let k = 0; k < len; k++) A[k] = f === undefined ? items[k] : f.call(a[2], items[k], k);
  return A;
}
function typedOf(O, a, E) {
  const len = a.length;
  const A = E.check(new O(len), len, "of");
  for (let k = 0; k < len; k++) A[k] = a[k];
  return A;
}
// (0034) Each element's `toLocaleString(locales, options)`, as ECMA-402 has it.
function toLocaleString(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let R = "";
  for (let k = 0; k !== len; k++) {
    if (k !== 0) R += ",";
    const x = O["" + k];
    if (x !== undefined && x !== null) R += `${x.toLocaleString(a[0], a[1])}`;
  }
  return R;
}
// (0034) V8's `SortCompareDefault`: both converted to strings at each
// comparison (a sort's comparator when none is given and an item converts
// by code of its own), compared by UTF-16 units.
function sortCompareDefault(x, y) {
  const a = `${x}`;
  const b = `${y}`;
  if (a === b) return 0;
  return a < b ? -1 : 1;
}
// (0037) `Object.freeze`/`seal` (`a[1]` true) and `isFrozen`/`isSealed` of
// a proxy (`a[0]` 3 frozen, 2 sealed): SetIntegrityLevel and
// TestIntegrityLevel, each step one of its internal methods (`E.R`,
// Reflect's), so its traps see each in JavaScript's order.
function proxyIntegrity(O, a, E) {
  const R = E.R;
  const level = a[0];
  if (a[1]) {
    if (!R.preventExtensions(O)) throw new E.TypeError("'preventExtensions' on proxy: trap returned falsish");
    const keys = R.ownKeys(O);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      let desc;
      if (level === 2) {
        desc = { configurable: false };
      } else {
        const d = R.getOwnPropertyDescriptor(O, k);
        if (d === undefined) continue;
        desc = "get" in d || "set" in d ? { configurable: false } : { writable: false, configurable: false };
      }
      if (!R.defineProperty(O, k, desc)) throw new E.TypeError("'defineProperty' on proxy: trap returned falsish for property '" + (typeof k === "symbol" ? k.toString() : k) + "'");
    }
    return O;
  }
  if (R.isExtensible(O)) return false;
  const keys = R.ownKeys(O);
  for (let i = 0; i < keys.length; i++) {
    const d = R.getOwnPropertyDescriptor(O, keys[i]);
    if (d !== undefined) {
      if (d.configurable) return false;
      if (level === 3 && "value" in d && d.writable) return false;
    }
  }
  return true;
}
// (0037) A proxy's internal methods as the specification has them, for a
// proxy whose target is a proxy too: what has no trap the target's own
// (`E.R`, Reflect's, so the inner proxy's traps), and a trap's result
// checked against the target asked through its internal methods too (V8's
// messages). `O` is the proxy; `a` its handler (`null`: revoked), its
// target and the method's arguments.
function proxyGetOwnProperty(O, a, E) {
  const h = a[0], t = a[1], k = a[2];
  if (h === null) throw new E.TypeError("Cannot perform 'getOwnPropertyDescriptor' on a proxy that has been revoked");
  const f = h.getOwnPropertyDescriptor;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'getOwnPropertyDescriptor' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.getOwnPropertyDescriptor(t, k);
  const r = f.call(h, t, k);
  const n = typeof k === "symbol" ? k.toString() : k;
  if (r !== undefined && (r === null || (typeof r !== "object" && typeof r !== "function"))) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap returned neither object nor undefined for property '" + n + "'");
  const td = E.R.getOwnPropertyDescriptor(t, k);
  if (r === undefined) {
    if (td === undefined) return undefined;
    if (!td.configurable) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap returned undefined for property '" + n + "' which is non-configurable in the proxy target");
    if (!E.R.isExtensible(t)) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap returned undefined for property '" + n + "' which exists in the non-extensible proxy target");
    return undefined;
  }
  const ext = E.R.isExtensible(t);
  const d = "get" in r || "set" in r ? { get: r.get, set: r.set, enumerable: !!r.enumerable, configurable: !!r.configurable } : { value: r.value, writable: !!r.writable, enumerable: !!r.enumerable, configurable: !!r.configurable };
  if (!E.compatible(ext, d, td)) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap returned descriptor for property '" + n + "' that is incompatible with the existing property in the proxy target");
  if (!d.configurable) {
    if (td === undefined || td.configurable) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap reported non-configurability for property '" + n + "' which is either non-existent or configurable in the proxy target");
    if ("writable" in r && !r.writable && td.writable) throw new E.TypeError("'getOwnPropertyDescriptor' on proxy: trap reported non-configurable and writable for property '" + n + "' which is non-configurable, non-writable in the proxy target");
  }
  return d;
}
function proxyDefineOwnProperty(O, a, E) {
  const h = a[0], t = a[1], k = a[2], desc = a[3];
  if (h === null) throw new E.TypeError("Cannot perform 'defineProperty' on a proxy that has been revoked");
  const f = h.defineProperty;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'defineProperty' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.defineProperty(t, k, desc);
  if (!f.call(h, t, k, desc)) return false;
  const n = typeof k === "symbol" ? k.toString() : k;
  const td = E.R.getOwnPropertyDescriptor(t, k);
  const ext = E.R.isExtensible(t);
  const nc = desc !== null && typeof desc === "object" && "configurable" in desc && !desc.configurable;
  if (td === undefined) {
    if (!ext) throw new E.TypeError("'defineProperty' on proxy: trap returned truish for adding property '" + n + "'  to the non-extensible proxy target");
    if (nc) throw new E.TypeError("'defineProperty' on proxy: trap returned truish for defining non-configurable property '" + n + "' which is either non-existent or configurable in the proxy target");
  } else {
    if (!E.compatible(ext, desc, td)) throw new E.TypeError("'defineProperty' on proxy: trap returned truish for adding property '" + n + "'  that is incompatible with the existing property in the proxy target");
    if (nc && td.configurable) throw new E.TypeError("'defineProperty' on proxy: trap returned truish for defining non-configurable property '" + n + "' which is either non-existent or configurable in the proxy target");
    if ("value" in td && !td.configurable && td.writable && desc !== null && typeof desc === "object" && "writable" in desc && !desc.writable) throw new E.TypeError("'defineProperty' on proxy: trap returned truish for defining non-configurable property '" + n + "' which cannot be non-writable, unless there exists a corresponding non-configurable, non-writable own property of the target object.");
  }
  return true;
}
function proxyHas(O, a, E) {
  const h = a[0], t = a[1], k = a[2];
  if (h === null) throw new E.TypeError("Cannot perform 'has' on a proxy that has been revoked");
  const f = h.has;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'has' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.has(t, k);
  const r = !!f.call(h, t, k);
  if (!r) {
    const td = E.R.getOwnPropertyDescriptor(t, k);
    if (td !== undefined) {
      const n = typeof k === "symbol" ? k.toString() : k;
      if (!td.configurable) throw new E.TypeError("'has' on proxy: trap returned falsish for property '" + n + "' which exists in the proxy target as non-configurable");
      if (!E.R.isExtensible(t)) throw new E.TypeError("'has' on proxy: trap returned falsish for property '" + n + "' but the proxy target is not extensible");
    }
  }
  return r;
}
function proxyGet(O, a, E) {
  const h = a[0], t = a[1], k = a[2], recv = a[3];
  if (h === null) throw new E.TypeError("Cannot perform 'get' on a proxy that has been revoked");
  const f = h.get;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'get' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.get(t, k, recv);
  const v = f.call(h, t, k, recv);
  const td = E.R.getOwnPropertyDescriptor(t, k);
  if (td !== undefined && !td.configurable) {
    const n = typeof k === "symbol" ? k.toString() : k;
    if ("value" in td && !td.writable && !E.is(v, td.value)) throw new E.TypeError("'get' on proxy: property '" + n + "' is a read-only and non-configurable data property on the proxy target but the proxy did not return its actual value (expected '" + E.shown(td.value) + "' but got '" + E.shown(v) + "')");
    if ("get" in td && td.get === undefined && v !== undefined) throw new E.TypeError("'get' on proxy: property '" + n + "' is a non-configurable accessor property on the proxy target and does not have a getter function, but the trap did not return 'undefined' (got '" + E.shown(v) + "')");
  }
  return v;
}
// `a[5]`: an assignment's (strict mode): falsish a TypeError, `O` given.
function proxySet(O, a, E) {
  const h = a[0], t = a[1], k = a[2], v = a[3], recv = a[4];
  if (h === null) throw new E.TypeError("Cannot perform 'set' on a proxy that has been revoked");
  const n = typeof k === "symbol" ? k.toString() : k;
  const f = h.set;
  let r;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'set' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) {
    r = E.R.set(t, k, v, recv);
  } else {
    r = !!f.call(h, t, k, v, recv);
    if (r) {
      const td = E.R.getOwnPropertyDescriptor(t, k);
      if (td !== undefined && !td.configurable) {
        if ("value" in td && !td.writable && !E.is(v, td.value)) throw new E.TypeError("'set' on proxy: trap returned truish for property '" + n + "' which exists in the proxy target as a non-configurable and non-writable data property with a different value");
        if ("set" in td && td.set === undefined) throw new E.TypeError("'set' on proxy: trap returned truish for property '" + n + "' which exists in the proxy target as a non-configurable and non-writable accessor property without a setter");
      }
    }
  }
  if (!a[5]) return r;
  if (!r) throw new E.TypeError("'set' on proxy: trap returned falsish for property '" + n + "'");
  return O;
}
// `a[3]`: a `delete` (strict mode): falsish a TypeError.
function proxyDelete(O, a, E) {
  const h = a[0], t = a[1], k = a[2];
  if (h === null) throw new E.TypeError("Cannot perform 'deleteProperty' on a proxy that has been revoked");
  const n = typeof k === "symbol" ? k.toString() : k;
  const f = h.deleteProperty;
  let r;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'deleteProperty' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) {
    r = E.R.deleteProperty(t, k);
  } else {
    r = !!f.call(h, t, k);
    if (r) {
      const td = E.R.getOwnPropertyDescriptor(t, k);
      if (td !== undefined) {
        if (!td.configurable) throw new E.TypeError("'deleteProperty' on proxy: trap returned truish for property '" + n + "' which is non-configurable in the proxy target");
        if (!E.R.isExtensible(t)) throw new E.TypeError("'deleteProperty' on proxy: trap returned truish for property '" + n + "' but the proxy target is non-extensible");
      }
    }
  }
  if (!r && a[3]) throw new E.TypeError("'deleteProperty' on proxy: trap returned falsish for property '" + n + "'");
  return r;
}
function proxyOwnKeys(O, a, E) {
  const h = a[0], t = a[1];
  if (h === null) throw new E.TypeError("Cannot perform 'ownKeys' on a proxy that has been revoked");
  const f = h.ownKeys;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'ownKeys' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.ownKeys(t);
  const r = f.call(h, t);
  if (r === null || (typeof r !== "object" && typeof r !== "function")) throw new E.TypeError("CreateListFromArrayLike called on non-object");
  let len = +r.length;
  len = len !== len || len <= 0 ? 0 : len - (len % 1);
  const keys = [];
  for (let i = 0; i < len; i++) {
    const v = r[i];
    if (typeof v !== "string" && typeof v !== "symbol") throw new E.TypeError(E.shown(v) + " is not a valid property name");
    if (keys.indexOf(v) >= 0) throw new E.TypeError("'ownKeys' on proxy: trap returned duplicate entries");
    keys.push(v);
  }
  const ext = E.R.isExtensible(t);
  const tk = E.R.ownKeys(t);
  const conf = [], nonconf = [];
  for (let i = 0; i < tk.length; i++) {
    const d = E.R.getOwnPropertyDescriptor(t, tk[i]);
    if (d !== undefined && !d.configurable) nonconf.push(tk[i]);
    else conf.push(tk[i]);
  }
  if (ext && nonconf.length === 0) return keys;
  const left = keys.slice();
  for (let i = 0; i < nonconf.length; i++) {
    const j = left.indexOf(nonconf[i]);
    if (j < 0) throw new E.TypeError("'ownKeys' on proxy: trap result did not include '" + (typeof nonconf[i] === "symbol" ? nonconf[i].toString() : nonconf[i]) + "'");
    left.splice(j, 1);
  }
  if (ext) return keys;
  for (let i = 0; i < conf.length; i++) {
    const j = left.indexOf(conf[i]);
    if (j < 0) throw new E.TypeError("'ownKeys' on proxy: trap result did not include '" + (typeof conf[i] === "symbol" ? conf[i].toString() : conf[i]) + "'");
    left.splice(j, 1);
  }
  if (left.length > 0) throw new E.TypeError("'ownKeys' on proxy: trap returned extra keys but proxy target is non-extensible");
  return keys;
}
function proxyGetPrototypeOf(O, a, E) {
  const h = a[0], t = a[1];
  if (h === null) throw new E.TypeError("Cannot perform 'getPrototypeOf' on a proxy that has been revoked");
  const f = h.getPrototypeOf;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'getPrototypeOf' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.getPrototypeOf(t);
  const p = f.call(h, t);
  if (p !== null && typeof p !== "object" && typeof p !== "function") throw new E.TypeError("'getPrototypeOf' on proxy: trap returned neither object nor null");
  if (E.R.isExtensible(t)) return p;
  if (p !== E.R.getPrototypeOf(t)) throw new E.TypeError("'getPrototypeOf' on proxy: proxy target is non-extensible but the trap did not return its actual prototype");
  return p;
}
// `a[3]`: `Object.setPrototypeOf`'s: falsish a TypeError, `O` given.
function proxySetPrototypeOf(O, a, E) {
  const h = a[0], t = a[1], v = a[2];
  if (h === null) throw new E.TypeError("Cannot perform 'setPrototypeOf' on a proxy that has been revoked");
  const f = h.setPrototypeOf;
  let r;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'setPrototypeOf' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) {
    r = E.R.setPrototypeOf(t, v);
  } else {
    r = !!f.call(h, t, v);
    if (r && !E.R.isExtensible(t) && v !== E.R.getPrototypeOf(t)) throw new E.TypeError("'setPrototypeOf' on proxy: trap returned truish for setting a new prototype on the non-extensible proxy target");
  }
  if (!a[3]) return r;
  if (!r) throw new E.TypeError("'setPrototypeOf' on proxy: trap returned falsish for property 'undefined'");
  return O;
}
function proxyIsExtensible(O, a, E) {
  const h = a[0], t = a[1];
  if (h === null) throw new E.TypeError("Cannot perform 'isExtensible' on a proxy that has been revoked");
  const f = h.isExtensible;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'isExtensible' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) return E.R.isExtensible(t);
  const r = !!f.call(h, t);
  const tr = E.R.isExtensible(t);
  if (r !== tr) throw new E.TypeError("'isExtensible' on proxy: trap result does not reflect extensibility of proxy target (which is '" + tr + "')");
  return r;
}
// `a[2]`: `Object.preventExtensions`'s: falsish a TypeError, `O` given.
function proxyPreventExtensions(O, a, E) {
  const h = a[0], t = a[1];
  if (h === null) throw new E.TypeError("Cannot perform 'preventExtensions' on a proxy that has been revoked");
  const f = h.preventExtensions;
  let r;
  if (f !== undefined && f !== null && typeof f !== "function") throw new E.TypeError("'" + E.shown(f) + "' returned for property 'preventExtensions' of object '" + E.shown(h) + "' is not a function");
  if (f === undefined || f === null) {
    r = E.R.preventExtensions(t);
  } else {
    r = !!f.call(h, t);
    if (r && E.R.isExtensible(t)) throw new E.TypeError("'preventExtensions' on proxy: trap returned truish but the proxy target is extensible");
  }
  if (!a[2]) return r;
  if (!r) throw new E.TypeError("'preventExtensions' on proxy: trap returned falsish");
  return O;
}
// (0037) `util.inspect`'s read of a getter's value (`O[k]`, `a[0]` the
// getter): `[value]`, or `[]` when it throws (node's `try`).
function inspectGet(O, a, E) {
  try {
    return [a[0].call(O)];
  } catch (e) {
    return [];
  }
}
// (0037) `Object.assign(O, ...a)` into a proxy: each source's own
// enumerable properties read (`E.R`'s internal methods) and assigned with
// `O[k] = v` (its traps' `set`, in JavaScript's order).
function objectAssign(O, a, E) {
  for (let i = 0; i < a.length; i++) {
    const src = a[i];
    if (src === null || src === undefined) continue;
    if (typeof src === "string") {
      for (let j = 0; j < src.length; j++) O["" + j] = src[j];
      continue;
    }
    if (typeof src !== "object" && typeof src !== "function") continue;
    const keys = E.R.ownKeys(src);
    for (let j = 0; j < keys.length; j++) {
      const k = keys[j];
      const d = E.R.getOwnPropertyDescriptor(src, k);
      if (d !== undefined && d.enumerable) O[k] = src[k];
    }
  }
  return O;
}
// (0037) `Object.defineProperties(O, a[0])` (and `Object.create`'s) of or
// with a proxy: ObjectDefineProperties, each step an internal method (its
// traps' in JavaScript's order), each descriptor ToPropertyDescriptor's.
function objectDefineProperties(O, a, E) {
  const props = a[0];
  if (props === null || props === undefined) throw new E.TypeError("Cannot convert undefined or null to object");
  if (typeof props !== "object" && typeof props !== "function") return O;
  const keys = E.R.ownKeys(props);
  const list = [];
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const pd = E.R.getOwnPropertyDescriptor(props, k);
    if (pd === undefined || !pd.enumerable) continue;
    const d = props[k];
    if (d === null || (typeof d !== "object" && typeof d !== "function")) throw new E.TypeError("Property description must be an object: " + E.shown(d));
    const desc = {};
    let enumerable, configurable, value, writable, get, set;
    const e = "enumerable" in d, c = "configurable" in d, v = "value" in d, w = "writable" in d, g = "get" in d, s = "set" in d;
    if (e) enumerable = !!d.enumerable;
    if (c) configurable = !!d.configurable;
    if (v) value = d.value;
    if (w) writable = !!d.writable;
    if (g) {
      get = d.get;
      if (get !== undefined && typeof get !== "function") throw new E.TypeError("Getter must be a function: " + E.shown(get));
    }
    if (s) {
      set = d.set;
      if (set !== undefined && typeof set !== "function") throw new E.TypeError("Setter must be a function: " + E.shown(set));
    }
    if ((g || s) && (v || w)) throw new E.TypeError("Invalid property descriptor. Cannot both specify accessors and a value or writable attribute, " + E.shown(d));
    if (v) desc.value = value;
    if (w) desc.writable = writable;
    if (g) desc.get = get;
    if (s) desc.set = set;
    if (e) desc.enumerable = enumerable;
    if (c) desc.configurable = configurable;
    list.push(k, desc);
  }
  for (let i = 0; i < list.length; i += 2) E.defineProperty(O, list[i], list[i + 1]);
  return O;
}
// (0037) `Object.prototype.toString` of a proxy: its tag read through it
// (its `get` trap), else an array's when its target is one (`IsArray`).
function objectToString(O, a, E) {
  const tag = O[E.toStringTag];
  if (typeof tag === "string") return "[object " + tag + "]";
  return "[object " + (E.isArray(O) ? "Array" : typeof O === "function" ? "Function" : "Object") + "]";
}
// (0037) `Array.prototype.concat` with a proxy among what it is given:
// each item's `Symbol.isConcatSpreadable`, `length`, `in` and reads
// through it (its traps), as the specification has them.
function arrayConcat(O, a, E) {
  const A = [];
  let n = 0;
  for (let i = -1; i < a.length; i++) {
    const item = i < 0 ? O : a[i];
    let spread = false;
    if (item !== null && (typeof item === "object" || typeof item === "function")) {
      const s = item[E.isConcatSpreadable];
      spread = s !== undefined ? !!s : E.isArray(item);
    }
    if (spread) {
      let len = +item.length;
      len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
      if (n + len > 9007199254740991) throw new E.TypeError("Invalid array length");
      for (let k = 0; k < len; k++) {
        const key = "" + k;
        if (key in item) A[n] = item[key];
        n++;
      }
    } else {
      A[n] = item;
      n++;
    }
  }
  return A;
}
// (0037) `Array.prototype.toString` of what is no array: its `join`, else
// `Object.prototype.toString`'s.
function arrayToString(O, a, E) {
  const f = O.join;
  if (typeof f === "function") return f.call(O);
  return E.objectToString.call(O);
}
// (0037) RegExp.prototype's methods as the specification has them, for a
// receiver that is no regexp of the VM's or one whose `exec` is its own (a
// subclass's, an assigned one): each `exec` (RegExpExec), `lastIndex` and
// `flags` read and written through the receiver. `O` the receiver, `a[0]`
// the method (`match`, `replace`, `search`, `split`, `test`, `toString`),
// the rest its arguments.
function regexpMethod(O, a, E) {
  const method = a[0];
  if (O === null || (typeof O !== "object" && typeof O !== "function")) throw new E.TypeError("Method RegExp.prototype." + (method === "toString" || method === "test" ? method : "@@" + method) + " called on incompatible receiver " + E.shown(O));
  if (method === "toString") return "/" + O.source + "/" + O.flags;
  const exec = E.rexec;
  const advance = E.radvance;
  const S = "" + a[1];
  if (method === "test") return exec(O, [S], E) !== null;
  if (method === "search") {
    const prev = O.lastIndex;
    if (!E.is(prev, 0)) O.lastIndex = 0;
    const r = exec(O, [S], E);
    if (!E.is(O.lastIndex, prev)) O.lastIndex = prev;
    return r === null ? -1 : r.index;
  }
  const flags = "" + O.flags;
  const unicode = flags.indexOf("u") >= 0 || flags.indexOf("v") >= 0;
  if (method === "match") {
    if (flags.indexOf("g") < 0) return exec(O, [S], E);
    O.lastIndex = 0;
    const A = [];
    for (;;) {
      const r = exec(O, [S], E);
      if (r === null) return A.length === 0 ? null : A;
      const m = "" + r[0];
      A.push(m);
      if (m === "") O.lastIndex = advance(S, [O.lastIndex, unicode], E);
    }
  }
  if (method === "matchAll") {
    let C = O.constructor;
    if (C === undefined) C = E.RegExp;
    else {
      C = C[E.species];
      if (C === undefined || C === null) C = E.RegExp;
    }
    const matcher = new C(O, flags);
    let li = +O.lastIndex;
    li = li !== li || li <= 0 ? 0 : li >= 9007199254740991 ? 9007199254740991 : li - (li % 1);
    matcher.lastIndex = li;
    return E.riter(matcher, [S, flags.indexOf("g") >= 0, unicode]);
  }
  if (method === "split") {
    let C = O.constructor;
    if (C === undefined) C = E.RegExp;
    else {
      C = C[E.species];
      if (C === undefined || C === null) C = E.RegExp;
    }
    const splitter = new C(O, flags.indexOf("y") >= 0 ? flags : flags + "y");
    const A = [];
    const lim = a[2] === undefined ? 4294967295 : a[2] >>> 0;
    if (lim === 0) return A;
    const size = S.length;
    if (size === 0) {
      if (exec(splitter, [S], E) !== null) return A;
      A.push(S);
      return A;
    }
    let p = 0, q = 0;
    while (q < size) {
      splitter.lastIndex = q;
      const z = exec(splitter, [S], E);
      if (z === null) {
        q = advance(S, [q, unicode], E);
        continue;
      }
      let e = +splitter.lastIndex;
      e = e !== e || e <= 0 ? 0 : e - (e % 1);
      if (e > size) e = size;
      if (e === p) {
        q = advance(S, [q, unicode], E);
        continue;
      }
      A.push(S.slice(p, q));
      if (A.length === lim) return A;
      p = e;
      let n = +z.length;
      n = (n !== n || n <= 0 ? 0 : n - (n % 1)) - 1;
      for (let i = 1; i <= n; i++) {
        A.push(z[i]);
        if (A.length === lim) return A;
      }
      q = p;
    }
    A.push(S.slice(p, size));
    return A;
  }
  // replace
  let replaceValue = a[2];
  const functional = typeof replaceValue === "function";
  if (!functional) replaceValue = "" + replaceValue;
  const global = flags.indexOf("g") >= 0;
  if (global) O.lastIndex = 0;
  const results = [];
  for (;;) {
    const r = exec(O, [S], E);
    if (r === null) break;
    results.push(r);
    if (!global) break;
    if ("" + r[0] === "") O.lastIndex = advance(S, [O.lastIndex, unicode], E);
  }
  let acc = "", next = 0;
  for (let k = 0; k < results.length; k++) {
    const r = results[k];
    let n = +r.length;
    n = n !== n || n <= 1 ? 0 : n - (n % 1) - 1;
    const matched = "" + r[0];
    let position = +r.index;
    position = position !== position ? 0 : position - (position % 1);
    position = position < 0 ? 0 : position > S.length ? S.length : position;
    const caps = [];
    for (let i = 1; i <= n; i++) {
      const c = r[i];
      caps.push(c === undefined ? undefined : "" + c);
    }
    let groups = r.groups;
    let replacement;
    if (functional) {
      const args = [matched].concat(caps, [position, S]);
      if (groups !== undefined) args.push(groups);
      replacement = "" + replaceValue.apply(undefined, args);
    } else {
      replacement = "";
      const t = replaceValue;
      for (let i = 0; i < t.length; i++) {
        const c = t[i];
        if (c !== "$" || i + 1 >= t.length) {
          replacement += c;
          continue;
        }
        const d = t[i + 1];
        if (d === "$") { replacement += "$"; i++; }
        else if (d === "&") { replacement += matched; i++; }
        else if (d === "`") { replacement += S.slice(0, position); i++; }
        else if (d === "'") { replacement += S.slice(position + matched.length); i++; }
        else if (d >= "0" && d <= "9") {
          const two = i + 2 < t.length && t[i + 2] >= "0" && t[i + 2] <= "9" ? +(d + t[i + 2]) : -1;
          if (two >= 1 && two <= n) { const c2 = caps[two - 1]; replacement += c2 === undefined ? "" : c2; i += 2; }
          else if (+d >= 1 && +d <= n) { const c1 = caps[+d - 1]; replacement += c1 === undefined ? "" : c1; i++; }
          else replacement += "$";
        } else if (d === "<" && groups !== undefined) {
          const end = t.indexOf(">", i + 2);
          if (end < 0) replacement += "$";
          else {
            const v = groups[t.slice(i + 2, end)];
            replacement += v === undefined ? "" : "" + v;
            i = end;
          }
        } else replacement += "$";
      }
    }
    if (position >= next) {
      acc += S.slice(next, position) + replacement;
      next = position + matched.length;
    }
  }
  return next >= S.length ? acc : acc + S.slice(next);
}
// (0037) RegExpExec(R, a[0]): its `exec` if a function (what it gives an
// object or null), else the built-in one (a regexp of the VM's only).
function regexpExec(O, a, E) {
  const f = O.exec;
  if (typeof f === "function") {
    const r = f.call(O, a[0]);
    if (r !== null && typeof r !== "object" && typeof r !== "function") throw new E.TypeError("RegExp exec method returned something other than an Object or null");
    return r;
  }
  return E.exec.call(O, a[0]);
}
// (0037) AdvanceStringIndex(O, a[0], a[1]), `a[0]` ToLength'd first.
function regexpAdvance(O, a, E) {
  let i = +a[0];
  i = i !== i || i <= 0 ? 0 : i >= 9007199254740991 ? 9007199254740991 : i - (i % 1);
  if (!a[1] || i + 1 >= O.length) return i + 1;
  const c = O.charCodeAt(i);
  if (c < 0xd800 || c > 0xdbff) return i + 1;
  const d = O.charCodeAt(i + 1);
  return d >= 0xdc00 && d <= 0xdfff ? i + 2 : i + 1;
}
// (0038) `flat` and `flatMap` as the specification has them
// (FlattenIntoArray: each element's `in` and read, an array's own through
// its getters), for a slow array or one with a slow one among its items.
function flat(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  let depth = 1;
  if (a[0] !== undefined) {
    depth = +a[0];
    depth = depth !== depth ? 0 : depth - (depth % 1);
  }
  const A = [];
  let n = 0;
  // The sources being read: each with its length, next index and depth left.
  const stack = [[O, len, 0, depth]];
  while (stack.length > 0) {
    const top = stack[stack.length - 1];
    if (top[2] >= top[1]) {
      stack.pop();
      continue;
    }
    const key = "" + top[2];
    top[2]++;
    if (!(key in top[0])) continue;
    const el = top[0][key];
    if (top[3] > 0 && E.isArray(el)) {
      let l = +el.length;
      l = l !== l || l <= 0 ? 0 : l - (l % 1);
      stack.push([el, l, 0, top[3] - 1]);
    } else {
      A[n] = el;
      n++;
    }
  }
  return A;
}
function flatMap(O, a, E) {
  let len = +O.length;
  len = len !== len || len <= 0 ? 0 : len >= 9007199254740991 ? 9007199254740991 : len - (len % 1);
  const f = a[0];
  if (typeof f !== "function") [].flatMap(f);
  const A = [];
  let n = 0;
  for (let k = 0; k < len; k++) {
    const key = "" + k;
    if (!(key in O)) continue;
    const el = f.call(a[1], O[key], k, O);
    if (E.isArray(el)) {
      let l = +el.length;
      l = l !== l || l <= 0 ? 0 : l - (l % 1);
      for (let j = 0; j < l; j++) {
        const jk = "" + j;
        if (jk in el) {
          A[n] = el[jk];
          n++;
        }
      }
    } else {
      A[n] = el;
      n++;
    }
  }
  return A;
}
// (0038) `arr.length = v` with `v` an object: ArraySetLength's ToUint32,
// then ToNumber (each its conversion), V8's `RangeError`.
function arraySetLength(O, a, E) {
  const v = a[0];
  const u = v >>> 0;
  const n = +v;
  if (u !== n) throw new E.RangeError("Invalid array length");
  O.length = n;
  return v;
}
// (0038) A RegExp String Iterator's `next()` (`matchAll`'s), `O` its
// state: each match its matcher's RegExpExec.
function regexpIterNext(O, a, E) {
  if (O.done) return { value: undefined, done: true };
  const R = O.matcher, S = O.S;
  const m = E.rexec(R, [S], E);
  if (m === null) {
    O.done = true;
    return { value: undefined, done: true };
  }
  if (!O.global) {
    O.done = true;
    return { value: m, done: false };
  }
  if ("" + m[0] === "") R.lastIndex = E.radvance(S, [R.lastIndex, O.unicode], E);
  return { value: m, done: false };
}
// (0038) A proxy's [[Call]] and [[Construct]] whose handler's trap is read
// by a call (a getter) or is no function: `O` the proxy, `a` its handler,
// its target, then `this` and the arguments (the `new.target`).
function proxyApply(O, a, E) {
  const h = a[0], t = a[1], f = h.apply;
  if (f === undefined || f === null) return E.R.apply(t, a[2], a[3]);
  if (typeof f !== "function") throw new E.TypeError("(intermediate value) is not a function");
  return f.call(h, t, a[2], a[3]);
}
function proxyConstruct(O, a, E) {
  const h = a[0], t = a[1], f = h.construct;
  if (f === undefined || f === null) return E.R.construct(t, a[2], a[3]);
  if (typeof f !== "function") throw new E.TypeError("(intermediate value) is not a function");
  const r = f.call(h, t, a[2], a[3]);
  if (r === null || (typeof r !== "object" && typeof r !== "function")) throw new E.TypeError("proxy [[Construct]] must return an object");
  return r;
}
// (0039) `Promise.all`, `allSettled`, `race` and `any` of a script's
// iterable (a generator, an object of its own `[Symbol.iterator]`): stepped
// as `for … of` steps it (each `next()` a call), what that throws the
// promise's rejection (`E.reject` on `O`), then the VM's own combinator
// (`E.f` on `O`) of what it gave.
function promiseIterable(O, a, E) {
  const items = [];
  try {
    for (const v of a[0]) items.push(v);
  } catch (e) {
    return E.R.apply(E.reject, O, [e]);
  }
  return E.R.apply(E.f, O, [items]);
}
// (0039) A string method called on what is no string (`.call(o)`): its
// `this` converted by ToString (an object's own conversions, calls), then
// the method (`E.f`) on that string.
function stringMethod(O, a, E) {
  if (O === null || O === undefined) throw new E.TypeError("String.prototype." + E.m + " called on null or undefined");
  const S = `${O}`;
  return E.R.apply(E.f, S, a);
}
// (0040) An iterator result whose `done` or `value` a getter (or a
// proxy's trap) reads: read as JavaScript reads it, as a plain result:
// `done`, then `value` when not done (`a[1]` 0), when done (1: a sync
// `yield*`'s, the result itself its value when not done, as it yields
// it), or both (2: an async generator's `yield*`).
function iterResultRead(O, a, E) {
  const r = a[0];
  const done = !!r.done;
  if (a[1] === 1) return { value: done ? r.value : r, done };
  if (done && a[1] === 0) return { value: undefined, done };
  return { value: r.value, done };
}
