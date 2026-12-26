//! (0025) `structuredClone(v)`: a deep copy, as the structured clone
//! algorithm makes it. Objects (a class's instances too) become plain
//! objects with their own enumerable properties (getters run, as calls of
//! the loop), arrays keep their holes, Maps and Sets their entries, errors
//! their kind, `message`, `stack` and `cause`; sharing and cycles are kept.
//! Functions, symbols, promises and the like are a `DataCloneError`.

use std::sync::Arc;

use indexmap::IndexMap;

use super::tasks::{Own, Pending, Prop, Step};
use crate::error::{Result, ZapcodeError};
use crate::sandbox::MAX_VALUE_DEPTH;
use crate::value::{ArrayRef, MapRef, ObjectData, ObjectRef, Value};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
enum Frame {
    Obj { dst: ObjectRef, own: Own },
    Arr { src: ArrayRef, dst: ArrayRef, next: usize },
    Map { entries: Vec<(Value, Value)>, dst: MapRef, next: usize },
    Cause { dst: ObjectRef, cause: Option<Value> },
    /// (0038) A slow array's own properties, into its copy's.
    Slow { dst: ArrayRef, own: Own },
    /// (0044) A host object node clones by its own code (one
    /// `markTransferMode` made cloneable: a `Blob`, a `CryptoKey`, a
    /// `DOMException`): the host's `clone(src)` gives `{ data,
    /// deserializeInfo }` (stage 0), `data` is cloned (1), then the host's
    /// `deserialize(dst, info, copy)` makes `dst` what it says (2, 3).
    Host { src: Value, dst: ObjectRef, stage: u8, info: Value, data: Value },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct CloneTask {
    root: Option<Value>,
    out: Value,
    /// What has been copied (originals, then their copies).
    seen: Vec<(Value, Value)>,
    stack: Vec<Frame>,
    /// The key whose getter runs.
    pending: Option<Arc<str>>,
    /// (0044) The top `Host` frame's call runs.
    #[serde(default)]
    host_wait: bool,
    /// (0044) The buffers moved into the copy, detached when it is made.
    #[serde(default)]
    detach: Vec<Value>,
}

/// (0044) The host's hooks (the prelude's `__cloneHooks`: `modes`, a
/// WeakMap of what `markTransferMode` marked; `clone`; `deserialize`).
fn hooks(vm: &super::Vm) -> Option<ObjectRef> {
    match vm.host_global("__cloneHooks") {
        Some(Value::Object(h)) => Some(h),
        _ => None,
    }
}

/// (0044) What `markTransferMode` made `v`: 1 cloneable, 2 transferable,
/// 0 neither (the host's unsupported type), 3 a native handle (its clones
/// share it); `None` unmarked. A `DOMException` the VM made (an error of
/// the host's view) is cloneable as the host's are.
pub(crate) fn transfer_mode(vm: &super::Vm, v: &Value) -> Option<i64> {
    if let Value::Object(o) = v {
        if (o.borrow().symbol(crate::value::DOM_MARK).is_some() || o.borrow().symbol(crate::value::HOST_VIEW).is_some()) && o.is_error() {
            return Some(1);
        }
    }
    let h = hooks(vm)?;
    let Some(Value::Map(m)) = h.borrow().get("modes").cloned() else { return None };
    let mode = m.borrow().get(v);
    match mode {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

/// (0044) node's error for what it marked as no clone's.
pub(crate) fn unsupported() -> ZapcodeError {
    dom_exception("DataCloneError", "Cannot clone object of unsupported type.", 25)
}

/// V8's error for what cannot be cloned.
pub(crate) fn data_clone_error(what: &str) -> ZapcodeError {
    let e = super::builtins::make_error("Error", &format!("{what} could not be cloned."));
    if let Value::Object(o) = &e {
        let mut b = o.borrow_mut();
        b.insert(Arc::from("name"), Value::String(Arc::from("DataCloneError")));
        b.hide(Arc::from("name"));
        b.insert(Arc::from("code"), Value::Int(25));
        b.hide(Arc::from("code"));
        b.set_symbol(Arc::from(crate::value::DOM_MARK), Value::Bool(true));
    }
    ZapcodeError::Thrown(e)
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Array(x), Value::Array(y)) => x.ptr_eq(y),
        (Value::Object(x), Value::Object(y)) => x.ptr_eq(y),
        (Value::Map(x), Value::Map(y)) => x.ptr_eq(y),
        _ => false,
    }
}

impl CloneTask {
    pub(crate) fn new(v: Value) -> CloneTask {
        CloneTask { root: Some(v), out: Value::Undefined, seen: Vec::new(), stack: Vec::new(), pending: None, host_wait: false, detach: Vec::new() }
    }

    /// (0032) `from` moved into the copy as `to` (a `transfer` list's).
    pub(crate) fn transfer(&mut self, from: Value, to: Value) {
        self.detach.push(from.clone());
        self.seen.push((from, to));
    }

    /// (0045) `from` as `to` in the copy (what the host moves itself).
    pub(crate) fn map(&mut self, from: Value, to: Value) {
        self.seen.push((from, to));
    }

    /// (0032) Whether `b` is in the transfer list already.
    pub(crate) fn transferred(&self, b: &Value) -> bool {
        self.seen.iter().any(|(s, _)| same(s, b))
    }

    pub(crate) fn collect(&self, out: &mut Vec<Value>) {
        out.extend(self.root.iter().cloned());
        out.push(self.out.clone());
        for (a, b) in &self.seen {
            out.extend([a.clone(), b.clone()]);
        }
        out.extend(self.detach.iter().cloned());
        for f in &self.stack {
            if let Frame::Host { src, dst, info, data, .. } = f {
                out.extend([src.clone(), Value::Object(dst.clone()), info.clone(), data.clone()]);
            }
        }
    }

    /// The copy of `v` (a container made now, filled as the frames go).
    fn visit(&mut self, vm: &mut super::Vm, v: Value) -> Result<Value> {
        if let Some((_, c)) = self.seen.iter().find(|(s, _)| same(s, &v)) {
            return Ok(c.clone());
        }
        if self.stack.len() >= MAX_VALUE_DEPTH {
            return Err(ZapcodeError::NestingLimitExceeded(MAX_VALUE_DEPTH));
        }
        let copy = match &v {
            Value::Undefined | Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) | Value::String(_) | Value::BigInt(_) => return Ok(v),
            Value::Hole => return Ok(Value::Hole),
            Value::Symbol(_) => return Err(data_clone_error(&v.to_js_string())),
            Value::Function(_) | Value::BuiltinMethod { .. } => return Err(data_clone_error(&v.to_js_string())),
            // (0044) V8's words for it.
            Value::Generator(_) => return Err(data_clone_error("[object Generator]")),
            // (0038) A slow one's own enumerable properties, its getters run
            // on it (V8's sparse array): into a slow one as long.
            Value::Array(a) if Own::of_array(&v, false).is_some() => {
                let dst = ArrayRef::from(Vec::new());
                dst.make_slow();
                dst.set_slow_len(a.len(), true);
                let own = Own::of_array(&v, false).expect("a slow array");
                self.stack.push(Frame::Slow { dst: dst.clone(), own });
                Value::Array(dst)
            }
            Value::Array(a) => {
                let dst = ArrayRef::from(Vec::with_capacity(a.len()));
                self.stack.push(Frame::Arr { src: a.clone(), dst: dst.clone(), next: 0 });
                Value::Array(dst)
            }
            // (0029) A WeakMap or WeakSet can't be.
            Value::Map(m) if m.borrow().weak => return Err(data_clone_error(if m.borrow().is_set { "#<WeakSet>" } else { "#<WeakMap>" })),
            Value::Map(m) => {
                let is_set = m.borrow().is_set;
                let Value::Map(dst) = Value::new_map(is_set) else { unreachable!() };
                let entries: Vec<(Value, Value)> = m.borrow().entries().cloned().collect();
                self.stack.push(Frame::Map { entries, dst: dst.clone(), next: 0 });
                Value::Map(dst)
            }
            // (0037) A proxy can't be (V8's words for its target; a revoked one's `null`).
            Value::Object(_) if super::ext::proxy_of(&v).is_some() => {
                return Err(data_clone_error(&match super::ext::proxy_of(&v) {
                    Some((t, Some(_))) => super::proxy::shown(&t),
                    _ => "null".to_string(),
                }));
            }
            // (0044) What the host marked (node's `markTransferMode`): its
            // own clone, or none (transferable only, or of no clone).
            Value::Object(o) if transfer_mode(vm, &v).is_some() => match transfer_mode(vm, &v) {
                Some(1) => {
                    let dst = if o.is_error() {
                        match super::builtins::make_error("Error", "") {
                            Value::Object(e) => {
                                e.borrow_mut().remove("message");
                                // (V8's accessor, its host's to set.)
                                e.define_stack(None, Some(Value::Undefined));
                                e
                            }
                            _ => unreachable!(),
                        }
                    } else {
                        ObjectRef::new(ObjectData::new(IndexMap::new(), None))
                    };
                    self.stack.push(Frame::Host { src: v.clone(), dst: dst.clone(), stage: 0, info: Value::Undefined, data: Value::Undefined });
                    Value::Object(dst)
                }
                Some(2) => return Err(dom_exception("DataCloneError", "Object that needs transfer was found in message but not listed in transferList", 25)),
                // (A native handle the host shares with its clone.)
                Some(3) => return Ok(v.clone()),
                _ => return Err(unsupported()),
            },
            Value::Object(o) => {
                // (0044) A `URL`, `URLSearchParams`: the host's of no clone.
                // An `arguments`, an `Intl` object, a `WeakRef`, a
                // `FinalizationRegistry`: V8's error. A wrapper: of its value.
                match o.borrow().ext() {
                    Some(crate::value::Ext::Url { .. } | crate::value::Ext::Params { .. }) => return Err(unsupported()),
                    Some(crate::value::Ext::Arguments) => return Err(data_clone_error("#<Object>")),
                    Some(crate::value::Ext::Intl(i)) => return Err(data_clone_error(&format!("#<{}>", i.kind_name()))),
                    Some(crate::value::Ext::WeakRef(_)) => return Err(data_clone_error("#<WeakRef>")),
                    Some(crate::value::Ext::Registry(_)) => return Err(data_clone_error("#<FinalizationRegistry>")),
                    _ => {}
                }
                let boxed = match o.borrow().ext() {
                    Some(crate::value::Ext::Boxed(p)) if !matches!(p, Value::Symbol(_)) => Some(p.clone()),
                    _ => None,
                };
                if let Some(p) = boxed {
                    let c = super::builtins::boxed(p, None);
                    vm.tracker.track_allocation(&vm.limits)?;
                    self.seen.push((v, c.clone()));
                    return Ok(c);
                }
                if o.borrow().class().is_some() || o.borrow().bound().is_some() {
                    return Err(data_clone_error(&v.to_js_string()));
                }
                // (0026) A `Date` (the host's, a class holding its time in a hidden `t`).
                let date = match (o.borrow().proto.clone(), crate::value::date_value(o)) {
                    (Some(Value::Object(p)), Some(t)) => Some((p, t)),
                    _ => None,
                };
                if let Some((p, t)) = date {
                    let dst = ObjectRef::new(ObjectData::new(IndexMap::new(), Some(Value::Object(p))));
                    dst.borrow_mut().set_symbol(Arc::from(crate::value::HOST_VIEW), if t.fract() == 0.0 && t.abs() < 9e15 { Value::Int(t as i64) } else { Value::Float(t) });
                    Value::Object(dst)
                } else if super::binary::is_detached(&v) || super::binary::view_detached(&v) {
                    // (0032) What a transfer left.
                    return Err(data_clone_error("An ArrayBuffer is detached and"));
                } else if let Some(c) = vm.clone_special(o)? {
                    c
                } else if o.is_error() {
                    // (0044) V8's: of the kinds it knows (`AggregateError` none).
                    let name = match o.lookup_data("name") {
                        Some(Value::String(n)) if matches!(n.as_ref(), "EvalError" | "RangeError" | "ReferenceError" | "SyntaxError" | "TypeError" | "URIError") => n.to_string(),
                        _ => "Error".to_string(),
                    };
                    let message = match o.borrow().get("message") {
                        Some(m) => m.to_js_string(),
                        None => String::new(),
                    };
                    let e = super::builtins::make_error(&name, &message);
                    let Value::Object(dst) = &e else { unreachable!() };
                    if o.borrow().get("message").is_none() {
                        dst.borrow_mut().remove("message");
                    }
                    if o.borrow().has_own("stack") {
                        let accessor = o.borrow().accessor("stack").is_some();
                        let st = if accessor { o.stack_value() } else { o.borrow().get("stack").cloned().unwrap_or_default() };
                        dst.define_stack(None, Some(st));
                    }
                    self.stack.push(Frame::Cause { dst: dst.clone(), cause: o.borrow().get("cause").cloned() });
                    e
                } else {
                    match o.borrow().kind() {
                        crate::value::ObjectKind::Promise => return Err(data_clone_error("#<Promise>")),
                        crate::value::ObjectKind::Iterator(_) => return Err(data_clone_error("#<Object>")),
                        crate::value::ObjectKind::Builtin(_) => {}
                        _ => {}
                    }
                    let dst = ObjectRef::new(ObjectData::new(IndexMap::new(), None));
                    self.stack.push(Frame::Obj { dst: dst.clone(), own: Own::new_listing(o.clone()) });
                    Value::Object(dst)
                }
            }
            other => return Err(data_clone_error(&other.to_js_string())),
        };
        vm.tracker.track_allocation(&vm.limits)?;
        self.seen.push((v, copy.clone()));
        Ok(copy)
    }

    pub(crate) fn step(&mut self, vm: &mut super::Vm, mut input: Option<Value>) -> Result<Step> {
        if let Some(root) = self.root.take() {
            self.out = self.visit(vm, root)?;
        }
        // (0044) What the host's `clone` gave (its data then cloned), or
        // its `deserialize` returned (done).
        if std::mem::take(&mut self.host_wait) {
            let r = input.take().unwrap_or_default();
            let mut gave = None;
            if let Some(Frame::Host { stage, info, .. }) = self.stack.last_mut() {
                if *stage == 0 {
                    let (data, i) = match &r {
                        Value::Object(o) => (o.borrow().get("data").cloned().unwrap_or_default(), o.borrow().get("deserializeInfo").cloned().unwrap_or_default()),
                        _ => (Value::Undefined, Value::Undefined),
                    };
                    *info = i;
                    *stage = 1;
                    gave = Some(data);
                } else {
                    self.stack.pop();
                }
            }
            if let Some(data) = gave {
                let c = self.visit(vm, data)?;
                // (Under the frames of its data's containers, if any.)
                let at = self.stack.iter().rposition(|f| matches!(f, Frame::Host { stage: 1, .. }));
                if let Some(Frame::Host { data, .. }) = at.and_then(|i| self.stack.get_mut(i)) {
                    *data = c;
                }
            }
        }
        if let Some(k) = self.pending.take() {
            // The frame of the object whose getter it was is on top.
            let dst = match self.stack.last() {
                Some(Frame::Obj { dst, .. }) => Some(dst.clone()),
                Some(Frame::Slow { dst, .. }) => dst.slow(),
                _ => None,
            };
            let c = self.visit(vm, input.unwrap_or_default())?;
            if let Some(dst) = dst {
                let old = dst.insert(k, c);
                drop(old);
            }
        }
        loop {
            let Some(top) = self.stack.last_mut() else {
                for b in std::mem::take(&mut self.detach) {
                    super::binary::detach(&b);
                }
                return Ok(Step::Done(vec![std::mem::take(&mut self.out)]));
            };
            match top {
                Frame::Obj { dst, own } => match own.next_prop() {
                    Some((k, Prop::Value(v))) => {
                        let dst = dst.clone();
                        let c = self.visit(vm, v)?;
                        let old = dst.insert(k, c);
                        drop(old);
                    }
                    Some((k, Prop::Getter(g))) => {
                        let this = own.object();
                        self.pending = Some(k);
                        return Ok(Step::Call(Pending::new(g, this, Vec::new())));
                    }
                    None => {
                        self.stack.pop();
                    }
                },
                Frame::Slow { dst, own } => match own.next_prop() {
                    Some((k, Prop::Value(v))) => {
                        let dst = dst.clone();
                        let c = self.visit(vm, v)?;
                        if let Some(p) = dst.slow() {
                            let old = p.insert(k, c);
                            drop(old);
                        }
                    }
                    Some((k, Prop::Getter(g))) => {
                        let this = own.object();
                        self.pending = Some(k);
                        return Ok(Step::Call(Pending::new(g, this, Vec::new())));
                    }
                    None => {
                        self.stack.pop();
                    }
                },
                Frame::Arr { src, dst, next } => {
                    if *next < src.borrow().len() {
                        let v = src.borrow()[*next].clone();
                        *next += 1;
                        let dst = dst.clone();
                        let c = self.visit(vm, v)?;
                        dst.push(c);
                    } else {
                        // (0044) Then its own enumerable properties, as V8's.
                        let props = src.props().filter(|p| p.borrow().enumerable().next().is_some());
                        let dst = dst.clone();
                        self.stack.pop();
                        if let Some(p) = props {
                            let d = dst.borrow_mut().props_mut();
                            self.stack.push(Frame::Obj { dst: d, own: Own::new_listing(p) });
                        }
                    }
                }
                Frame::Map { entries, dst, next } => {
                    if *next < entries.len() {
                        let (k, v) = entries[*next].clone();
                        *next += 1;
                        let dst = dst.clone();
                        let ck = self.visit(vm, k)?;
                        let cv = self.visit(vm, v)?;
                        let old = dst.borrow_mut().insert(ck, cv);
                        drop(old);
                    } else {
                        self.stack.pop();
                    }
                }
                Frame::Host { src, dst, stage, info, data } => {
                    let Some(h) = hooks(vm) else {
                        return Err(unsupported());
                    };
                    let (call, args) = match *stage {
                        0 => ("clone", vec![src.clone()]),
                        _ => {
                            *stage = 2;
                            ("deserialize", vec![Value::Object(dst.clone()), info.clone(), data.clone()])
                        }
                    };
                    let f = h.borrow().get(call).cloned().unwrap_or_default();
                    self.host_wait = true;
                    return Ok(Step::Call(Pending::new(f, Value::Object(h.clone()), args)));
                }
                Frame::Cause { dst, cause } => match cause.take() {
                    Some(c) => {
                        let dst = dst.clone();
                        let cc = self.visit(vm, c)?;
                        let mut d = dst.borrow_mut();
                        d.insert(Arc::from("cause"), cc);
                        d.hide(Arc::from("cause"));
                    }
                    None => {
                        self.stack.pop();
                    }
                },
            }
        }
    }
}

/// (0025) A `DOMException` named `name` (`atob`'s `InvalidCharacterError`).
pub(crate) fn dom_exception(name: &str, message: &str, code: i64) -> ZapcodeError {
    let e = super::builtins::make_error("Error", message);
    if let Value::Object(o) = &e {
        let mut b = o.borrow_mut();
        b.insert(Arc::from("name"), Value::String(Arc::from(name)));
        b.hide(Arc::from("name"));
        b.insert(Arc::from("code"), Value::Int(code));
        b.hide(Arc::from("code"));
        // (0031) The host's `DOMException`, as node throws.
        b.set_symbol(Arc::from(crate::value::DOM_MARK), Value::Bool(true));
    }
    ZapcodeError::Thrown(e)
}

/// (0025) `atob`'s and `btoa`'s error.
pub(crate) fn invalid_character() -> ZapcodeError {
    dom_exception("InvalidCharacterError", "Invalid character", 5)
}
