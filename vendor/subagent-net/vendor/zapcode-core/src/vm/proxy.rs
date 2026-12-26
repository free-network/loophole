//! (0026) A proxy's other traps: `ownKeys`, `getOwnPropertyDescriptor`,
//! `defineProperty`, `getPrototypeOf`, `setPrototypeOf`, `isExtensible` and
//! `preventExtensions`, called where JavaScript calls them (`Object.keys`,
//! `entries`, `values`, `getOwnPropertyNames`, spread, `JSON.stringify`,
//! `for … in`, `Object.getOwnPropertyDescriptor(s)`, `hasOwnProperty`,
//! `Object.defineProperty`, an assignment without a `set` trap,
//! `Object.getPrototypeOf`, `instanceof`, `Reflect`'s), in its order, with
//! the invariants it checks (V8's messages). Each trap is a call of the loop
//! (it may suspend): the work waits in a `Task::Proxy`.
//!
//! What lists a proxy's properties and reads them (spread, `entries`,
//! `JSON.stringify`) first makes a plain object of them, read as
//! JavaScript reads them (`ownKeys`, then each key's descriptor, then the
//! value of each enumerable one through `get`), and goes on with that.

use std::sync::Arc;

use indexmap::IndexMap;

use super::tasks::{Pending, Step, Task};
use super::{builtins, ext, objects, Got, Vm};
use crate::error::{Result, ZapcodeError};
use crate::value::{ObjectRef, Value};

/// `v`'s target and handler, if it is a proxy whose handler has one of
/// `traps` (`Err`: a revoked proxy), (0037) or whose target is a proxy too.
pub(crate) fn with_traps(v: &Value, traps: &[&str]) -> Option<std::result::Result<(Value, Value), ()>> {
    let (target, handler) = ext::proxy_of(v)?;
    let Some(handler) = handler else { return Some(Err(())) };
    (traps.iter().any(|t| ext::trap(&handler, t).is_some()) || ext::proxy_of(&target).is_some() || odd_handler(&handler)).then_some(Ok((target, handler)))
}

/// Whether `v` is a proxy that needs this module (a listing trap).
pub(crate) fn listed_by_traps(v: &Value) -> bool {
    // (0028) And a `get` trap: the values are read through it (checked).
    let Some((target, Some(handler))) = ext::proxy_of(v) else { return false };
    if ["ownKeys", "getOwnPropertyDescriptor", "get"].iter().any(|t| ext::trap(&handler, t).is_some()) || odd_handler(&handler) {
        return true;
    }
    // (0037) Without them, of a plain object (a getter's receiver the
    // proxy) or of a proxy (its traps), not of an array.
    let plain = matches!(&target, Value::Object(o) if o.borrow().ext().is_none());
    (plain || ext::proxy_of(&target).is_some()) && !matches!(ext::unwrap_proxy(v), Value::Array(_))
}

fn key_text(k: &Value) -> String {
    match k {
        Value::Symbol(_) => k.to_js_string(),
        _ => k.to_js_string(),
    }
}

fn same_key(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Symbol(x), Value::Symbol(y)) => x == y,
        (Value::Symbol(_), _) | (_, Value::Symbol(_)) => false,
        _ => a.to_js_string() == b.to_js_string(),
    }
}

/// A target's own keys (strings, then symbols), as `Reflect.ownKeys` lists them.
fn own_keys(target: &Value) -> Vec<Value> {
    match target {
        Value::Object(o) => {
            let b = o.borrow();
            let mut k: Vec<Value> = b.iter().map(|(k, _)| Value::String(k.clone())).collect();
            k.extend(b.own_symbols().into_iter().map(Value::Symbol));
            k
        }
        Value::Array(a) => {
            let mut k: Vec<Value> = a.own_keys().into_iter().map(Value::String).collect();
            k.push(Value::String(Arc::from("length")));
            k
        }
        v => builtins::own_data_entries(v).into_iter().map(|(k, _)| Value::String(k)).collect(),
    }
}

/// A field of a descriptor object (`undefined` when it has none).
fn field(desc: &Value, k: &str) -> Option<Value> {
    match desc {
        Value::Object(o) => o.borrow().get(k).cloned(),
        _ => None,
    }
}

fn truthy(v: Option<Value>) -> bool {
    v.is_some_and(|v| v.is_truthy())
}

/// A descriptor as `Object.getOwnPropertyDescriptor` gives one: complete.
fn complete(desc: &Value) -> Value {
    let mut m: IndexMap<Arc<str>, Value> = IndexMap::new();
    let accessor = field(desc, "get").is_some() || field(desc, "set").is_some();
    if accessor {
        m.insert(Arc::from("get"), field(desc, "get").unwrap_or_default());
        m.insert(Arc::from("set"), field(desc, "set").unwrap_or_default());
    } else {
        m.insert(Arc::from("value"), field(desc, "value").unwrap_or_default());
        m.insert(Arc::from("writable"), Value::Bool(truthy(field(desc, "writable"))));
    }
    m.insert(Arc::from("enumerable"), Value::Bool(truthy(field(desc, "enumerable"))));
    m.insert(Arc::from("configurable"), Value::Bool(truthy(field(desc, "configurable"))));
    Value::object(m)
}

/// (0037) IsCompatiblePropertyDescriptor: whether `desc` (its fields as
/// given) could be applied to `current` (a complete descriptor, or
/// `undefined`) of an object `extensible` or not.
pub(crate) fn compatible(extensible: bool, desc: &Value, current: &Value) -> bool {
    if matches!(current, Value::Undefined) {
        return extensible;
    }
    if truthy(field(current, "configurable")) {
        return true;
    }
    if field(desc, "configurable").is_some_and(|c| c.is_truthy()) {
        return false;
    }
    if let Some(e) = field(desc, "enumerable") {
        if e.is_truthy() != truthy(field(current, "enumerable")) {
            return false;
        }
    }
    let desc_accessor = field(desc, "get").is_some() || field(desc, "set").is_some();
    let desc_data = field(desc, "value").is_some() || field(desc, "writable").is_some();
    let current_accessor = field(current, "get").is_some() || field(current, "set").is_some();
    if (desc_accessor || desc_data) && desc_accessor != current_accessor {
        return false;
    }
    let same = |k: &str| field(desc, k).is_none_or(|v| super::same_value(&v, &field(current, k).unwrap_or_default()));
    if current_accessor {
        return same("get") && same("set");
    }
    if !truthy(field(current, "writable")) {
        if field(desc, "writable").is_some_and(|w| w.is_truthy()) {
            return false;
        }
        return same("value");
    }
    true
}

fn type_error(m: String) -> ZapcodeError {
    ZapcodeError::TypeError(m)
}

/// What keys a listing gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Keys {
    /// `Object.keys`: its enumerable string keys.
    Enumerable,
    /// `Object.getOwnPropertyNames`.
    Names,
    /// `Object.getOwnPropertySymbols`.
    Symbols,
    /// `Reflect.ownKeys`.
    All,
    /// `for … in`: its enumerable string keys, then its target's chain's.
    ForIn,
}

/// What a read listing makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum View {
    /// `Object.entries`.
    Entries,
    /// `Object.values`.
    Values,
    /// Spread, `Object.assign`'s source: a plain object (symbols too).
    Spread,
    /// `JSON.stringify`: a plain object (the descriptors all read first).
    Json,
    /// `Object.getOwnPropertyDescriptors`.
    Descriptors,
}

/// What a descriptor is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Ask {
    Descriptor,
    HasOwn,
    IsEnumerable,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) enum Op {
    Keys(Keys),
    View(View),
    Describe { key: Value, ask: Ask },
    Define { key: Value, desc: Value, reflect: bool },
    /// An assignment without a `set` trap: `[[DefineOwnProperty]]`.
    Assign {
        key: Value,
        value: Value,
        /// (0028) `Reflect.set(t, k, v, proxy)`: what it gives is whether it
        /// held (not a `TypeError`).
        #[serde(default)]
        reflect: bool,
    },
    /// `[[GetPrototypeOf]]`, then: `None` the prototype, `Some(p)` whether
    /// `p` is on the chain from there (`instanceof`).
    GetProto { on_chain: Option<Value> },
    SetProto { proto: Value, reflect: bool },
    IsExtensible,
    /// (0036) `Object.isFrozen` (3) and `isSealed` (2): its `isExtensible`
    /// trap, then its target's properties.
    IsClosed(u8),
    PreventExtensions { reflect: bool },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ProxyTask {
    proxy: Value,
    target: Value,
    handler: Value,
    op: Op,
    stage: u8,
    keys: Vec<Value>,
    i: usize,
    /// The keys found enumerable (or, for descriptors, all with theirs).
    found: Vec<(Value, Value)>,
    out: Vec<(Value, Value)>,
    /// (0028) The descriptor an assignment's `defineProperty` trap was given.
    #[serde(default)]
    assign_desc: Option<Value>,
    /// (0028) The keys object rest leaves out (`{ a, ...rest } = proxy`).
    #[serde(default)]
    except: Vec<Value>,
    /// (0037) The built-in it is the work of, as V8 names its frame
    /// (`Function.keys`): below its traps' frames, above an error it throws.
    #[serde(default)]
    pub(crate) shown: Option<Arc<str>>,
}

impl ProxyTask {
    pub(crate) fn new(proxy: Value, target: Value, handler: Value, op: Op) -> Task {
        Task::Proxy(Box::new(ProxyTask { proxy, target, handler, op, stage: 0, keys: Vec::new(), i: 0, found: Vec::new(), out: Vec::new(), assign_desc: None, except: Vec::new(), shown: None }))
    }

    pub(crate) fn collect(&self, out: &mut Vec<Value>) {
        out.extend([self.proxy.clone(), self.target.clone(), self.handler.clone()]);
        out.extend(self.assign_desc.iter().cloned());
        out.extend(self.keys.iter().cloned());
        for (k, v) in self.found.iter().chain(&self.out) {
            out.extend([k.clone(), v.clone()]);
        }
        match &self.op {
            Op::Describe { key, .. } => out.push(key.clone()),
            Op::Define { key, desc, .. } => out.extend([key.clone(), desc.clone()]),
            Op::Assign { key, value, .. } => out.extend([key.clone(), value.clone()]),
            Op::GetProto { on_chain } => out.extend(on_chain.iter().cloned()),
            Op::SetProto { proto, .. } => out.push(proto.clone()),
            _ => {}
        }
    }

    fn call(&self, trap: &str, args: Vec<Value>) -> Option<Step> {
        ext::trap(&self.handler, trap).map(|f| Step::Call(Pending::new(f, self.handler.clone(), args)))
    }

    /// (0037) The target a proxy too: the generic function of `trap`'s
    /// internal method called (its trap or the target's, checked there).
    fn inner(&self, vm: &mut Vm, trap: &str, args: Vec<Value>) -> Result<Option<Step>> {
        if !self.nested() {
            return Ok(None);
        }
        let mut a = vec![self.handler.clone(), self.target.clone()];
        a.extend(args);
        let (f, call_args) = vm.proxy_generic(internal_fn(trap), self.proxy.clone(), a)?;
        Ok(Some(Step::Call(Pending::new(f, Value::Undefined, call_args))))
    }

    /// (0037) Whether its target is a proxy too.
    fn nested(&self) -> bool {
        // (0038) Or its handler's traps read by calls (or no functions).
        ext::proxy_of(&self.target).is_some() || odd_handler(&self.handler)
    }

    /// Whether the keys asked for take descriptors (not names only).
    fn wants_descriptors(&self) -> bool {
        !matches!(self.op, Op::Keys(Keys::Names | Keys::Symbols | Keys::All))
    }

    /// Whether the listing takes symbol keys.
    fn takes_symbols(&self) -> bool {
        matches!(self.op, Op::View(View::Spread | View::Descriptors))
    }

    pub(crate) fn step(&mut self, vm: &mut Vm, input: Option<Value>) -> Result<Step> {
        match self.op.clone() {
            Op::Keys(_) | Op::View(_) => self.listing(vm, input),
            Op::Describe { key, ask } => {
                let desc = match self.stage {
                    0 => {
                        self.stage = 1;
                        if let Some(step) = self.inner(vm, "getOwnPropertyDescriptor", vec![key.clone()])? {
                            return Ok(step);
                        }
                        if let Some(call) = self.call("getOwnPropertyDescriptor", vec![self.target.clone(), key.clone()]) {
                            return Ok(call);
                        }
                        objects::descriptor(&self.target, &key)
                    }
                    _ if self.nested() => input.unwrap_or_default(),
                    _ => self.checked_descriptor(&key, input.unwrap_or_default())?,
                };
                Ok(Step::Done(vec![match ask {
                    Ask::Descriptor if matches!(desc, Value::Undefined) => Value::Undefined,
                    Ask::Descriptor => complete(&desc),
                    Ask::HasOwn => Value::Bool(!matches!(desc, Value::Undefined)),
                    Ask::IsEnumerable => Value::Bool(truthy(field(&desc, "enumerable"))),
                }]))
            }
            Op::Define { key, desc, reflect } => match self.stage {
                0 => {
                    self.stage = 1;
                    if let Some(step) = self.inner(vm, "defineProperty", vec![key.clone(), desc.clone()])? {
                        return Ok(step);
                    }
                    match self.call("defineProperty", vec![self.target.clone(), key.clone(), desc.clone()]) {
                        Some(call) => Ok(call),
                        None => {
                            let r = objects::define_property(&self.target, &key, &desc);
                            match (r, reflect) {
                                (Ok(()), true) => Ok(Step::Done(vec![Value::Bool(true)])),
                                (Ok(()), false) => Ok(Step::Done(vec![self.proxy.clone()])),
                                (Err(ZapcodeError::TypeError(_)), true) => Ok(Step::Done(vec![Value::Bool(false)])),
                                (Err(e), _) => Err(e),
                            }
                        }
                    }
                }
                _ => {
                    let ok = input.unwrap_or_default().is_truthy();
                    if !ok {
                        if reflect {
                            return Ok(Step::Done(vec![Value::Bool(false)]));
                        }
                        return Err(type_error(format!("'defineProperty' on proxy: trap returned falsish for property '{}'", key_text(&key))));
                    }
                    if !self.nested() {
                        self.check_define(&key, &desc)?;
                    }
                    Ok(Step::Done(vec![if reflect { Value::Bool(true) } else { self.proxy.clone() }]))
                }
            },
            Op::Assign { key, value, reflect } => match self.stage {
                0 => {
                    self.stage = 1;
                    // OrdinarySet on the proxy as receiver: its own property
                    // (a descriptor asked first), else a new one.
                    if let Some(step) = self.inner(vm, "getOwnPropertyDescriptor", vec![key.clone()])? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("getOwnPropertyDescriptor", vec![self.target.clone(), key.clone()]) {
                        return Ok(call);
                    }
                    let d = objects::descriptor(&self.target, &key);
                    self.assign_with(vm, &key, value, d, reflect)
                }
                1 => {
                    let d = if self.nested() { input.unwrap_or_default() } else { self.checked_descriptor(&key, input.unwrap_or_default())? };
                    self.assign_with(vm, &key, value, d, reflect)
                }
                _ => {
                    if !input.unwrap_or_default().is_truthy() {
                        if reflect {
                            return Ok(Step::Done(vec![Value::Bool(false)]));
                        }
                        return Err(type_error(format!("'defineProperty' on proxy: trap returned falsish for property '{}'", key_text(&key))));
                    }
                    // (0028) What it said yes to, checked as JavaScript checks it.
                    let desc = self.assign_desc.take().unwrap_or_default();
                    if !self.nested() {
                        self.check_define(&key, &desc)?;
                    }
                    Ok(Step::Done(vec![if reflect { Value::Bool(true) } else { self.proxy.clone() }]))
                }
            },
            Op::GetProto { on_chain } => {
                let p = match self.stage {
                    0 => {
                        self.stage = 1;
                        if let Some(step) = self.inner(vm, "getPrototypeOf", Vec::new())? {
                            return Ok(step);
                        }
                        if let Some(call) = self.call("getPrototypeOf", vec![self.target.clone()]) {
                            return Ok(call);
                        }
                        builtins::proto_value(&self.target)
                    }
                    _ if self.nested() => input.unwrap_or_default(),
                    _ => {
                        let p = input.unwrap_or_default();
                        if !matches!(p, Value::Object(_) | Value::Null | Value::Array(_) | Value::Function(_) | Value::Map(_)) {
                            return Err(type_error("'getPrototypeOf' on proxy: trap returned neither object nor null".to_string()));
                        }
                        if objects::is_closed(&self.target, 1) && !builtins::proto_value(&self.target).strict_eq(&p) {
                            return Err(type_error("'getPrototypeOf' on proxy: proxy target is non-extensible but the trap did not return its actual prototype".to_string()));
                        }
                        p
                    }
                };
                Ok(Step::Done(vec![match on_chain {
                    None => p,
                    Some(Value::Object(want)) => Value::Bool(match &p {
                        Value::Object(o) => o.same(&want) || super::inherits_from(&p, &want),
                        _ => false,
                    }),
                    Some(_) => Value::Bool(false),
                }]))
            }
            Op::SetProto { proto, reflect } => match self.stage {
                0 => {
                    self.stage = 1;
                    if let Some(step) = self.inner(vm, "setPrototypeOf", vec![proto.clone(), Value::Bool(false)])? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("setPrototypeOf", vec![self.target.clone(), proto.clone()]) {
                        return Ok(call);
                    }
                    let ok = match &self.target {
                        Value::Object(o) => builtins::set_proto(o, &proto).is_ok(),
                        _ => false,
                    };
                    Ok(Step::Done(vec![if reflect { Value::Bool(ok) } else { self.proxy.clone() }]))
                }
                _ => {
                    let ok = input.unwrap_or_default().is_truthy();
                    if !ok && !reflect {
                        return Err(type_error("'setPrototypeOf' on proxy: trap returned falsish for property 'undefined'".to_string()));
                    }
                    if ok && !self.nested() && objects::is_closed(&self.target, 1) && !builtins::proto_value(&self.target).strict_eq(&proto) {
                        return Err(type_error("'setPrototypeOf' on proxy: trap returned truish for setting a new prototype on the non-extensible proxy target".to_string()));
                    }
                    Ok(Step::Done(vec![if reflect { Value::Bool(ok) } else { self.proxy.clone() }]))
                }
            },
            Op::IsExtensible => match self.stage {
                0 => {
                    self.stage = 1;
                    if let Some(step) = self.inner(vm, "isExtensible", Vec::new())? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("isExtensible", vec![self.target.clone()]) {
                        return Ok(call);
                    }
                    Ok(Step::Done(vec![Value::Bool(!objects::is_closed(&self.target, 1))]))
                }
                _ => {
                    let r = input.unwrap_or_default().is_truthy();
                    let actual = !objects::is_closed(&self.target, 1);
                    if r != actual && !self.nested() {
                        return Err(type_error(format!("'isExtensible' on proxy: trap result does not reflect extensibility of proxy target (which is '{actual}')")));
                    }
                    Ok(Step::Done(vec![Value::Bool(r)]))
                }
            },
            Op::IsClosed(level) => match self.stage {
                0 => {
                    self.stage = 1;
                    if let Some(call) = self.call("isExtensible", vec![self.target.clone()]) {
                        return Ok(call);
                    }
                    Ok(Step::Done(vec![Value::Bool(objects::is_closed(&self.target, level))]))
                }
                _ => {
                    let r = input.unwrap_or_default().is_truthy();
                    let actual = !objects::is_closed(&self.target, 1);
                    if r != actual {
                        return Err(type_error(format!("'isExtensible' on proxy: trap result does not reflect extensibility of proxy target (which is '{actual}')")));
                    }
                    Ok(Step::Done(vec![Value::Bool(!r && objects::is_closed(&self.target, level))]))
                }
            },
            Op::PreventExtensions { reflect } => match self.stage {
                0 => {
                    self.stage = 1;
                    if let Some(step) = self.inner(vm, "preventExtensions", vec![Value::Bool(false)])? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("preventExtensions", vec![self.target.clone()]) {
                        return Ok(call);
                    }
                    objects::close(&self.target, 1);
                    Ok(Step::Done(vec![if reflect { Value::Bool(true) } else { self.proxy.clone() }]))
                }
                _ => {
                    let r = input.unwrap_or_default().is_truthy();
                    if r && !self.nested() && !objects::is_closed(&self.target, 1) {
                        return Err(type_error("'preventExtensions' on proxy: trap returned truish but the proxy target is extensible".to_string()));
                    }
                    if !r && !reflect {
                        return Err(type_error("'preventExtensions' on proxy: trap returned falsish".to_string()));
                    }
                    Ok(Step::Done(vec![if reflect { Value::Bool(r) } else { self.proxy.clone() }]))
                }
            },
        }
    }

    /// An assignment's define, knowing the property's descriptor `d`.
    fn assign_with(&mut self, vm: &mut Vm, key: &Value, value: Value, d: Value, reflect: bool) -> Result<Step> {
        let desc = if matches!(d, Value::Undefined) {
            let mut m: IndexMap<Arc<str>, Value> = IndexMap::new();
            m.insert(Arc::from("value"), value.clone());
            m.insert(Arc::from("writable"), Value::Bool(true));
            m.insert(Arc::from("enumerable"), Value::Bool(true));
            m.insert(Arc::from("configurable"), Value::Bool(true));
            Value::object(m)
        } else {
            if field(&d, "get").is_some() || field(&d, "set").is_some() || !truthy(field(&d, "writable")) {
                if reflect {
                    return Ok(Step::Done(vec![Value::Bool(false)]));
                }
                return Err(type_error(format!("Cannot assign to read only property '{}' of object '#<Object>'", key_text(key))));
            }
            let mut m: IndexMap<Arc<str>, Value> = IndexMap::new();
            m.insert(Arc::from("value"), value.clone());
            Value::object(m)
        };
        self.stage = 2;
        if let Some(step) = self.inner(vm, "defineProperty", vec![key.clone(), desc.clone()])? {
            return Ok(step);
        }
        match self.call("defineProperty", vec![self.target.clone(), key.clone(), desc.clone()]) {
            Some(call) => {
                self.assign_desc = Some(desc);
                Ok(call)
            }
            None => {
                objects::define_property(&self.target, key, &desc)?;
                Ok(Step::Done(vec![if reflect { Value::Bool(true) } else { self.proxy.clone() }]))
            }
        }
    }

    /// The invariants of a `defineProperty` trap that said yes.
    fn check_define(&self, key: &Value, desc: &Value) -> Result<()> {
        let target_desc = objects::descriptor(&self.target, key);
        let extensible = !objects::is_closed(&self.target, 1);
        let setting_nc = field(desc, "configurable").is_some_and(|c| !c.is_truthy());
        if matches!(target_desc, Value::Undefined) {
            if !extensible {
                return Err(type_error(format!("'defineProperty' on proxy: trap returned truish for adding property '{}'  to the non-extensible proxy target", key_text(key))));
            }
            if setting_nc {
                return Err(type_error(format!("'defineProperty' on proxy: trap returned truish for defining non-configurable property '{}' which is either non-existent or configurable in the proxy target", key_text(key))));
            }
        } else {
            // (0037) IsCompatiblePropertyDescriptor, and a non-configurable
            // writable property not made non-writable.
            if !compatible(extensible, desc, &target_desc) {
                return Err(type_error(format!("'defineProperty' on proxy: trap returned truish for adding property '{}'  that is incompatible with the existing property in the proxy target", key_text(key))));
            }
            if setting_nc && truthy(field(&target_desc, "configurable")) {
                return Err(type_error(format!("'defineProperty' on proxy: trap returned truish for defining non-configurable property '{}' which is either non-existent or configurable in the proxy target", key_text(key))));
            }
            let data = field(&target_desc, "get").is_none() && field(&target_desc, "set").is_none();
            if data && !truthy(field(&target_desc, "configurable")) && truthy(field(&target_desc, "writable")) && field(desc, "writable").is_some_and(|w| !w.is_truthy()) {
                return Err(type_error(format!("'defineProperty' on proxy: trap returned truish for defining non-configurable property '{}' which cannot be non-writable, unless there exists a corresponding non-configurable, non-writable own property of the target object.", key_text(key))));
            }
        }
        Ok(())
    }

    /// A `getOwnPropertyDescriptor` trap's result, checked.
    fn checked_descriptor(&self, key: &Value, r: Value) -> Result<Value> {
        let k = key_text(key);
        let target_desc = objects::descriptor(&self.target, key);
        match &r {
            Value::Undefined => {
                if !matches!(target_desc, Value::Undefined) {
                    if !truthy(field(&target_desc, "configurable")) {
                        return Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap returned undefined for property '{k}' which is non-configurable in the proxy target")));
                    }
                    if objects::is_closed(&self.target, 1) {
                        return Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap returned undefined for property '{k}' which exists in the non-extensible proxy target")));
                    }
                }
                Ok(Value::Undefined)
            }
            Value::Object(_) => {
                // (0037) IsCompatiblePropertyDescriptor of what it gave, completed.
                let extensible = !objects::is_closed(&self.target, 1);
                let result = complete(&r);
                if !compatible(extensible, &result, &target_desc) {
                    return Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap returned descriptor for property '{k}' that is incompatible with the existing property in the proxy target")));
                }
                if !truthy(field(&r, "configurable")) {
                    if matches!(target_desc, Value::Undefined) || truthy(field(&target_desc, "configurable")) {
                        return Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap reported non-configurability for property '{k}' which is either non-existent or configurable in the proxy target")));
                    }
                    if field(&r, "writable").is_some_and(|w| !w.is_truthy()) && truthy(field(&target_desc, "writable")) {
                        return Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap reported non-configurable and writable for property '{k}' which is non-configurable, non-writable in the proxy target")));
                    }
                }
                Ok(r)
            }
            _ => Err(type_error(format!("'getOwnPropertyDescriptor' on proxy: trap returned neither object nor undefined for property '{k}'"))),
        }
    }

    /// The `ownKeys` trap's result, checked: its keys.
    fn checked_keys(&self, r: Value) -> Result<Vec<Value>> {
        let items = match &r {
            Value::Array(a) => a.to_vec().into_iter().map(|v| if matches!(v, Value::Hole) { Value::Undefined } else { v }).collect::<Vec<_>>(),
            Value::Object(_) => r.iterable_items().unwrap_or_default(),
            _ => return Err(type_error("CreateListFromArrayLike called on non-object".to_string())),
        };
        let mut keys: Vec<Value> = Vec::new();
        for v in items {
            if !matches!(v, Value::String(_) | Value::Symbol(_)) {
                return Err(type_error(format!("{} is not a valid property name", v.to_js_string())));
            }
            if keys.iter().any(|k| same_key(k, &v)) {
                return Err(type_error("'ownKeys' on proxy: trap returned duplicate entries".to_string()));
            }
            keys.push(v);
        }
        let closed = objects::is_closed(&self.target, 1);
        let target_keys = own_keys(&self.target);
        for tk in &target_keys {
            let d = objects::descriptor(&self.target, tk);
            let nc = !matches!(d, Value::Undefined) && !truthy(field(&d, "configurable"));
            if (nc || closed) && !keys.iter().any(|k| same_key(k, tk)) {
                return Err(type_error(format!("'ownKeys' on proxy: trap result did not include '{}'", key_text(tk))));
            }
        }
        if closed && keys.iter().any(|k| !target_keys.iter().any(|t| same_key(t, k))) {
            return Err(type_error("'ownKeys' on proxy: trap returned extra keys but proxy target is non-extensible".to_string()));
        }
        Ok(keys)
    }

    /// The keys and values of a listing, one trap call at a time.
    fn listing(&mut self, vm: &mut Vm, input: Option<Value>) -> Result<Step> {
        loop {
            match self.stage {
                // The keys.
                0 => {
                    self.stage = 1;
                    if let Some(step) = self.inner(vm, "ownKeys", Vec::new())? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("ownKeys", vec![self.target.clone()]) {
                        return Ok(call);
                    }
                    self.keys = own_keys(&self.target);
                    self.stage = 2;
                }
                1 if self.nested() => {
                    self.keys = match input.clone().unwrap_or_default() {
                        Value::Array(a) => a.to_vec(),
                        _ => Vec::new(),
                    };
                    self.stage = 2;
                }
                1 => {
                    self.keys = self.checked_keys(input.clone().unwrap_or_default())?;
                    self.stage = 2;
                }
                // (0027) `for … in`: each key's descriptor asked as the loop
                // gets to it (an iterator over the keys, then the target's
                // chain's).
                // (0037) Its prototype asked (its `getPrototypeOf` trap,
                // or its target's when that is a proxy too) after its keys.
                2 if matches!(self.op, Op::Keys(Keys::ForIn)) && (ext::trap(&self.handler, "getPrototypeOf").is_some() || self.nested()) => {
                    self.stage = 7;
                    return Ok(Step::Call(Pending::new(super::builtin_method("Reflect", "getPrototypeOf"), Value::Undefined, vec![self.proxy.clone()])));
                }
                2 | 7 if matches!(self.op, Op::Keys(Keys::ForIn)) => {
                    let own: Vec<Value> = std::mem::take(&mut self.keys).into_iter().filter(|k| !matches!(k, Value::Symbol(_))).collect();
                    let mut keys = own.clone();
                    let proto = if self.stage == 7 { input.clone().unwrap_or_default() } else { builtins::proto_value(&self.target) };
                    for k in super::for_in_keys(&proto) {
                        if !keys.iter().any(|x| same_key(x, &k)) {
                            keys.push(k);
                        }
                    }
                    let mut d = crate::value::ObjectData::new(IndexMap::new(), None);
                    for (k, v) in [(ITER_PROXY, self.proxy.clone()), (ITER_INDEX, Value::Int(0)), ("keys", Value::array(keys)), ("own", Value::Int(own.len() as i64))] {
                        d.insert(Arc::from(k), v);
                        d.hide(Arc::from(k));
                    }
                    let state = Value::Object(ObjectRef::new(d));
                    let it = crate::value::IterState::custom(state, super::builtin_method("__proxy__", "forInNext"));
                    return Ok(Step::New(Value::Object(ObjectRef::new(crate::value::ObjectData::with_kind(IndexMap::new(), crate::value::ObjectKind::Iterator(Box::new(it)))))));
                }
                // Names only: done.
                2 if !self.wants_descriptors() => {
                    let keys = std::mem::take(&mut self.keys);
                    let keys: Vec<Value> = match self.op {
                        Op::Keys(Keys::Names) => keys.into_iter().filter(|k| !matches!(k, Value::Symbol(_))).collect(),
                        Op::Keys(Keys::Symbols) => keys.into_iter().filter(|k| matches!(k, Value::Symbol(_))).collect(),
                        _ => keys,
                    };
                    return Ok(Step::New(Value::array(keys)));
                }
                // Each key's descriptor.
                2 => {
                    if self.i >= self.keys.len() {
                        self.i = 0;
                        self.stage = 5;
                        continue;
                    }
                    let k = self.keys[self.i].clone();
                    if (matches!(k, Value::Symbol(_)) && !self.takes_symbols()) || self.except.iter().any(|x| same_key(x, &k)) {
                        self.i += 1;
                        continue;
                    }
                    self.stage = 3;
                    if let Some(step) = self.inner(vm, "getOwnPropertyDescriptor", vec![k.clone()])? {
                        return Ok(step);
                    }
                    if let Some(call) = self.call("getOwnPropertyDescriptor", vec![self.target.clone(), k.clone()]) {
                        return Ok(call);
                    }
                    let d = objects::descriptor(&self.target, &k);
                    if let Some(step) = self.described(vm, k, d)? {
                        return Ok(step);
                    }
                }
                3 => {
                    let k = self.keys[self.i].clone();
                    let d = if self.nested() { input.clone().unwrap_or_default() } else { self.checked_descriptor(&k, input.clone().unwrap_or_default())? };
                    if let Some(step) = self.described(vm, k, d)? {
                        return Ok(step);
                    }
                }
                // A value read (interleaved with the descriptors).
                4 => {
                    let k = self.keys[self.i].clone();
                    self.out.push((k, input.clone().unwrap_or_default()));
                    self.i += 1;
                    self.stage = 2;
                }
                // The values, after all the descriptors (`JSON.stringify`).
                5 if matches!(self.op, Op::View(View::Json)) => {
                    if self.i >= self.found.len() {
                        return Ok(self.finish(vm));
                    }
                    let k = self.found[self.i].0.clone();
                    self.stage = 6;
                    return self.read(vm, &k);
                }
                6 => {
                    let k = self.found[self.i].0.clone();
                    self.out.push((k, input.clone().unwrap_or_default()));
                    self.i += 1;
                    self.stage = 5;
                }
                _ => return Ok(self.finish(vm)),
            }
        }
    }

    /// A key's descriptor `d` is known: the next step (a read), if any.
    fn described(&mut self, vm: &mut Vm, k: Value, d: Value) -> Result<Option<Step>> {
        let enumerable = !matches!(d, Value::Undefined) && truthy(field(&d, "enumerable"));
        match self.op {
            Op::View(View::Descriptors) => {
                if !matches!(d, Value::Undefined) {
                    self.out.push((k, complete(&d)));
                }
            }
            Op::View(View::Json) | Op::Keys(_) => {
                if enumerable {
                    self.found.push((k, d));
                }
            }
            Op::View(_) if enumerable => {
                self.stage = 4;
                return self.read(vm, &k).map(Some);
            }
            _ => {}
        }
        self.i += 1;
        self.stage = 2;
        Ok(None)
    }

    /// `proxy[k]`: its `get` trap, or the target's property (a getter
    /// called on the proxy); a value there at once comes back through a
    /// call that gives it.
    fn read(&mut self, vm: &mut Vm, k: &Value) -> Result<Step> {
        if let Some(step) = self.inner(vm, "get", vec![k.clone(), self.proxy.clone()])? {
            return Ok(step);
        }
        // (0028) Its `get` trap's result checked against the target.
        if let Some(t) = ext::trap(&self.handler, "get") {
            return Ok(Step::Call(Pending::new(super::builtin_method("__proxy__", "get"), self.handler.clone(), vec![t, self.target.clone(), k.clone(), self.proxy.clone()])));
        }
        let got = match k {
            Value::Symbol(s) => match &self.target {
                Value::Object(o) => Got::Value(super::lookup_symbol(o, s).unwrap_or_default()),
                _ => Got::Value(Value::Undefined),
            },
            _ => vm.get_property(&self.target, &k.to_js_string())?,
        };
        Ok(match got {
            Got::Value(v) => Step::Call(Pending::new(super::builtin_method("__proxy__", "identity"), Value::Undefined, vec![v])),
            Got::Getter(g) => Step::Call(Pending::new(g, self.proxy.clone(), Vec::new())),
        })
    }

    fn finish(&mut self, vm: &mut Vm) -> Step {
        let _ = vm;
        match self.op {
            Op::Keys(Keys::ForIn) => {
                let mut keys: Vec<Value> = self.found.iter().map(|(k, _)| k.clone()).collect();
                let proto = builtins::proto_value(&self.target);
                for k in super::for_in_keys(&proto) {
                    if !keys.iter().any(|x| same_key(x, &k)) && !self.keys.iter().any(|x| same_key(x, &k)) {
                        keys.push(k);
                    }
                }
                Step::New(Value::array(keys))
            }
            Op::Keys(_) => Step::New(Value::array(self.found.iter().map(|(k, _)| k.clone()).collect())),
            Op::View(View::Entries) => Step::New(Value::array(self.out.iter().map(|(k, v)| Value::array(vec![k.clone(), v.clone()])).collect())),
            Op::View(View::Values) => Step::New(Value::array(self.out.iter().map(|(_, v)| v.clone()).collect())),
            Op::View(_) => {
                let o = ObjectRef::from(IndexMap::new());
                for (k, v) in std::mem::take(&mut self.out) {
                    match k {
                        Value::Symbol(s) => {
                            o.borrow_mut().set_symbol(s, v);
                        }
                        k => {
                            o.insert(Arc::from(k.to_js_string().as_str()), v);
                        }
                    }
                }
                Step::New(Value::Object(o))
            }
            _ => Step::Done(Vec::new()),
        }
    }
}

impl Vm {
    /// A static (`Object.*`, `Reflect.*`) or `Object.prototype` method on
    /// a proxy that has the traps it calls: started (it pushes its result),
    /// or `false` when this is not one.
    pub(crate) fn proxy_method(&mut self, object: &str, method: &str, receiver: Option<&Value>, args: &[Value]) -> Result<bool> {
        let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
        let key = |v: Value| if matches!(v, Value::Symbol(_)) { v } else { Value::String(Arc::from(v.to_js_string().as_str())) };
        // (0037) SetIntegrityLevel and TestIntegrityLevel: each of its
        // internal methods in turn (`proxyIntegrity`).
        if let ("Object", "freeze" | "seal" | "isFrozen" | "isSealed") = (object, method) {
            let traps: &[&str] = if matches!(method, "freeze" | "seal") { &["preventExtensions", "ownKeys", "getOwnPropertyDescriptor", "defineProperty"] } else { &["isExtensible", "ownKeys", "getOwnPropertyDescriptor"] };
            let subject = arg(0);
            if with_traps(&subject, traps).is_none() {
                return self.on_target(object, method, receiver, args);
            }
            let level = if matches!(method, "freeze" | "isFrozen") { 3 } else { 2 };
            let (f, call_args) = self.proxy_generic("proxyIntegrity", subject, vec![Value::Int(level), Value::Bool(matches!(method, "freeze" | "seal"))])?;
            self.drive_task(Task::Getter { call: Some(Box::new(Pending::new(f, Value::Undefined, call_args))), this: Value::Undefined }, None)?;
            return Ok(true);
        }
        let (subject, op) = match (object, method) {
            ("Object", "keys") => (arg(0), Op::Keys(Keys::Enumerable)),
            ("Object", "getOwnPropertyNames") => (arg(0), Op::Keys(Keys::Names)),
            ("Object", "getOwnPropertySymbols") => (arg(0), Op::Keys(Keys::Symbols)),
            ("Reflect", "ownKeys") => (arg(0), Op::Keys(Keys::All)),
            ("Object", "entries") => (arg(0), Op::View(View::Entries)),
            ("Object", "values") => (arg(0), Op::View(View::Values)),
            ("Object", "getOwnPropertyDescriptors") => (arg(0), Op::View(View::Descriptors)),
            ("Object" | "Reflect", "getOwnPropertyDescriptor") => (arg(0), Op::Describe { key: key(arg(1)), ask: Ask::Descriptor }),
            ("Object", "hasOwn") => (arg(0), Op::Describe { key: key(arg(1)), ask: Ask::HasOwn }),
            ("Object.prototype", "hasOwnProperty") => (receiver.cloned().unwrap_or_default(), Op::Describe { key: key(arg(0)), ask: Ask::HasOwn }),
            ("Object.prototype", "propertyIsEnumerable") => (receiver.cloned().unwrap_or_default(), Op::Describe { key: key(arg(0)), ask: Ask::IsEnumerable }),
            ("Object", "defineProperty") => (arg(0), Op::Define { key: key(arg(1)), desc: arg(2), reflect: false }),
            ("Reflect", "defineProperty") => (arg(0), Op::Define { key: key(arg(1)), desc: arg(2), reflect: true }),
            ("Object" | "Reflect", "getPrototypeOf") => (arg(0), Op::GetProto { on_chain: None }),
            ("Object.prototype", "isPrototypeOf") => (arg(0), Op::GetProto { on_chain: receiver.cloned() }),
            ("Object", "setPrototypeOf") => (arg(0), Op::SetProto { proto: arg(1), reflect: false }),
            ("Reflect", "setPrototypeOf") => (arg(0), Op::SetProto { proto: arg(1), reflect: true }),
            ("Object" | "Reflect", "isExtensible") => (arg(0), Op::IsExtensible),
            ("Object", "preventExtensions") => (arg(0), Op::PreventExtensions { reflect: false }),
            ("Reflect", "preventExtensions") => (arg(0), Op::PreventExtensions { reflect: true }),
            _ => return Ok(false),
        };
        let traps: &[&str] = match &op {
            Op::Keys(Keys::Names | Keys::Symbols | Keys::All) => &["ownKeys"],
            Op::View(View::Descriptors) | Op::Keys(_) => &["ownKeys", "getOwnPropertyDescriptor"],
            Op::View(_) => &["ownKeys", "getOwnPropertyDescriptor", "get"],
            Op::Describe { .. } => &["getOwnPropertyDescriptor"],
            Op::Define { .. } | Op::Assign { .. } => &["defineProperty"],
            Op::GetProto { .. } => &["getPrototypeOf"],
            Op::SetProto { .. } => &["setPrototypeOf"],
            Op::IsExtensible | Op::IsClosed(_) => &["isExtensible"],
            Op::PreventExtensions { .. } => &["preventExtensions"],
        };
        // (0037) What reads values reads them through it (a getter's
        // receiver it), traps or none.
        let read = matches!(op, Op::View(View::Entries | View::Values)) && matches!(ext::proxy_of(&subject), Some((Value::Object(_) | Value::Array(_), Some(_))));
        let (target, handler) = match with_traps(&subject, traps) {
            None if read => {
                let Some((t, Some(h))) = ext::proxy_of(&subject) else { unreachable!() };
                (t, h)
            }
            None => return self.on_target(object, method, receiver, args),
            // (0037) The internal method's name.
            Some(Err(())) => return Err(ext::revoked(traps[0])),
            Some(Ok(th)) => th,
        };
        let mut task = ProxyTask::new(subject, target, handler, op);
        if let Task::Proxy(t) = &mut task {
            let recv = if object == "Object" { builtins::builtin_constructor("Object") } else if object == "Reflect" { builtins::builtin_constructor("Reflect") } else { receiver.cloned().unwrap_or_default() };
            t.shown = super::builtin_frame_name(object, method, Some(&recv)).map(|n| Arc::from(n.as_str()));
        }
        self.drive_task(task, None)?;
        Ok(true)
    }

    /// (0037) A static (`Object.*`, `Reflect.*`) or `Object.prototype`
    /// method on a proxy without the traps it calls (its target no proxy):
    /// the same method on its target (what gives its subject giving the
    /// proxy); `false` when the subject is no proxy (live).
    fn on_target(&mut self, object: &str, method: &str, receiver: Option<&Value>, args: &[Value]) -> Result<bool> {
        let on_receiver = object == "Object.prototype" && method != "isPrototypeOf";
        let subject = if on_receiver { receiver.cloned().unwrap_or_default() } else { args.first().cloned().unwrap_or_default() };
        let Some((target, Some(_))) = ext::proxy_of(&subject) else { return Ok(false) };
        let mut args = args.to_vec();
        let this = if on_receiver {
            target
        } else {
            if let Some(a) = args.first_mut() {
                *a = target;
            }
            receiver.cloned().unwrap_or_default()
        };
        let call = Pending::new(super::builtin_method(object, method), this, args);
        let gives_subject = object == "Object" && matches!(method, "defineProperty" | "defineProperties" | "preventExtensions" | "setPrototypeOf" | "freeze" | "seal");
        self.drive_task(if gives_subject { Task::call(call, vec![subject]) } else { Task::Getter { call: Some(Box::new(call)), this: Value::Undefined } }, None)?;
        Ok(true)
    }

    /// `proxy[key] = value` without a `set` trap, with a `defineProperty`
    /// trap: started, or `false`.
    pub(crate) fn proxy_assign(&mut self, proxy: &Value, key: Value, value: Value) -> Result<bool> {
        let Some(Ok((target, handler))) = with_traps(proxy, &["defineProperty"]) else { return Ok(false) };
        if ext::trap(&handler, "set").is_some() {
            return Ok(false);
        }
        self.drive_task(ProxyTask::new(proxy.clone(), target, handler, Op::Assign { key, value, reflect: false }), None)?;
        Ok(true)
    }

    /// (0028) `Reflect.set(target, key, value, receiver)` with a proxy
    /// `receiver` that isn't `target`, the property on `target` a writable
    /// data one or none: OrdinarySet, the receiver's own property asked and
    /// defined through its traps. Started, or `false`.
    pub(crate) fn reflect_set_on_receiver(&mut self, target: &Value, key: Value, value: Value, receiver: &Value) -> Result<bool> {
        if receiver.strict_eq(target) || ext::proxy_of(target).is_some() {
            return Ok(false);
        }
        let Some((rt, Some(rh))) = ext::proxy_of(receiver) else { return Ok(false) };
        // (0037) Or one whose target is a proxy (whose traps those are).
        if ext::trap(&rh, "getOwnPropertyDescriptor").is_none() && ext::trap(&rh, "defineProperty").is_none() && ext::proxy_of(&rt).is_none() {
            return Ok(false);
        }
        let d = objects::descriptor(target, &key);
        let plain = match &d {
            Value::Undefined => matches!(target, Value::Object(o) if !matches!(super::lookup(o, &key.to_js_string()), super::Found::Accessor(_))) || matches!(target, Value::Array(_)),
            d => field(d, "get").is_none() && field(d, "set").is_none() && truthy(field(d, "writable")),
        };
        if !plain || matches!(key, Value::Symbol(_)) {
            return Ok(false);
        }
        self.drive_task(ProxyTask::new(receiver.clone(), rt, rh, Op::Assign { key, value, reflect: true }), None)?;
        Ok(true)
    }

    /// `for (k in proxy)`, spread of a proxy, `JSON.stringify` of one:
    /// started (pushing the keys, or the plain object read), or `false`.
    pub(crate) fn proxy_listing(&mut self, v: &Value, op: Op) -> Result<bool> {
        if !listed_by_traps(v) {
            return Ok(false);
        }
        let Some((target, Some(handler))) = ext::proxy_of(v) else { return Ok(false) };
        self.drive_task(ProxyTask::new(v.clone(), target, handler, op), None)?;
        Ok(true)
    }

    /// (0028) `{ a, ...rest } = proxy`: its own enumerable properties but
    /// `except`, read through its traps (into a plain object): started, or
    /// `false`.
    pub(crate) fn proxy_rest(&mut self, v: &Value, except: Vec<Value>) -> Result<bool> {
        if !listed_by_traps(v) {
            return Ok(false);
        }
        let Some((target, Some(handler))) = ext::proxy_of(v) else { return Ok(false) };
        let mut t = ProxyTask { proxy: v.clone(), target, handler, op: Op::View(View::Spread), stage: 0, keys: Vec::new(), i: 0, found: Vec::new(), out: Vec::new(), assign_desc: None, except, shown: None };
        t.except.shrink_to_fit();
        self.drive_task(Task::Proxy(Box::new(t)), None)?;
        Ok(true)
    }
}

/// (0027) Which trap's result is checked against its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Trapped {
    Get,
    Has,
    /// `strict`: a falsish result is a `TypeError` (an assignment), not
    /// `false` (`Reflect.set`).
    Set { strict: bool },
    Delete { strict: bool },
}

/// (0027) A `get`, `has`, `set` or `deleteProperty` trap called, then what
/// it gave checked as JavaScript checks it against the target's own
/// property (V8's messages): a non-configurable, non-writable value can't be
/// reported otherwise, nor a non-configurable or (of a non-extensible
/// target) any property hidden or deleted.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Checked {
    call: Option<Box<Pending>>,
    trap: Trapped,
    target: Value,
    key: Value,
    /// What `set` assigns.
    value: Value,
    /// What is pushed after a `set` that held (`true` without it).
    then: Option<Value>,
}

/// How V8 shows a value in these messages.
pub(crate) fn shown(v: &Value) -> String {
    match v {
        Value::Array(_) => "[object Array]".to_string(),
        Value::Object(o) if o.borrow().class().is_none() && builtins::builtin_name(v).is_none() => {
            let name = match super::lookup(o, "constructor") {
                super::Found::Data(Value::Object(c)) => c.borrow().class().map(|c| c.name.to_string()).or_else(|| builtins::builtin_name(&Value::Object(c.clone())).map(|n| n.to_string())),
                _ => None,
            };
            format!("#<{}>", name.unwrap_or_else(|| "Object".to_string()))
        }
        Value::Map(m) => format!("#<{}>", if m.borrow().is_set { "Set" } else { "Map" }),
        v => v.to_js_string(),
    }
}

impl Checked {
    pub(crate) fn task(call: Pending, trap: Trapped, target: Value, key: Value, value: Value, then: Option<Value>) -> Task {
        Task::Checked(Box::new(Checked { call: Some(Box::new(call)), trap, target, key, value, then }))
    }

    pub(crate) fn collect(&self, out: &mut Vec<Value>) {
        if let Some(c) = &self.call {
            c.collect(out);
        }
        out.extend([self.target.clone(), self.key.clone(), self.value.clone()]);
        out.extend(self.then.iter().cloned());
    }

    pub(crate) fn step(&mut self, input: Option<Value>) -> Result<Step> {
        if let Some(c) = self.call.take() {
            return Ok(Step::Call(*c));
        }
        let r = input.unwrap_or_default();
        let k = key_text(&self.key);
        let d = objects::descriptor(&self.target, &self.key);
        let exists = !matches!(d, Value::Undefined);
        let nc = exists && !truthy(field(&d, "configurable"));
        let data = exists && field(&d, "get").is_none() && field(&d, "set").is_none();
        let frozen_data = nc && data && !truthy(field(&d, "writable"));
        let closed = objects::is_closed(&self.target, 1);
        match self.trap {
            Trapped::Get => {
                if frozen_data {
                    let actual = field(&d, "value").unwrap_or_default();
                    if !super::same_value(&actual, &r) {
                        return Err(type_error(format!(
                            "'get' on proxy: property '{k}' is a read-only and non-configurable data property on the proxy target but the proxy did not return its actual value (expected '{}' but got '{}')",
                            shown(&actual),
                            shown(&r)
                        )));
                    }
                }
                if nc && !data && matches!(field(&d, "get"), None | Some(Value::Undefined)) && !matches!(r, Value::Undefined) {
                    return Err(type_error(format!(
                        "'get' on proxy: property '{k}' is a non-configurable accessor property on the proxy target and does not have a getter function, but the trap did not return 'undefined' (got '{}')",
                        shown(&r)
                    )));
                }
                Ok(Step::Done(vec![r]))
            }
            Trapped::Has => {
                if !r.is_truthy() {
                    if nc {
                        return Err(type_error(format!("'has' on proxy: trap returned falsish for property '{k}' which exists in the proxy target as non-configurable")));
                    }
                    if exists && closed {
                        return Err(type_error(format!("'has' on proxy: trap returned falsish for property '{k}' but the proxy target is not extensible")));
                    }
                }
                Ok(Step::Done(vec![Value::Bool(r.is_truthy())]))
            }
            Trapped::Set { strict } => {
                if !r.is_truthy() {
                    if strict {
                        return Err(type_error(format!("'set' on proxy: trap returned falsish for property '{}'", self.key.to_js_string())));
                    }
                    return Ok(Step::Done(vec![Value::Bool(false)]));
                }
                if frozen_data && !super::same_value(&field(&d, "value").unwrap_or_default(), &self.value) {
                    return Err(type_error(format!("'set' on proxy: trap returned truish for property '{k}' which exists in the proxy target as a non-configurable and non-writable data property with a different value")));
                }
                if nc && !data && matches!(field(&d, "set"), None | Some(Value::Undefined)) {
                    return Err(type_error(format!("'set' on proxy: trap returned truish for property '{k}' which exists in the proxy target as a non-configurable and non-writable accessor property without a setter")));
                }
                Ok(Step::Done(vec![self.then.take().unwrap_or(Value::Bool(true))]))
            }
            Trapped::Delete { strict } => {
                if !r.is_truthy() {
                    if strict {
                        return Err(type_error(format!("'deleteProperty' on proxy: trap returned falsish for property '{}'", self.key.to_js_string())));
                    }
                    return Ok(Step::Done(vec![Value::Bool(false)]));
                }
                if nc {
                    return Err(type_error(format!("'deleteProperty' on proxy: trap returned truish for property '{k}' which is non-configurable in the proxy target")));
                }
                if exists && closed {
                    return Err(type_error(format!("'deleteProperty' on proxy: trap returned truish for property '{k}' but the proxy target is non-extensible")));
                }
                Ok(Step::Done(vec![Value::Bool(true)]))
            }
        }
    }
}

/// (0027) What a proxy of an array is read for, through its traps.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) enum ReadMode {
    /// Its elements as an array (`length`, then each index: `has` first
    /// when the method asks, `get`; `constructor` first for a species),
    /// then (`method`) that array method called on them.
    Copy { has: bool, species: bool, method: Option<(Arc<str>, Vec<Value>)> },
    /// `[Symbol.iterator]()`: its `get` for it, then the iterator.
    Iterator,
    /// That iterator's `next()`: `length`, then the next index.
    Next(ObjectRef),
    /// (0027) `for … in`'s next key: its descriptor asked first (an own key).
    ForIn(ObjectRef),
}

/// (0027) A proxy of an array read as JavaScript reads one: each `length`
/// and index through its `get` (and `has`) trap, a call of the loop.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ProxyRead {
    proxy: Value,
    target: Value,
    handler: Value,
    mode: ReadMode,
    stage: u8,
    len: usize,
    i: usize,
    out: Vec<Value>,
}

/// The keys of an array proxy's iterator's state object.
const ITER_PROXY: &str = "proxy";
const ITER_INDEX: &str = "index";

/// (0038) An iterator of `v`'s values read as JavaScript reads them (its
/// `length`, then each index, through its traps or getters).
pub(crate) fn read_iterator(v: Value) -> Value {
    let mut d = crate::value::ObjectData::new(IndexMap::new(), None);
    for (k, v) in [(ITER_PROXY, v), (ITER_INDEX, Value::Int(0)), ("next", super::builtin_method("__proxy__", "next"))] {
        d.insert(Arc::from(k), v);
        d.hide(Arc::from(k));
    }
    Value::Object(ObjectRef::new(d))
}

/// (0038) A slow array's values' iterator: an Array Iterator whose
/// `next()` reads it as it goes (`read_iterator`'s).
pub(crate) fn array_read_iterator(v: Value) -> Value {
    Value::Object(ObjectRef::new(crate::value::ObjectData::with_kind(IndexMap::new(), crate::value::ObjectKind::Iterator(Box::new(crate::value::IterState::array_read(read_iterator(v), super::builtin_method("__proxy__", "next")))))))
}

/// (0038) The method `APPLY` marks: what a copy read is the arguments of
/// a call (`args[0]` called on `args[1]`, `args[2]` the `new.target` of a
/// construction when there is one), not an array method's receiver.
pub(crate) const APPLY: &str = "\u{1}apply";

fn apply_or(m: &Arc<str>, args: &[Value], items: Vec<Value>) -> Step {
    if m.as_ref() == APPLY {
        let f = args.first().cloned().unwrap_or_default();
        if let Some(c) = args.get(2) {
            return Step::Call(Pending::new(super::builtin_method("Reflect", "construct"), Value::Undefined, vec![f, Value::array(items), c.clone()]));
        }
        return Step::Call(Pending::new(f, args.get(1).cloned().unwrap_or_default(), items));
    }
    if m.as_ref() == FROM {
        let mut a = vec![Value::array(items)];
        a.extend(args.iter().cloned());
        return Step::Call(Pending::new(super::builtin_method("Array", "from"), Value::Undefined, a));
    }
    Step::Call(Pending::new(super::builtin_method("__array__", m), Value::array(items), args.to_vec()))
}

/// (0038) The method that marks a copy read for `Array.from` (of an
/// array-like whose elements are read by getters), its other arguments.
pub(crate) const FROM: &str = "\u{1}from";

/// (0038) Whether `v` is an array whose elements are a dictionary.
pub(crate) fn slow_array(v: &Value) -> bool {
    matches!(v, Value::Array(a) if a.is_slow())
}

/// (0038) Whether `v` is a slow array with an accessor among its elements
/// (what reads it calls getters).
pub(crate) fn getter_array(v: &Value) -> bool {
    matches!(v, Value::Array(a) if a.has_element_accessors())
}

/// Whether `v` is a proxy of an array (its target, through proxies, one)
/// whose handler has a `get` or `has` trap.
/// (0038) Or a slow array: read the same way, through its getters.
pub(crate) fn trapped_array(v: &Value) -> bool {
    if slow_array(v) {
        return true;
    }
    match ext::proxy_of(v) {
        Some((t, Some(h))) => matches!(ext::unwrap_proxy(&t), Value::Array(_)) && (ext::trap(&h, "get").is_some() || ext::trap(&h, "has").is_some() || ext::proxy_of(&t).is_some()),
        _ => false,
    }
}

fn length_of(v: &Value) -> usize {
    let n = v.to_number();
    if n.is_nan() || n <= 0.0 {
        0
    } else {
        n.min(u32::MAX as f64) as usize
    }
}

impl ProxyRead {
    /// (0039) `Array.from`'s: the built-in V8 shows above what it calls.
    pub(crate) fn from_shown(&self) -> Option<String> {
        match &self.mode {
            ReadMode::Copy { method: Some((m, _)), .. } if m.as_ref() == FROM => Some("Function.from".to_string()),
            // (0040) An Array Iterator's `next()` reading through getters or traps.
            ReadMode::Next(_) => Some("Array Iterator.next".to_string()),
            _ => None,
        }
    }

    pub(crate) fn task(proxy: Value, mode: ReadMode) -> Task {
        let (target, handler) = match ext::proxy_of(&proxy) {
            Some((t, h)) => (t, h.unwrap_or_default()),
            // (0038) A slow array: itself, read through its getters.
            None => (proxy.clone(), Value::Undefined),
        };
        Task::ProxyRead(Box::new(ProxyRead { proxy, target, handler, mode, stage: 0, len: 0, i: 0, out: Vec::new() }))
    }

    pub(crate) fn collect(&self, out: &mut Vec<Value>) {
        out.extend([self.proxy.clone(), self.target.clone(), self.handler.clone()]);
        out.extend(self.out.iter().cloned());
        match &self.mode {
            ReadMode::Copy { method: Some((_, args)), .. } => out.extend(args.iter().cloned()),
            ReadMode::Next(s) | ReadMode::ForIn(s) => out.push(Value::Object(s.clone())),
            _ => {}
        }
    }

    /// `proxy[key]`: its `get` trap (checked), or the target's.
    fn get(&self, key: Value) -> Step {
        match ext::trap(&self.handler, "get") {
            Some(t) => Step::Call(Pending::new(super::builtin_method("__proxy__", "get"), self.handler.clone(), vec![t, self.target.clone(), key, self.proxy.clone()])),
            None => Step::Call(Pending::new(super::builtin_method("__proxy__", "read"), Value::Undefined, vec![self.target.clone(), key])),
        }
    }

    /// `key in proxy`: its `has` trap (checked), or the target's.
    fn has(&self, key: Value) -> Step {
        match ext::trap(&self.handler, "has") {
            Some(t) => Step::Call(Pending::new(super::builtin_method("__proxy__", "has"), self.handler.clone(), vec![t, self.target.clone(), key])),
            None => Step::Call(Pending::new(super::builtin_method("__proxy__", "hasOwn"), Value::Undefined, vec![self.target.clone(), key])),
        }
    }

    fn index(i: usize) -> Value {
        Value::String(Arc::from(i.to_string().as_str()))
    }

    pub(crate) fn step(&mut self, vm: &mut Vm, input: Option<Value>) -> Result<Step> {
        let input = input.unwrap_or_default();
        match self.mode.clone() {
            ReadMode::Copy { has, species, method } => loop {
                match self.stage {
                    0 => {
                        self.stage = 1;
                        return Ok(self.get(Value::String(Arc::from("length"))));
                    }
                    1 => {
                        self.len = length_of(&input);
                        vm.tracker.check_alloc_request(self.len.saturating_mul(std::mem::size_of::<Value>()), &vm.limits)?;
                        self.stage = 2;
                        if species {
                            return Ok(self.get(Value::String(Arc::from("constructor"))));
                        }
                    }
                    2 => return self.copy_next(has),
                    // A `has` answered.
                    4 => {
                        if input.is_truthy() {
                            self.stage = 5;
                            return Ok(self.get(Self::index(self.i)));
                        }
                        self.out.push(Value::Hole);
                        self.i += 1;
                        return self.copy_next(has);
                    }
                    // A `get` answered.
                    5 => {
                        self.out.push(input.clone());
                        self.i += 1;
                        return self.copy_next(has);
                    }
                    // The method called on the copy: what it gave.
                    7 => return Ok(Step::Done(vec![input])),
                    _ => {
                        let items = std::mem::take(&mut self.out);
                        return Ok(match &method {
                            Some((m, args)) => {
                                self.stage = 7;
                                apply_or(m, args, items)
                            }
                            None => Step::New(Value::array(items)),
                        });
                    }
                }
            },
            ReadMode::Iterator => match self.stage {
                0 => {
                    self.stage = 1;
                    Ok(self.get(Value::Symbol(Arc::from(builtins::ITERATOR))))
                }
                1 => match &input {
                    Value::BuiltinMethod { object_name, method_name } if object_name.as_ref() == "__array__" && matches!(method_name.as_ref(), "values" | "@@iterator") => Ok(Step::New(read_iterator(self.proxy.clone()))),
                    f if super::is_callable(f) || matches!(f, Value::BuiltinMethod { .. }) => {
                        self.stage = 2;
                        Ok(Step::Call(Pending::new(f.clone(), self.proxy.clone(), Vec::new())))
                    }
                    _ => Err(super::not_iterable(&self.proxy, None)),
                },
                _ => Ok(Step::Done(vec![input])),
            },
            ReadMode::ForIn(state) => loop {
                let get = |k: &str| state.borrow().get(k).cloned().unwrap_or_default();
                let i = get(ITER_INDEX).to_number() as usize;
                let own = get("own").to_number() as usize;
                let Value::Array(keys) = get("keys") else { return Ok(Step::New(vm.make_iterator_result(Value::Undefined, true))) };
                if self.stage == 1 {
                    self.stage = 0;
                    let old = state.insert(Arc::from(ITER_INDEX), Value::Int(i as i64 + 1));
                    drop(old);
                    if !matches!(input, Value::Undefined) && truthy(field(&input, "enumerable")) {
                        return Ok(Step::New(vm.make_iterator_result(keys.get(i).unwrap_or_default(), false)));
                    }
                    continue;
                }
                let Some(k) = keys.get(i) else { return Ok(Step::New(vm.make_iterator_result(Value::Undefined, true))) };
                if i >= own {
                    // (0037) An inherited one is looked for as V8 filters it:
                    // the proxy's own descriptor of it, then its prototype
                    // (its traps', when it has them or its target is a proxy).
                    let traps = ext::trap(&self.handler, "getOwnPropertyDescriptor").is_some() || ext::trap(&self.handler, "getPrototypeOf").is_some() || ext::proxy_of(&self.target).is_some();
                    match self.stage {
                        0 if traps => {
                            self.stage = 2;
                            return Ok(Step::Call(Pending::new(super::builtin_method("Reflect", "getOwnPropertyDescriptor"), Value::Undefined, vec![self.proxy.clone(), k])));
                        }
                        2 if matches!(input, Value::Undefined) => {
                            self.stage = 3;
                            return Ok(Step::Call(Pending::new(super::builtin_method("Reflect", "getPrototypeOf"), Value::Undefined, vec![self.proxy.clone()])));
                        }
                        _ => self.stage = 0,
                    }
                    let old = state.insert(Arc::from(ITER_INDEX), Value::Int(i as i64 + 1));
                    drop(old);
                    return Ok(Step::New(vm.make_iterator_result(k, false)));
                }
                self.stage = 1;
                return Ok(match ext::trap(&self.handler, "getOwnPropertyDescriptor") {
                    // (0037) Its own (checked), or its target's when that is a proxy too.
                    Some(_) => Step::Call(Pending::new(super::builtin_method("Reflect", "getOwnPropertyDescriptor"), Value::Undefined, vec![self.proxy.clone(), k])),
                    None if ext::proxy_of(&self.target).is_some() => Step::Call(Pending::new(super::builtin_method("Reflect", "getOwnPropertyDescriptor"), Value::Undefined, vec![self.target.clone(), k])),
                    None => Step::Call(Pending::new(super::builtin_method("__proxy__", "identity"), Value::Undefined, vec![objects::descriptor(&self.target, &k)])),
                });
            },
            ReadMode::Next(state) => {
                let result = |vm: &Vm, v: Value, done: bool| Step::New(vm.make_iterator_result(v, done));
                match self.stage {
                    0 => {
                        if matches!(state.borrow().get(ITER_INDEX), Some(Value::Undefined) | None) {
                            return Ok(result(vm, Value::Undefined, true));
                        }
                        self.stage = 1;
                        Ok(self.get(Value::String(Arc::from("length"))))
                    }
                    1 => {
                        let i = state.borrow().get(ITER_INDEX).map_or(0, |v| v.to_number() as usize);
                        if i >= length_of(&input) {
                            let old = state.insert(Arc::from(ITER_INDEX), Value::Undefined);
                            drop(old);
                            return Ok(result(vm, Value::Undefined, true));
                        }
                        self.i = i;
                        self.stage = 2;
                        Ok(self.get(Self::index(i)))
                    }
                    _ => {
                        let old = state.insert(Arc::from(ITER_INDEX), Value::Int(self.i as i64 + 1));
                        drop(old);
                        Ok(result(vm, input, false))
                    }
                }
            }
        }
    }

    fn copy_next(&mut self, has: bool) -> Result<Step> {
        if self.i >= self.len {
            self.stage = 6;
            return self.step_end();
        }
        if has {
            self.stage = 4;
            return Ok(self.has(Self::index(self.i)));
        }
        self.stage = 5;
        Ok(self.get(Self::index(self.i)))
    }

    fn step_end(&mut self) -> Result<Step> {
        let ReadMode::Copy { method, .. } = &self.mode else { unreachable!() };
        let items = std::mem::take(&mut self.out);
        Ok(match method {
            Some((m, args)) => {
                self.stage = 7;
                apply_or(m, args, items)
            }
            None => Step::New(Value::array(items)),
        })
    }
}

/// (0027) Whether an array method reads its elements with `HasProperty`
/// first, and whether it makes its result by species (`constructor`).
pub(crate) fn array_reads(method: &str) -> Option<(bool, bool)> {
    Some(match method {
        "map" | "filter" | "flatMap" | "flat" | "slice" => (true, true),
        "concat" => (false, true),
        "forEach" | "some" | "every" | "reduce" | "reduceRight" | "indexOf" | "lastIndexOf" => (true, false),
        "join" | "toString" | "toLocaleString" | "includes" | "find" | "findIndex" | "findLast" | "findLastIndex" | "at" | "keys" | "values" | "entries" | "toReversed" | "toSorted" | "toSpliced" | "with" => (false, false),
        _ => return None,
    })
}

/// (0037) Whether `v` is a proxy whose target is a proxy too (whose
/// internal methods are `js/array_generic.js`'s `proxy…` functions).
/// (0038) Or one whose handler's traps are read by calls (a getter, a
/// proxy handler) or one of them is no function (V8's `TypeError` when
/// used): its internal methods those functions too (`handler[trap]` a
/// [[Get]]).
pub(crate) fn nested(v: &Value) -> bool {
    match ext::proxy_of(v) {
        Some((t, h)) => ext::proxy_of(&t).is_some() || h.as_ref().is_some_and(odd_handler),
        None => false,
    }
}

/// (0038) The traps the generic functions read.
const TRAPS: [&str; 11] = ["getOwnPropertyDescriptor", "defineProperty", "has", "get", "set", "deleteProperty", "ownKeys", "getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions"];

/// (0038) Whether a handler's `name` trap is read by a call or is no
/// function (nor `undefined`/`null`).
pub(crate) fn odd_trap(h: &Value, name: &str) -> bool {
    match h {
        Value::Object(o) if ext::proxy_of(h).is_some() => {
            let _ = o;
            true
        }
        Value::Object(o) => match super::lookup(o, name) {
            super::Found::Accessor(_) => true,
            super::Found::Data(f) => !matches!(f, Value::Undefined | Value::Null) && !super::is_callable(&f) && !matches!(f, Value::BuiltinMethod { .. }),
            super::Found::Missing => false,
        },
        _ => false,
    }
}

/// (0038) Whether a handler's `name` trap is a data property (no getter's).
pub(crate) fn plain_trap(h: &Value, name: &str) -> bool {
    match h {
        Value::Object(o) if ext::proxy_of(h).is_none() => matches!(super::lookup(o, name), super::Found::Data(_)),
        _ => false,
    }
}

fn odd_handler(h: &Value) -> bool {
    if ext::proxy_of(h).is_some() {
        return true;
    }
    let Value::Object(o) = h else { return false };
    TRAPS.iter().any(|t| match super::lookup(o, t) {
        super::Found::Accessor(_) => true,
        super::Found::Data(f) => !matches!(f, Value::Undefined | Value::Null) && !super::is_callable(&f) && !matches!(f, Value::BuiltinMethod { .. }),
        super::Found::Missing => false,
    })
}

/// (0037) The generic function of a proxy's internal method (its trap's name).
fn internal_fn(trap: &str) -> &'static str {
    match trap {
        "getOwnPropertyDescriptor" => "proxyGetOwnProperty",
        "defineProperty" => "proxyDefineOwnProperty",
        "has" => "proxyHas",
        "get" => "proxyGet",
        "set" => "proxySet",
        "deleteProperty" => "proxyDelete",
        "ownKeys" => "proxyOwnKeys",
        "getPrototypeOf" => "proxyGetPrototypeOf",
        "setPrototypeOf" => "proxySetPrototypeOf",
        "isExtensible" => "proxyIsExtensible",
        "preventExtensions" => "proxyPreventExtensions",
        other => unreachable!("no internal method {other}"),
    }
}

/// The internal methods the generic functions reach a target through.
const REFLECTED: [&str; 13] = ["get", "set", "has", "deleteProperty", "ownKeys", "getOwnPropertyDescriptor", "defineProperty", "getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions", "apply", "construct"];

impl Vm {
    /// (0037) The generic function `name` (`js/array_generic.js`) and what
    /// it is called with: `o` its `O`, `args` its `a`, the proxies' helpers
    /// its `E` (`TypeError`, `R` Reflect's methods, `is`, `shown`).
    pub(crate) fn proxy_generic(&mut self, name: &str, o: Value, args: Vec<Value>) -> Result<(Value, Vec<Value>)> {
        let f = self.generic_value(name);
        if matches!(f, Value::Undefined) {
            return Err(ZapcodeError::RuntimeError(format!("{name} is missing from the program")));
        }
        self.tracker.track_allocations(&self.limits, 4)?;
        let mut r: IndexMap<Arc<str>, Value> = IndexMap::new();
        for m in REFLECTED {
            r.insert(Arc::from(m), super::builtin_method("Reflect", m));
        }
        let mut e: IndexMap<Arc<str>, Value> = IndexMap::new();
        e.insert(Arc::from("TypeError"), builtins::builtin_constructor("TypeError"));
        e.insert(Arc::from("R"), Value::object(r));
        e.insert(Arc::from("is"), super::builtin_method("Object", "is"));
        e.insert(Arc::from("shown"), super::builtin_method("__proxy__", "shown"));
        e.insert(Arc::from("defineProperty"), super::builtin_method("Object", "defineProperty"));
        e.insert(Arc::from("isArray"), super::builtin_method("Array", "isArray"));
        e.insert(Arc::from("compatible"), super::builtin_method("__proxy__", "compatible"));
        e.insert(Arc::from("objectToString"), super::builtin_method("Object.prototype", "toString"));
        if name == "regexpMethod" || name == "regexpIterNext" {
            e.insert(Arc::from("riter"), super::builtin_method("__regexp__", "\u{1}iter"));
            e.insert(Arc::from("exec"), super::builtin_method("__regexp__", "exec"));
            e.insert(Arc::from("RegExp"), builtins::builtin_constructor("RegExp"));
            e.insert(Arc::from("species"), Value::Symbol(Arc::from("Symbol.species")));
            e.insert(Arc::from("rexec"), self.generic_value("regexpExec"));
            e.insert(Arc::from("radvance"), self.generic_value("regexpAdvance"));
        }
        e.insert(Arc::from("toStringTag"), Value::Symbol(Arc::from(crate::value::TO_STRING_TAG)));
        e.insert(Arc::from("isConcatSpreadable"), Value::Symbol(Arc::from("Symbol.isConcatSpreadable")));
        Ok((f, vec![o, Value::array(args), Value::object(e)]))
    }

    /// (0037) The generic function `name` (`js/array_generic.js`), or
    /// `undefined` when the program has none.
    pub(crate) fn generic_value(&self, name: &str) -> Value {
        let full = format!("{}{name}", crate::compiler::ARRAY_GENERIC_PREFIX);
        match self.program.functions.iter().rposition(|f| f.name.as_deref() == Some(full.as_str())) {
            Some(idx) => Value::function(crate::value::Closure::new(crate::value::FunctionId(idx), Vec::new())),
            None => Value::Undefined,
        }
    }

    /// (0037) `proxy`'s internal method of `trap` when its target is a proxy
    /// too: its generic function's call (its handler, its target, then
    /// `args`), what it gives pushed (`this` the receiver of a method it
    /// gives); `false` when the target is no proxy.
    pub(crate) fn nested_proxy(&mut self, trap: &str, proxy: &Value, args: Vec<Value>, this: Value) -> Result<bool> {
        if !nested(proxy) {
            return Ok(false);
        }
        let call = self.nested_call(trap, proxy, args)?;
        self.drive_task(Task::Getter { call: Some(Box::new(call)), this }, None)?;
        Ok(true)
    }

    /// (0037) That call (`proxy` nested).
    pub(crate) fn nested_call(&mut self, trap: &str, proxy: &Value, args: Vec<Value>) -> Result<Pending> {
        let (f, call_args) = self.nested_parts(trap, proxy, args)?;
        Ok(Pending::new(f, Value::Undefined, call_args))
    }

    fn nested_parts(&mut self, trap: &str, proxy: &Value, args: Vec<Value>) -> Result<(Value, Vec<Value>)> {
        let (target, handler) = ext::proxy_of(proxy).unwrap_or((Value::Undefined, None));
        let mut a = vec![handler.unwrap_or(Value::Null), target];
        a.extend(args);
        self.proxy_generic(internal_fn(trap), proxy.clone(), a)
    }

    /// (0037) As a getter of `proxy` (nested): the bound call of `get`'s.
    pub(crate) fn nested_getter(&mut self, proxy: &Value, key: Value, receiver: Value) -> Result<Value> {
        let (f, args) = self.nested_parts("get", proxy, vec![key, receiver])?;
        Ok(ext::bound_call(f, Value::Undefined, args))
    }
}
