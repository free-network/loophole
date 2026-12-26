//! (0046) What V8's built-ins (and node's own, written in JavaScript) throw
//! when called on what is not of their kind (`Map.prototype.get.call({})`,
//! a getter of `Map.prototype` read on a plain object): checked before the
//! VM's own work, worded as V8 words it, its frame as V8 shows it.

use super::{builtins, ext, lookup, Found, Vm};
use crate::error::ZapcodeError;
use crate::value::{self, Ext, ObjectKind, Value};

/// What a brand check found: the error and its frame (`None`: the
/// built-in's usual frame; one ending in `)` written as it is).
pub(crate) struct BrandError {
    pub error: ZapcodeError,
    pub frame: Option<String>,
    /// Given as a rejected promise (an async generator's methods').
    pub reject: bool,
}

fn type_error(msg: String, frame: Option<String>) -> Option<BrandError> {
    Some(BrandError { error: ZapcodeError::TypeError(msg), frame, reject: false })
}

/// A receiver's primitive (its own, or a wrapper's).
fn prim(r: Option<&Value>) -> Option<Value> {
    let r = r?;
    match r {
        Value::Object(_) => builtins::unboxed(r),
        v => Some(v.clone()),
    }
}

fn ext_is(r: Option<&Value>, f: impl Fn(&Ext, &value::ObjectData) -> bool) -> bool {
    match r {
        Some(Value::Object(o)) => {
            let b = o.borrow();
            b.ext().is_some_and(|x| f(x, &b))
        }
        _ => false,
    }
}

fn is_object(r: Option<&Value>) -> bool {
    matches!(r, Some(Value::Object(_) | Value::Array(_) | Value::Map(_) | Value::Function(_) | Value::Generator(_) | Value::BuiltinMethod { .. }))
}

fn nullish(r: Option<&Value>) -> bool {
    matches!(r, None | Some(Value::Undefined | Value::Null))
}

/// `r`'s `key` (data, along its chain) if it is a function.
fn callable_member(r: Option<&Value>, key: &str) -> bool {
    match r {
        Some(Value::Object(o)) => matches!(lookup(o, key), Found::Data(v) if super::is_callable(&v)),
        _ => false,
    }
}

const TYPED_RECEIVER: [&str; 8] = ["at", "join", "slice", "sort", "subarray", "toReversed", "toSorted", "toLocaleString"];

impl Vm {
    fn receiver_text(&self, r: Option<&Value>) -> String {
        match r {
            None => "undefined".to_string(),
            Some(v) => self.no_side_effects_text(v),
        }
    }

    /// (0046) V8's error for the built-in `object.method` (its handle's
    /// names) called on `receiver`, if it can't take it.
    pub(crate) fn brand_error(&self, object: &str, method: &str, receiver: Option<&Value>) -> Option<BrandError> {
        let r = receiver.filter(|r| !matches!(r, Value::Undefined));
        let incompatible = |what: &str| format!("Method {what} called on incompatible receiver {}", self.receiver_text(r));
        let getter = method.strip_prefix("get ");
        let owner = super::builtin_base(object);
        let proto = object.split_once('@').map(|(_, p)| p);
        match (owner, proto) {
            ("__numproto__", None) if !matches!(prim(r), Some(Value::Int(_) | Value::Float(_))) => type_error(format!("Number.prototype.{method} requires that 'this' be a Number"), None),
            ("__symbol__", None) if !matches!(prim(r), Some(Value::Symbol(_))) => match method {
                "@@toPrimitive" => type_error("Symbol.prototype [ @@toPrimitive ] requires that 'this' be a Symbol".to_string(), Some("[Symbol.toPrimitive]".to_string())),
                m => type_error(format!("Symbol.prototype.{m} requires that 'this' be a Symbol"), None),
            },
            ("__bigintproto__", None) if !matches!(prim(r), Some(Value::BigInt(_))) => type_error(format!("BigInt.prototype.{method} requires that 'this' be a BigInt"), None),
            // Each collection's own kind.
            (c @ ("__collection__" | "__setcoll__" | "__weakmap__" | "__weakset__"), None) if !matches!(r, Some(Value::Map(m)) if super::coll_object(m.borrow().is_set, m.borrow().weak) == c) => {
                let kind = match c {
                    "__setcoll__" => "Set",
                    "__weakmap__" => "WeakMap",
                    "__weakset__" => "WeakSet",
                    _ => "Map",
                };
                let m = match (kind, method) {
                    ("Set", "keys" | "@@iterator") => "values",
                    ("Map", "@@iterator") => "entries",
                    (_, m) => m,
                };
                type_error(incompatible(&format!("{kind}.prototype.{m}")), None)
            }
            ("__iterhelper__", None) if !ext_is(r, |x, _| matches!(x, Ext::Helper(_))) => type_error(incompatible(&format!("Iterator Helper.prototype.{method}")), None),
            ("Error.prototype", None) if method == "toString" && !is_object(r) => type_error(incompatible("Error.prototype.toString"), None),
            ("__regexp__", None) if super::re::regexp_of(&r.cloned().unwrap_or_default()).is_none() => {
                let object = is_object(r) && ext::proxy_of(r.unwrap_or(&Value::Undefined)).is_none();
                match method {
                    "exec" | "compile" => type_error(incompatible(&format!("RegExp.prototype.{method}")), None),
                    // Of an object: its own `exec`, or the built-in's (which can't take it).
                    "test" if object && !callable_member(r, "exec") => type_error(incompatible("RegExp.prototype.exec"), None),
                    "test" if !object => type_error(incompatible("RegExp.prototype.test"), None),
                    m @ ("@@match" | "@@replace" | "@@search") => {
                        let frame = Some(format!("[Symbol.{}]", &m[2..]));
                        if !object {
                            type_error(incompatible(&format!("RegExp.prototype.{m}")), frame)
                        } else if !callable_member(r, "exec") {
                            type_error(incompatible("RegExp.prototype.exec"), frame)
                        } else {
                            None
                        }
                    }
                    m @ ("@@matchAll" | "@@split") if !object => type_error(incompatible(&format!("RegExp.prototype.{m}")), Some(format!("[Symbol.{}]", &m[2..]))),
                    _ => None,
                }
            }
            ("__builtinget__", Some("RegExp.prototype")) if super::re::regexp_of(&r.cloned().unwrap_or_default()).is_none() => {
                let key = getter?;
                if key == "flags" {
                    return (!is_object(r)).then(|| BrandError { error: ZapcodeError::TypeError(format!("RegExp.prototype.flags getter called on non-object {}", self.receiver_text(r))), frame: None, reject: false }).or(None);
                }
                // `RegExp.prototype` itself has them (`undefined`, `(?:)`).
                if matches!(r, Some(Value::Object(o)) if o.builtin_identity().as_deref() == Some("RegExp.prototype")) {
                    return None;
                }
                type_error(format!("RegExp.prototype.{key} getter called on non-RegExp object"), None)
            }
            ("__builtinget__", Some(p @ ("Map.prototype" | "Set.prototype"))) if getter == Some("size") && !matches!(r, Some(Value::Map(m)) if !m.borrow().weak && m.borrow().is_set == (p == "Set.prototype")) => {
                type_error(incompatible(&format!("get {p}.size")), None)
            }
            ("__builtinget__", Some("Symbol.prototype")) if getter == Some("description") && !matches!(prim(r), Some(Value::Symbol(_))) => type_error("Symbol.prototype.description requires that 'this' be a Symbol".to_string(), None),
            ("__ext__", Some("WeakRef.prototype")) if !ext_is(r, |x, _| matches!(x, Ext::WeakRef(_))) => type_error(incompatible(&format!("WeakRef.prototype.{method}")), None),
            ("__ext__", Some("FinalizationRegistry.prototype")) if !ext_is(r, |x, _| matches!(x, Ext::Registry(_))) => type_error(incompatible(&format!("FinalizationRegistry.prototype.{method}")), None),
            ("__ext__", Some(p @ ("ArrayBuffer.prototype" | "SharedArrayBuffer.prototype"))) | ("__builtinget__", Some(p @ ("ArrayBuffer.prototype" | "SharedArrayBuffer.prototype"))) => {
                let shared = p == "SharedArrayBuffer.prototype";
                if ext_is(r, |x, b| matches!(x, Ext::Buffer(_)) && b.symbol(value::SHARED).is_some() == shared) {
                    return None;
                }
                match getter {
                    Some(k) => type_error(incompatible(&format!("get {p}.{k}")), None),
                    None if method.starts_with("set ") || method.starts_with('@') => None,
                    None => type_error(incompatible(&format!("{p}.{method}")), None),
                }
            }
            ("__ext__", Some("DataView.prototype")) | ("__builtinget__", Some("DataView.prototype")) if !ext_is(r, |x, _| matches!(x, Ext::View { kind, .. } if kind.as_ref() == "DataView")) => match getter {
                Some(k) => type_error(incompatible(&format!("get DataView.prototype.{k}")), (k == "byteLength").then(|| "get DataView.prototype.byteLength".to_string())),
                None if method.starts_with("get") || method.starts_with("set") => type_error(incompatible(&format!("DataView.prototype.{method}")), Some(format!("DataView.prototype.{method}"))),
                None => None,
            },
            ("__ext__", Some("TypedArray.prototype")) | ("__builtinget__", Some("TypedArray.prototype")) if !ext_is(r, |x, _| matches!(x, Ext::View { kind, .. } if kind.as_ref() != "DataView")) => match getter {
                Some("buffer") => type_error(incompatible("get %TypedArray%.prototype.buffer"), None),
                Some(k @ ("byteLength" | "byteOffset" | "length")) => type_error(incompatible(&format!("get TypedArray.prototype.{k}")), None),
                Some(_) => None,
                None if TYPED_RECEIVER.contains(&method) => type_error(incompatible(&format!("%TypedArray%.prototype.{method}")), None),
                None if method.starts_with("set ") || method.starts_with('@') => None,
                None => type_error("this is not a typed array.".to_string(), None),
            },
            ("RegExp String Iterator.prototype", None) if method == "next" && !matches!(r, Some(Value::Object(o)) if matches!(o.borrow().kind(), ObjectKind::Iterator(it) if it.tag_name() == "RegExp String Iterator")) => {
                type_error(incompatible("%RegExpStringIterator%.prototype.next"), None)
            }
            ("__generator__", None) if !method.starts_with('@') && !matches!(r, Some(Value::Generator(g)) if !self.is_async_gen(g)) => type_error(incompatible(&format!("[Generator].prototype.{method}")), None),
            ("__generator__", Some("AsyncGenerator.prototype")) if !matches!(r, Some(Value::Generator(g)) if self.is_async_gen(g)) && !method.starts_with('@') => {
                type_error(incompatible(&format!("[AsyncGenerator].prototype.{method}")), None).map(|b| BrandError { reject: true, ..b })
            }
            ("__intl__", Some(p)) | ("__builtinget__", Some(p)) if p.starts_with("Intl.") => {
                let kind = p.trim_start_matches("Intl.").trim_end_matches(".prototype");
                if ext_is(r, |x, _| matches!(x, Ext::Intl(i) if i.kind_name() == kind)) {
                    return None;
                }
                // (A legacy constructor's object unwrapped first: an object's `Unwrap…` error.)
                let legacy = matches!(kind, "DateTimeFormat" | "NumberFormat") && matches!(r, Some(Value::Object(_))) && (getter == Some("format") || method == "resolvedOptions");
                if legacy {
                    let shown = if kind == "NumberFormat" { "undefined".to_string() } else { self.receiver_text(r) };
                    return type_error(format!("Method Unwrap{kind} called on incompatible receiver {shown}"), None);
                }
                match getter {
                    // A `Locale`'s getters are named without `get`.
                    Some(k) if kind == "Locale" => type_error(incompatible(&format!("{p}.{k}")), None),
                    Some(k) => type_error(incompatible(&format!("get {p}.{k}")), None),
                    None if method.starts_with("set ") => None,
                    None => type_error(incompatible(&format!("{p}.{method}")), None),
                }
            }
            ("__segments__", None) if !matches!(r, Some(Value::Object(o)) if o.borrow().symbol(builtins::SEGMENTS).is_some()) => match method {
                "@@iterator" => type_error(incompatible("%SegmentIsPrototype%[@@iterator]"), Some("[Symbol.iterator]".to_string())),
                m => type_error(incompatible(&format!("%Segments.prototype%.{m}")), None),
            },
            ("__promise__", None) if !builtins::is_promise(&r.cloned().unwrap_or_default()) => match method {
                "then" => type_error(incompatible("Promise.prototype.then"), None),
                "catch" if r.is_none() => type_error("Cannot read properties of undefined (reading 'then')".to_string(), None),
                "catch" if matches!(r, Some(Value::Null)) => type_error("Cannot read properties of null (reading 'then')".to_string(), None),
                "finally" if !is_object(r) => type_error("Promise.prototype.finally called on non-object".to_string(), None),
                "catch" | "finally" if !callable_member(r, "then") && !matches!(prim(r), Some(_)) => type_error("undefined is not a function".to_string(), None),
                "catch" if matches!(r, Some(v) if !is_object(Some(v))) => type_error("undefined is not a function".to_string(), None),
                _ => None,
            },
            ("__fn__", None) => match method {
                "toString" if !super::is_callable(&r.cloned().unwrap_or_default()) && !matches!(r, Some(Value::BuiltinMethod { .. })) && !matches!(r, Some(Value::Object(o)) if o.borrow().class().is_some() || matches!(o.borrow().kind(), ObjectKind::Bound(_)) || builtins::builtin_name(&Value::Object(o.clone())).is_some()) && !r.is_some_and(|v| ext::proxy_of(v).is_some_and(|(t, _)| super::is_callable(&t) || matches!(t, Value::Object(_) | Value::BuiltinMethod { .. }))) => type_error("Function.prototype.toString requires that 'this' be a Function".to_string(), None),
                "bind" if r.is_none() => type_error("Bind must be called on a function".to_string(), None),
                _ => None,
            },
            ("Object.prototype", None) if nullish(receiver) => match method {
                "toLocaleString" => type_error("Object.prototype.toLocaleString called on null or undefined".to_string(), None),
                "hasOwnProperty" | "__lookupGetter__" | "__lookupSetter__" | "propertyIsEnumerable" | "valueOf" | "__defineGetter__" | "__defineSetter__" => type_error("Cannot convert undefined or null to object".to_string(), None),
                _ => None,
            },
            ("__ext__" | "__builtinget__" | "__builtinset__", Some(p @ ("URL.prototype" | "URLSearchParams.prototype" | "TextEncoder.prototype" | "TextDecoder.prototype"))) => self.node_class_error(p, method, r),
            ("__builtinset__", Some("Iterator.prototype")) if method == "set [Symbol.toStringTag]" && !is_object(r) => type_error("set Iterator.prototype[Symbol.toStringTag] called on non-object".to_string(), None),
            ("__builtinget__", Some("Object.prototype")) if getter == Some("__proto__") && nullish(receiver) => type_error("Cannot convert undefined or null to object".to_string(), None),
            ("__builtinset__", Some("Object.prototype")) if method == "set __proto__" && nullish(receiver) => type_error("set Object.prototype.__proto__ called on null or undefined".to_string(), None),
            _ => None,
        }
    }
}

/// (0046) Where node's own code (`lib/internal/encoding.js`, `url.js`)
/// throws for what is not of its class: each member's line and column.
const NODE_CLASS_AT: &[(&str, &str, &str)] = &[
    ("TextEncoder", "get encoding", "encoding:347:5"), ("TextEncoder", "encode", "encoding:352:5"), ("TextEncoder", "encodeInto", "encoding:357:5"), ("TextEncoder", "@@inspect", "encoding:370:5"),
    ("TextDecoder", "decode", "encoding:443:7"), ("TextDecoder", "get encoding", "encoding:567:5"), ("TextDecoder", "get fatal", "encoding:572:5"), ("TextDecoder", "get ignoreBOM", "encoding:577:5"), ("TextDecoder", "@@inspect", "encoding:583:5"),
    ("URLSearchParams", "get size", "url:466:13"), ("URLSearchParams", "append", "url:472:13"), ("URLSearchParams", "delete", "url:489:13"), ("URLSearchParams", "get", "url:524:13"), ("URLSearchParams", "getAll", "url:542:13"), ("URLSearchParams", "has", "url:561:13"), ("URLSearchParams", "set", "url:587:13"), ("URLSearchParams", "sort", "url:629:13"), ("URLSearchParams", "entries", "url:681:13"), ("URLSearchParams", "forEach", "url:688:13"), ("URLSearchParams", "keys", "url:708:13"), ("URLSearchParams", "values", "url:715:13"), ("URLSearchParams", "toString", "url:724:13"), ("URLSearchParams", "@@inspect", "url:431:13"),
    ("URL", "toString", "url:941:10"), ("URL", "get href", "url:947:10"), ("URL", "get search", "url:1098:10"), ("URL", "toJSON", "url:1136:10"),
    ("URL", "set href", "url:953:41"), ("URL", "get origin", "url:960:48"), ("URL", "get protocol", "url:991:38"), ("URL", "set protocol", "url:995:41"), ("URL", "get username", "url:1002:14"), ("URL", "set username", "url:1009:41"), ("URL", "get password", "url:1016:14"), ("URL", "set password", "url:1023:41"), ("URL", "get host", "url:1030:25"), ("URL", "set host", "url:1043:41"), ("URL", "get hostname", "url:1050:25"), ("URL", "set hostname", "url:1059:41"), ("URL", "get port", "url:1066:14"), ("URL", "set port", "url:1073:41"), ("URL", "get pathname", "url:1081:14"), ("URL", "set pathname", "url:1090:41"), ("URL", "set search", "url:1103:41"), ("URL", "get searchParams", "url:1112:14"), ("URL", "get hash", "url:1121:15"), ("URL", "set hash", "url:1128:41"),
];

impl Vm {
    /// (0046) node's error of its `TextEncoder`/`TextDecoder`/`URL`/
    /// `URLSearchParams` member `method` called on `r` (what is not of its
    /// class), with node's frames.
    fn node_class_error(&self, proto: &str, method: &str, r: Option<&Value>) -> Option<BrandError> {
        let class = proto.trim_end_matches(".prototype");
        let fits = ext_is(r, |x, _| match class {
            "URL" => matches!(x, Ext::Url { .. }),
            "URLSearchParams" => matches!(x, Ext::Params { .. }),
            "TextEncoder" => matches!(x, Ext::Encoder),
            _ => matches!(x, Ext::Decoder { .. }),
        });
        if fits {
            return None;
        }
        // `[Symbol.iterator]` is `entries`.
        let method = if class == "URLSearchParams" && method == "@@iterator" { "entries" } else { method };
        let (_, _, at) = NODE_CLASS_AT.iter().find(|(c, m, _)| *c == class && *m == method)?;
        let at = format!("node:internal/{at}");
        // A method's frame by its receiver's type (`Number.encode`), an accessor's and the inspection's alone.
        let name = if method == "@@inspect" {
            "[nodejs.util.inspect.custom]".to_string()
        } else if method.starts_with("get ") || method.starts_with("set ") {
            method.to_string()
        } else {
            super::frame_method_name(r, &Value::Symbol(std::sync::Arc::from("\u{1}node-class")), method)
        };
        let mut frames = Vec::new();
        let (message, code) = match class {
            "TextEncoder" | "TextDecoder" => {
                let v = if class == "TextEncoder" { "validateEncoder (node:internal/encoding:66:11)" } else { "validateDecoder (node:internal/encoding:71:11)" };
                frames.push(v.to_string());
                (format!("Value of \"this\" must be of type {class}"), Some("ERR_INVALID_THIS"))
            }
            "URLSearchParams" => ("Value of \"this\" must be of type URLSearchParams".to_string(), Some("ERR_INVALID_THIS")),
            _ => {
                let receiver_check = matches!(method, "toString" | "get href" | "get search" | "toJSON");
                let member = if method == "get searchParams" { "#searchParams" } else { "#context" };
                (match (r, receiver_check) {
                    (None, true) => "Cannot read properties of undefined (reading 'URL')".to_string(),
                    (Some(_), true) => "Receiver must be an instance of class URL".to_string(),
                    (None, false) => format!("Cannot read properties of undefined (reading '{member}')"),
                    (Some(Value::Null), _) => return None,
                    (Some(_), false) => format!("Cannot read private member {member} from an object whose class did not declare it"),
                }, None)
            }
        };
        frames.push(format!("{name} ({at})"));
        let above: Vec<&str> = frames.iter().map(String::as_str).collect();
        let e = builtins::host_error("TypeError", &message, code, true, &above);
        Some(BrandError { error: e, frame: None, reject: false })
    }
}

/// (0046) The frame of a brand error: its own, or the built-in's.
pub(crate) fn frame_text(b: &BrandError, object: &str, method: &str, receiver: Option<&Value>) -> Option<String> {
    match &b.frame {
        Some(f) => Some(f.clone()),
        None => super::builtin_frame_name(object, method, receiver),
    }
}
