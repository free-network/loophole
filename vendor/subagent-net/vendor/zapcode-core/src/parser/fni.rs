//! (0043) V8's `FuncNameInferrer`, run over a program as V8's parser runs
//! it: the names its stack holds (a variable's, a property's, an enclosing
//! constructor's), pushed as V8 parses what has them and popped with the
//! `State` V8 opens where it does (each assignment expression, declaration,
//! object literal property, class member, formal parameter); the anonymous
//! functions (and classes) it collects as it finishes them, named by the
//! next `Infer` (after a declaration, an assignment, a property, a class
//! member) with what the stack holds then, or dropped by a call's
//! `RemoveLastFunction`. Arrow functions are parsed with what encloses them
//! (V8 parses them at once); any other function's body when it is first
//! called (V8 compiles it lazily, its own parse starting with its name if it
//! names a constructor), unless it is called as soon as it is made (`(function
//! () {…})()`, V8's PIFE).

use std::collections::HashMap;

use oxc_ast::ast;

use crate::sandbox::MAX_SYNTAX_DEPTH;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Enclosing,
    Literal,
    Variable,
}

pub(crate) struct Fni {
    names: Vec<(String, Kind)>,
    /// The functions collected, each with whether it is one the parse
    /// being walked makes (not one of a function in it, which V8 makes
    /// from that function's own parse when it is compiled).
    funcs: Vec<(u32, bool)>,
    depth: usize,
    /// The functions found now are the parse's own.
    recording: bool,
    /// The names inferred, by where the function (or class) starts.
    pub(crate) out: HashMap<u32, String>,
    /// The name an anonymous function or class gets where it stands (V8's
    /// `SetFunctionName` at parse time), by where it starts.
    own: Option<(u32, String)>,
    nesting: usize,
}

/// Whether `e` is a call V8 sees as one (`a = f()`, `new F()`, a tagged
/// template): what it does not infer a name through.
fn is_call(e: &ast::Expression<'_>) -> bool {
    match e {
        ast::Expression::CallExpression(_) | ast::Expression::NewExpression(_) | ast::Expression::TaggedTemplateExpression(_) => true,
        ast::Expression::ParenthesizedExpression(p) => is_call(&p.expression),
        _ => false,
    }
}

/// An anonymous function or class `e` makes (through parentheses): where
/// it starts.
fn anonymous_definition(e: &ast::Expression<'_>) -> Option<u32> {
    match e {
        ast::Expression::ArrowFunctionExpression(a) => Some(a.span.start),
        ast::Expression::FunctionExpression(f) if f.id.is_none() => Some(f.span.start),
        ast::Expression::ClassExpression(c) if c.id.is_none() => Some(c.span.start),
        ast::Expression::ParenthesizedExpression(p) => anonymous_definition(&p.expression),
        _ => None,
    }
}

impl Fni {
    pub(crate) fn new() -> Self {
        Fni { names: Vec::new(), funcs: Vec::new(), depth: 0, recording: true, out: HashMap::new(), own: None, nesting: 0 }
    }

    /// A new parse (a module's body): nothing of the one before.
    pub(crate) fn reset(&mut self) {
        self.names.clear();
        self.funcs.clear();
        self.depth = 0;
    }

    fn state(&mut self, f: impl FnOnce(&mut Self)) {
        let top = self.names.len();
        self.depth += 1;
        f(self);
        self.names.truncate(top);
        self.depth -= 1;
    }

    fn push(&mut self, name: &str, kind: Kind) {
        if self.depth > 0 && !(kind == Kind::Literal && name == "prototype") {
            self.names.push((name.to_string(), kind));
        }
    }

    fn add(&mut self, at: u32) {
        if self.depth > 0 {
            self.funcs.push((at, self.recording));
        }
    }

    fn remove_last(&mut self) {
        if self.depth > 0 {
            self.funcs.pop();
        }
    }

    fn infer(&mut self) {
        if self.funcs.is_empty() {
            return;
        }
        // V8's `MakeNameFromStack`: dotted, a variable's name skipped
        // before another's.
        let mut name = String::new();
        for (i, (n, k)) in self.names.iter().enumerate() {
            if *k == Kind::Variable && self.names.get(i + 1).is_some_and(|(_, k2)| *k2 == Kind::Variable) {
                continue;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(n);
        }
        for (f, own) in self.funcs.drain(..) {
            if own && !name.is_empty() {
                self.out.insert(f, name.clone());
            }
        }
    }

    /// A function V8 compiles when it is first called: its own parse (V8's
    /// `DoParseFunction`), its name on the stack if it is a constructor's
    /// (an uppercase one), the functions it makes named by it. Only for one
    /// the parse being walked makes (its own functions' parses are theirs).
    fn lazily(&mut self, own: Option<&str>, f: impl FnOnce(&mut Self)) {
        if !self.recording {
            return;
        }
        let names = std::mem::take(&mut self.names);
        let funcs = std::mem::take(&mut self.funcs);
        let depth = std::mem::replace(&mut self.depth, 0);
        if let Some(n) = own.filter(|n| n.chars().next().is_some_and(char::is_uppercase)) {
            self.names.push((n.to_string(), Kind::Enclosing));
        }
        f(self);
        self.names = names;
        self.funcs = funcs;
        self.depth = depth;
    }

    /// What `f` walks belongs to a function V8 compiles of its own (an
    /// arrow parsed with what encloses it).
    fn not_own(&mut self, f: impl FnOnce(&mut Self)) {
        let r = std::mem::replace(&mut self.recording, false);
        f(self);
        self.recording = r;
    }

    fn deeper(&mut self) -> bool {
        self.nesting += 1;
        self.nesting <= 4 * MAX_SYNTAX_DEPTH
    }

    /// The name a function or class starting at `at` got where it stands.
    fn own_name(&mut self, at: u32) -> Option<String> {
        match self.own.take() {
            Some((p, n)) if p == at => Some(n),
            other => {
                self.own = other;
                None
            }
        }
    }

    fn name_next(&mut self, e: &ast::Expression<'_>, name: &str) {
        if let Some(at) = anonymous_definition(e) {
            self.own = Some((at, name.to_string()));
        }
    }

    pub(crate) fn statements(&mut self, body: &[ast::Statement<'_>]) {
        for s in body {
            self.statement(s);
        }
    }

    pub(crate) fn statement(&mut self, s: &ast::Statement<'_>) {
        if self.deeper() {
            self.statement_inner(s);
        }
        self.nesting -= 1;
    }

    fn statement_inner(&mut self, s: &ast::Statement<'_>) {
        use ast::Statement as S;
        match s {
            S::BlockStatement(b) => self.statements(&b.body),
            S::ExpressionStatement(e) => self.expression(&e.expression),
            S::VariableDeclaration(d) => self.declaration(d, false),
            S::FunctionDeclaration(f) => self.function(f, false),
            S::ClassDeclaration(c) => self.class(c),
            S::ReturnStatement(r) => {
                if let Some(e) = &r.argument {
                    self.expression(e);
                }
            }
            S::ThrowStatement(t) => self.expression(&t.argument),
            S::IfStatement(i) => {
                self.expression(&i.test);
                self.statement(&i.consequent);
                if let Some(a) = &i.alternate {
                    self.statement(a);
                }
            }
            S::WhileStatement(w) => {
                self.expression(&w.test);
                self.statement(&w.body);
            }
            S::DoWhileStatement(w) => {
                self.statement(&w.body);
                self.expression(&w.test);
            }
            S::ForStatement(f) => {
                match &f.init {
                    Some(ast::ForStatementInit::VariableDeclaration(d)) => self.declaration(d, false),
                    Some(other) => {
                        if let Some(e) = other.as_expression() {
                            self.expression(e);
                        }
                    }
                    None => {}
                }
                if let Some(t) = &f.test {
                    self.expression(t);
                }
                if let Some(u) = &f.update {
                    self.expression(u);
                }
                self.statement(&f.body);
            }
            S::ForInStatement(f) => {
                self.for_left(&f.left);
                self.expression(&f.right);
                self.statement(&f.body);
            }
            S::ForOfStatement(f) => {
                self.for_left(&f.left);
                self.assignment(&f.right);
                self.statement(&f.body);
            }
            S::SwitchStatement(sw) => {
                self.expression(&sw.discriminant);
                for c in &sw.cases {
                    if let Some(t) = &c.test {
                        self.expression(t);
                    }
                    self.statements(&c.consequent);
                }
            }
            S::TryStatement(t) => {
                self.statements(&t.block.body);
                if let Some(h) = &t.handler {
                    if let Some(p) = &h.param {
                        if !matches!(p.pattern, ast::BindingPattern::BindingIdentifier(_)) {
                            self.binding(&p.pattern);
                        }
                    }
                    self.statements(&h.body.body);
                }
                if let Some(f) = &t.finalizer {
                    self.statements(&f.body);
                }
            }
            S::LabeledStatement(l) => self.statement(&l.body),
            S::WithStatement(w) => {
                self.expression(&w.object);
                self.statement(&w.body);
            }
            S::ExportNamedDeclaration(e) => {
                if let Some(d) = &e.declaration {
                    match d {
                        ast::Declaration::VariableDeclaration(v) => self.declaration(v, false),
                        ast::Declaration::FunctionDeclaration(f) => self.function(f, false),
                        ast::Declaration::ClassDeclaration(c) => self.class(c),
                        _ => {}
                    }
                }
            }
            S::ExportDefaultDeclaration(e) => match &e.declaration {
                ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) => self.function(f, false),
                ast::ExportDefaultDeclarationKind::ClassDeclaration(c) => self.class(c),
                other => {
                    if let Some(x) = other.as_expression() {
                        self.assignment(x);
                    }
                }
            },
            _ => {}
        }
    }

    fn for_left(&mut self, left: &ast::ForStatementLeft<'_>) {
        match left {
            ast::ForStatementLeft::VariableDeclaration(d) => self.declaration(d, true),
            other => {
                if let Some(t) = other.as_assignment_target() {
                    self.state(|s| s.target(t));
                }
            }
        }
    }

    /// V8's `ParseVariableDeclarations`.
    fn declaration(&mut self, d: &ast::VariableDeclaration<'_>, for_in_of: bool) {
        for x in &d.declarations {
            self.state(|s| {
                match &x.id {
                    ast::BindingPattern::BindingIdentifier(id) => {
                        if x.init.is_some() || for_in_of || d.kind == ast::VariableDeclarationKind::Let {
                            s.push(&id.name, Kind::Variable);
                        }
                    }
                    p => s.binding(p),
                }
                if let Some(init) = &x.init {
                    if let ast::BindingPattern::BindingIdentifier(id) = &x.id {
                        s.name_next(init, &id.name);
                    }
                    s.assignment(init);
                    if matches!(x.id, ast::BindingPattern::BindingIdentifier(_)) {
                        if is_call(init) {
                            s.remove_last();
                        } else {
                            s.infer();
                        }
                    }
                }
            });
        }
    }

    /// A binding pattern as V8 parses one (`ParseBindingPattern`): an
    /// object's or array's as their literals.
    fn binding(&mut self, p: &ast::BindingPattern<'_>) {
        match p {
            ast::BindingPattern::BindingIdentifier(id) => self.push(&id.name, Kind::Variable),
            ast::BindingPattern::ObjectPattern(o) => {
                for prop in &o.properties {
                    self.state(|s| {
                        if prop.shorthand {
                            s.push(&super::property_key_to_string(&prop.key), Kind::Literal);
                            match &prop.value {
                                ast::BindingPattern::AssignmentPattern(a) => {
                                    s.binding(&a.left);
                                    s.assignment(&a.right);
                                }
                                v => s.binding(v),
                            }
                        } else {
                            s.key(&prop.key, prop.computed);
                            s.state(|s| s.binding_element(&prop.value));
                        }
                        s.infer();
                    });
                }
                if let Some(r) = &o.rest {
                    self.state(|s| {
                        s.state(|s| s.binding(&r.argument));
                        s.infer();
                    });
                }
            }
            ast::BindingPattern::ArrayPattern(a) => {
                for e in a.elements.iter().flatten() {
                    self.state(|s| s.binding_element(e));
                }
                if let Some(r) = &a.rest {
                    self.state(|s| s.binding(&r.argument));
                }
            }
            ast::BindingPattern::AssignmentPattern(a) => self.binding_element_default(a),
        }
    }

    /// An element of a pattern, as the assignment expression V8 parses it as.
    fn binding_element(&mut self, p: &ast::BindingPattern<'_>) {
        match p {
            ast::BindingPattern::AssignmentPattern(a) => self.binding_element_default(a),
            other => self.binding(other),
        }
    }

    /// `x = init` in a pattern: an assignment.
    fn binding_element_default(&mut self, a: &ast::AssignmentPattern<'_>) {
        self.binding(&a.left);
        if let ast::BindingPattern::BindingIdentifier(id) = &a.left {
            self.name_next(&a.right, &id.name);
        }
        self.assignment(&a.right);
        if is_call(&a.right) {
            self.remove_last();
        } else {
            self.infer();
        }
    }

    /// An assignment's target as V8 parses it (an expression, or the
    /// literal a pattern is).
    fn target(&mut self, t: &ast::AssignmentTarget<'_>) {
        match t {
            ast::AssignmentTarget::AssignmentTargetIdentifier(id) => self.push(&id.name, Kind::Variable),
            ast::AssignmentTarget::ArrayAssignmentTarget(a) => {
                for e in a.elements.iter().flatten() {
                    self.state(|s| s.target_maybe_default(e));
                }
                if let Some(r) = &a.rest {
                    self.state(|s| s.target(&r.target));
                }
            }
            ast::AssignmentTarget::ObjectAssignmentTarget(o) => {
                for p in &o.properties {
                    self.state(|s| {
                        match p {
                            ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(i) => {
                                s.push(&i.binding.name, Kind::Literal);
                                s.push(&i.binding.name, Kind::Variable);
                                if let Some(init) = &i.init {
                                    s.assignment(init);
                                }
                            }
                            ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(pp) => {
                                s.key(&pp.name, pp.computed);
                                s.state(|s| s.target_maybe_default(&pp.binding));
                            }
                        }
                        s.infer();
                    });
                }
                if let Some(r) = &o.rest {
                    self.state(|s| {
                        s.state(|s| s.target(&r.target));
                        s.infer();
                    });
                }
            }
            other => {
                if let Some(m) = other.as_member_expression() {
                    self.member(m);
                }
            }
        }
    }

    fn target_maybe_default(&mut self, t: &ast::AssignmentTargetMaybeDefault<'_>) {
        match t {
            ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                self.target(&d.binding);
                if let ast::AssignmentTarget::AssignmentTargetIdentifier(id) = &d.binding {
                    self.name_next(&d.init, &id.name);
                }
                self.assignment(&d.init);
                if is_call(&d.init) {
                    self.remove_last();
                } else {
                    self.infer();
                }
            }
            other => {
                if let Some(t) = other.as_assignment_target() {
                    self.target(t);
                }
            }
        }
    }

    /// A property's key: a name pushed, or a computed one's expression.
    fn key(&mut self, k: &ast::PropertyKey<'_>, computed: bool) {
        if computed {
            if let Some(e) = k.as_expression() {
                self.assignment(e);
            }
            return;
        }
        match k {
            ast::PropertyKey::PrivateIdentifier(p) => self.push(&format!("#{}", p.name), Kind::Literal),
            other => self.push(&super::property_key_to_string(other), Kind::Literal),
        }
    }

    /// V8's `ParseExpressionCoverGrammar`: each of a comma's an assignment
    /// expression.
    fn expression(&mut self, e: &ast::Expression<'_>) {
        match e {
            ast::Expression::SequenceExpression(s) => {
                for x in &s.expressions {
                    self.assignment(x);
                }
            }
            other => self.assignment(other),
        }
    }

    /// V8's `ParseAssignmentExpressionCoverGrammar`: a state of its own.
    fn assignment(&mut self, e: &ast::Expression<'_>) {
        self.state(|s| s.assignment_inner(e));
    }

    fn assignment_inner(&mut self, e: &ast::Expression<'_>) {
        match e {
            ast::Expression::AssignmentExpression(a) => {
                self.target(&a.left);
                let names = matches!(a.operator, ast::AssignmentOperator::Assign | ast::AssignmentOperator::LogicalOr | ast::AssignmentOperator::LogicalAnd | ast::AssignmentOperator::LogicalNullish);
                if let (true, ast::AssignmentTarget::AssignmentTargetIdentifier(id)) = (names, &a.left) {
                    self.name_next(&a.right, &id.name);
                }
                self.assignment(&a.right);
                if names && !is_call(&a.right) {
                    self.infer();
                } else {
                    self.remove_last();
                }
            }
            other => self.expr(other),
        }
    }

    fn member(&mut self, m: &ast::MemberExpression<'_>) {
        match m {
            ast::MemberExpression::StaticMemberExpression(s) => {
                self.expr(&s.object);
                self.push(&s.property.name, Kind::Literal);
            }
            ast::MemberExpression::ComputedMemberExpression(c) => {
                self.expr(&c.object);
                self.expression(&c.expression);
                // V8's `PushPropertyName`: a string's (no index's), else
                // `<computed>`.
                match &c.expression {
                    ast::Expression::StringLiteral(s) if !crate::value::is_index_key(&s.value) => self.push(&s.value, Kind::Literal),
                    _ => self.push("<computed>", Kind::Literal),
                }
            }
            ast::MemberExpression::PrivateFieldExpression(p) => {
                self.expr(&p.object);
                self.push(&format!("#{}", p.field.name), Kind::Literal);
            }
        }
    }

    fn args(&mut self, args: &[ast::Argument<'_>]) {
        for a in args {
            match a {
                ast::Argument::SpreadElement(sp) => self.assignment(&sp.argument),
                other => {
                    if let Some(e) = other.as_expression() {
                        self.assignment(e);
                    }
                }
            }
        }
    }

    fn call(&mut self, c: &ast::CallExpression<'_>) {
        match &c.callee {
            ast::Expression::Super(_) => {}
            // `(() => {…})()`: V8 compiles it with what encloses it.
            ast::Expression::ParenthesizedExpression(p) if matches!(p.expression, ast::Expression::ArrowFunctionExpression(_)) => {
                if let ast::Expression::ArrowFunctionExpression(a) = &p.expression {
                    self.state(|s| s.arrow(a, true));
                }
            }
            ast::Expression::ArrowFunctionExpression(a) if a.pife => self.arrow(a, true),
            callee => self.expr(callee),
        }
        self.args(&c.arguments);
        self.remove_last();
    }

    fn expr(&mut self, e: &ast::Expression<'_>) {
        if self.deeper() {
            self.expr_inner(e);
        }
        self.nesting -= 1;
    }

    fn expr_inner(&mut self, e: &ast::Expression<'_>) {
        use ast::Expression as E;
        match e {
            E::Identifier(id) => self.push(&id.name, Kind::Variable),
            E::StaticMemberExpression(_) | E::ComputedMemberExpression(_) | E::PrivateFieldExpression(_) => {
                if let Some(m) = e.as_member_expression() {
                    self.member(m);
                }
            }
            E::CallExpression(c) => self.call(c),
            E::NewExpression(n) => {
                self.expr(&n.callee);
                self.args(&n.arguments);
            }
            E::ChainExpression(c) => match &c.expression {
                ast::ChainElement::CallExpression(call) => self.call(call),
                ast::ChainElement::TSNonNullExpression(t) => self.expr(&t.expression),
                other => {
                    if let Some(m) = other.as_member_expression() {
                        self.member(m);
                    }
                }
            },
            E::TaggedTemplateExpression(t) => {
                self.expr(&t.tag);
                for x in &t.quasi.expressions {
                    self.expression(x);
                }
            }
            E::TemplateLiteral(t) => {
                for x in &t.expressions {
                    self.expression(x);
                }
            }
            E::ArrayExpression(a) => {
                for el in &a.elements {
                    match el {
                        ast::ArrayExpressionElement::SpreadElement(sp) => self.assignment(&sp.argument),
                        ast::ArrayExpressionElement::Elision(_) => {}
                        other => {
                            if let Some(x) = other.as_expression() {
                                self.assignment(x);
                            }
                        }
                    }
                }
            }
            E::ObjectExpression(o) => {
                for p in &o.properties {
                    self.state(|s| {
                        match p {
                            ast::ObjectPropertyKind::SpreadProperty(sp) => s.assignment(&sp.argument),
                            ast::ObjectPropertyKind::ObjectProperty(p) => s.property(p),
                        }
                        s.infer();
                    });
                }
            }
            // (`pife`: right after `(`, V8's PIFE, parsed at once.)
            E::FunctionExpression(f) => self.function(f, f.pife),
            E::ArrowFunctionExpression(a) => self.arrow(a, false),
            E::ClassExpression(c) => self.class(c),
            E::ConditionalExpression(c) => {
                self.expr(&c.test);
                self.assignment(&c.consequent);
                self.assignment(&c.alternate);
            }
            E::BinaryExpression(b) => {
                self.expr(&b.left);
                self.expr(&b.right);
            }
            E::LogicalExpression(l) => {
                self.expr(&l.left);
                self.expr(&l.right);
            }
            E::PrivateInExpression(p) => self.expr(&p.right),
            E::UnaryExpression(u) => self.expr(&u.argument),
            E::UpdateExpression(u) => {
                if let Some(m) = u.argument.as_member_expression() {
                    self.member(m);
                } else if let ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &u.argument {
                    self.push(&id.name, Kind::Variable);
                }
            }
            E::AwaitExpression(a) => self.expr(&a.argument),
            E::YieldExpression(y) => {
                if let Some(a) = &y.argument {
                    self.assignment(a);
                }
            }
            E::ParenthesizedExpression(p) => {
                // V8's PIFE: a function right after `(` is parsed at once.
                let first = match &p.expression {
                    E::SequenceExpression(s) => s.expressions.first(),
                    other => Some(other),
                };
                if let Some(E::FunctionExpression(f)) = first {
                    let pife = f.span.start;
                    match &p.expression {
                        E::SequenceExpression(s) => {
                            for (i, x) in s.expressions.iter().enumerate() {
                                match x {
                                    E::FunctionExpression(f) if i == 0 && f.span.start == pife => self.state(|s| s.function(f, true)),
                                    other => self.assignment(other),
                                }
                            }
                        }
                        _ => self.state(|s| s.function(f, true)),
                    }
                } else {
                    self.expression(&p.expression);
                }
            }
            E::SequenceExpression(_) => self.expression(e),
            E::AssignmentExpression(_) => self.assignment(e),
            E::ImportExpression(i) => {
                self.assignment(&i.source);
                if let Some(o) = &i.options {
                    self.assignment(o);
                }
            }
            E::TSAsExpression(t) => self.expr(&t.expression),
            E::TSSatisfiesExpression(t) => self.expr(&t.expression),
            E::TSNonNullExpression(t) => self.expr(&t.expression),
            E::TSTypeAssertion(t) => self.expr(&t.expression),
            E::TSInstantiationExpression(t) => self.expr(&t.expression),
            _ => {}
        }
    }

    /// An object literal's property (V8's `ParseObjectPropertyDefinition`).
    fn property(&mut self, p: &ast::ObjectProperty<'_>) {
        self.key(&p.key, p.computed);
        let name = (!p.computed).then(|| super::property_key_to_string(&p.key));
        if p.method || p.kind != ast::PropertyKind::Init {
            if let ast::Expression::FunctionExpression(f) = &p.value {
                // A method: named by its key (a computed one's not, at parse time).
                if let Some(n) = &name {
                    self.own = Some((f.span.start, n.clone()));
                }
                self.method(f, p.computed);
            }
            return;
        }
        if p.shorthand {
            if let ast::Expression::Identifier(id) = &p.value {
                self.push(&id.name, Kind::Variable);
                return;
            }
        }
        if let Some(n) = &name {
            self.name_next(&p.value, n);
        }
        self.assignment(&p.value);
    }

    /// A method's function (an object literal's, a class's): collected only
    /// at a computed key (none named it).
    fn method(&mut self, f: &ast::Function<'_>, computed: bool) {
        let own = self.own_name(f.span.start);
        self.lazily(own.as_deref(), |s| s.function_body(f));
        if computed {
            self.add(f.span.start);
        }
    }

    /// A function (no arrow): its body lazily (unless `eager`); collected
    /// if it has no name of its own.
    fn function(&mut self, f: &ast::Function<'_>, eager: bool) {
        let own = self.own_name(f.span.start).or_else(|| f.id.as_ref().map(|i| i.name.to_string()));
        if eager {
            self.function_body(f);
        } else {
            self.lazily(own.as_deref(), |s| s.function_body(f));
        }
        if f.id.is_none() && f.r#type == ast::FunctionType::FunctionExpression {
            // (One V8 compiles at once keeps no name it guesses.)
            let r = self.recording;
            self.recording = r && !eager;
            self.add(f.span.start);
            self.recording = r;
        }
    }

    fn function_body(&mut self, f: &ast::Function<'_>) {
        // V8's `ParseFormalParameter`: each a state, its initializer not inferred through.
        for p in &f.params.items {
            self.state(|s| {
                s.binding(&p.pattern);
                if let Some(init) = &p.initializer {
                    s.assignment(init);
                }
            });
        }
        if let Some(r) = &f.params.rest {
            self.state(|s| s.binding(&r.rest.argument));
        }
        if let Some(b) = &f.body {
            self.statements(&b.statements);
        }
    }

    /// An arrow: parsed with what encloses it (its parameters as the
    /// expression V8 parses them as first), compiled of its own parse
    /// unless `eager` (called as soon as it is made).
    fn arrow(&mut self, a: &ast::ArrowFunctionExpression<'_>, eager: bool) {
        let own = self.own_name(a.span.start);
        let walk = |s: &mut Self| {
            for p in &a.params.items {
                s.state(|s| match &p.initializer {
                    Some(init) => {
                        s.binding(&p.pattern);
                        if let ast::BindingPattern::BindingIdentifier(id) = &p.pattern {
                            s.name_next(init, &id.name);
                        }
                        s.assignment(init);
                        if is_call(init) {
                            s.remove_last();
                        } else {
                            s.infer();
                        }
                    }
                    None => match &p.pattern {
                        ast::BindingPattern::AssignmentPattern(ap) => s.binding_element_default(ap),
                        other => s.binding(other),
                    },
                });
            }
            if let Some(r) = &a.params.rest {
                s.state(|s| s.binding(&r.rest.argument));
            }
            s.arrow_body(a);
        };
        if eager {
            walk(self);
        } else {
            self.not_own(walk);
            self.lazily(own.as_deref(), |s| {
                for p in &a.params.items {
                    s.state(|s| {
                        s.binding(&p.pattern);
                        if let Some(init) = &p.initializer {
                            s.assignment(init);
                        }
                    });
                }
                if let Some(r) = &a.params.rest {
                    s.state(|s| s.binding(&r.rest.argument));
                }
                s.arrow_body(a);
            });
        }
        self.add(a.span.start);
    }

    fn arrow_body(&mut self, a: &ast::ArrowFunctionExpression<'_>) {
        if a.expression {
            if let Some(ast::Statement::ExpressionStatement(e)) = a.body.statements.first() {
                self.assignment(&e.expression);
            }
        } else {
            self.statements(&a.body.statements);
        }
    }

    /// A class (V8's `ParseClassLiteral`): its heritage, each member a
    /// state; its constructor collected (named or not).
    fn class(&mut self, c: &ast::Class<'_>) {
        let own = self.own_name(c.span.start).or_else(|| c.id.as_ref().map(|i| i.name.to_string()));
        if let Some(sup) = &c.super_class {
            self.state(|s| s.expr(sup));
        }
        // (Its fields' values and static blocks named with what encloses it,
        // as V8 names them.)
        for el in &c.body.body {
            match el {
                ast::ClassElement::StaticBlock(b) => self.statements(&b.body),
                ast::ClassElement::MethodDefinition(m) => self.state(|s| {
                    s.key(&m.key, m.computed);
                    let name = if m.kind == ast::MethodDefinitionKind::Constructor { own.clone() } else { (!m.computed).then(|| super::property_key_to_string(&m.key)) };
                    if let Some(n) = name {
                        s.own = Some((m.value.span.start, n));
                    }
                    s.method(&m.value, m.computed);
                    s.infer();
                }),
                ast::ClassElement::PropertyDefinition(p) => self.state(|s| {
                    s.key(&p.key, p.computed);
                    if let Some(v) = &p.value {
                        if !p.computed {
                            s.name_next(v, &super::property_key_to_string(&p.key));
                        }
                        s.assignment(v);
                    }
                    s.infer();
                }),
                ast::ClassElement::AccessorProperty(p) => self.state(|s| {
                    s.key(&p.key, p.computed);
                    if let Some(v) = &p.value {
                        s.assignment(v);
                    }
                    s.infer();
                }),
                ast::ClassElement::TSIndexSignature(_) => {}
            }
        }
        self.add(c.span.start);
    }
}
