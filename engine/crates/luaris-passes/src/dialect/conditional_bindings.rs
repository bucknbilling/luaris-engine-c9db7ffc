//! Luau conditional bindings (RFC 238): `if local`, `elseif local`, `while
//! local` and their `const` forms, as statements and as if-expressions.
//!
//! The binding (`local x: T =`) is masked so its initializer parses as an
//! ordinary condition. The parsed tree then locates each branch and the
//! original text is rewritten in place: tokens keep their order and lines, so
//! the initializer is evaluated exactly where and when it was before.
//!
//! `if local x = E then A elseif local y = F then B else C end` becomes
//! `do local t0 = E if t0 then local x = t0; A else do local t1 = F if t1 then
//! local y = t1; B else C end end end end`; fresh temporaries keep a binding
//! out of later conditions and `else`.
//! `while local x = E do B end` becomes
//! `while true do local x = E if not x then break end B end`.
//! The expression `if local x = E then A else B` becomes
//! `(function(t0, f) return f(t0) end)(E, function(t0) if t0 then
//! local x = t0; return (A) end return (B) end)`, forwarding `...` when the
//! branches use it.

use std::collections::BTreeMap;

use full_moon::{
    ast::{luau::IfExpression, Expression, FunctionBody, If, While},
    tokenizer::{Lexer, LexerResult, Symbol, TokenReference, TokenType},
    visitors::{Visit, Visitor},
    LuaVersion,
};

use super::NormalizedSource;

struct Binding {
    declaration: (usize, usize),
    constant: bool,
    name: (usize, usize),
    text: String,
    equal: (usize, usize),
}

impl Binding {
    fn keyword(&self) -> &'static str {
        if self.constant { "const" } else { "local" }
    }
}

fn span(token: &TokenReference) -> (usize, usize) {
    (token.token().start_position().bytes(), token.token().end_position().bytes())
}

// Cheap gate: a binding needs `if`/`while` followed by `local`, `const` or a comment.
fn may_bind(source: &str) -> bool {
    let bytes = source.as_bytes();
    ["if", "while"].iter().any(|keyword| {
        source.match_indices(keyword).any(|(at, _)| {
            let end = at + keyword.len();
            if bytes.get(end).is_some_and(|byte| *byte == b'_' || byte.is_ascii_alphanumeric()) {
                return false;
            }
            let rest = source[end..].trim_start();
            rest.starts_with("local") || rest.starts_with("const") || rest.starts_with("--")
        })
    })
}

enum Scan {
    Idle,
    Keyword(usize),
    Declared(usize, (usize, usize), bool),
    Named(usize, (usize, usize), bool, (usize, usize), String),
    Typed(usize, (usize, usize), bool, (usize, usize), String, usize),
}

/// Bindings keyed by the byte offset of their `if`/`elseif`/`while` keyword.
fn bindings(source: &str) -> Option<BTreeMap<usize, Binding>> {
    let mut lexer = Lexer::borrowed(source, LuaVersion::luau().with_lua53());
    let mut found = BTreeMap::new();
    let mut state = Scan::Idle;
    while let Some(token) = lexer.consume() {
        let LexerResult::Ok(token) = token else { return None };
        let range = span(&token);
        let identifier = match token.token_type() {
            TokenType::Identifier { identifier } => Some(identifier.as_str()),
            _ => None,
        };
        let mut record = |keyword, declaration, constant, name, text, equal| {
            found.insert(keyword, Binding { declaration, constant, name, text, equal });
            Scan::Idle
        };
        state = match state {
            Scan::Keyword(at) if token.is_symbol(Symbol::Local) => Scan::Declared(at, range, false),
            // `const` is contextual: only `const Name` starts a binding.
            Scan::Keyword(at) if identifier == Some("const") => Scan::Declared(at, range, true),
            Scan::Declared(at, declaration, constant) if identifier.is_some() => {
                Scan::Named(at, declaration, constant, range, identifier.unwrap_or_default().to_owned())
            }
            Scan::Named(at, declaration, constant, name, text) if token.is_symbol(Symbol::Equal) => {
                record(at, declaration, constant, name, text, range)
            }
            Scan::Named(at, declaration, constant, name, text) if token.is_symbol(Symbol::Colon) => {
                Scan::Typed(at, declaration, constant, name, text, 0)
            }
            Scan::Typed(at, declaration, constant, name, text, depth) => {
                let symbol = |symbols: &[Symbol]| symbols.iter().any(|symbol| token.is_symbol(*symbol));
                if symbol(&[Symbol::LeftParen, Symbol::LeftBrace, Symbol::LeftBracket]) {
                    Scan::Typed(at, declaration, constant, name, text, depth + 1)
                } else if depth > 0 && symbol(&[Symbol::RightParen, Symbol::RightBrace, Symbol::RightBracket]) {
                    Scan::Typed(at, declaration, constant, name, text, depth - 1)
                } else if depth == 0 && token.is_symbol(Symbol::Equal) {
                    record(at, declaration, constant, name, text, range)
                } else if depth == 0 && symbol(&[Symbol::RightParen, Symbol::RightBrace, Symbol::RightBracket, Symbol::Then, Symbol::Do, Symbol::End, Symbol::Semicolon]) {
                    Scan::Idle
                } else {
                    Scan::Typed(at, declaration, constant, name, text, depth)
                }
            }
            _ => Scan::Idle,
        };
        if matches!(state, Scan::Idle)
            && (token.is_symbol(Symbol::If) || token.is_symbol(Symbol::ElseIf) || token.is_symbol(Symbol::While))
        {
            state = Scan::Keyword(range.0);
        }
    }
    Some(found)
}

pub(super) fn lower(source: NormalizedSource) -> NormalizedSource {
    if !may_bind(&source.source) {
        return source;
    }
    let Some(sites) = bindings(&source.source).filter(|sites| !sites.is_empty()) else {
        return source;
    };
    let mut masked = source.source.clone().into_bytes();
    for binding in sites.values() {
        for byte in &mut masked[binding.declaration.0..binding.equal.1] {
            if !matches!(byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    let Ok(masked) = String::from_utf8(masked) else { return source };
    let Ok(ast) = luaris_ast::parse(&masked) else {
        // The next parse fails on this same text. Masking keeps every byte
        // offset, so it reports the remaining error instead of the binding.
        let mut source = source;
        source.source = masked;
        return source;
    };
    let mut lowering = Lowering {
        prefix: super::fresh_temp(&source.source, "__bind", &mut 0),
        sites,
        serial: 0,
        edits: Vec::new(),
    };
    lowering.visit_ast(&ast);
    // Nested if-expressions can close at one offset: the inner one closes first.
    lowering.edits.sort_by_key(|edit| (edit.start, edit.end != edit.start, std::cmp::Reverse(edit.order)));
    source.edited(lowering.edits.into_iter().map(|edit| (edit.start, edit.end, edit.text)))
}

struct Edit {
    start: usize,
    end: usize,
    order: usize,
    text: String,
}

struct Lowering {
    sites: BTreeMap<usize, Binding>,
    prefix: String,
    serial: usize,
    edits: Vec<Edit>,
}

impl Lowering {
    fn site(&mut self, keyword: &TokenReference) -> Option<Binding> {
        self.sites.remove(&span(keyword).0)
    }

    fn temporary(&mut self) -> String {
        self.serial += 1;
        format!("{}_{}", self.prefix, self.serial - 1)
    }

    fn edit(&mut self, (start, end): (usize, usize), text: impl Into<String>) {
        let order = self.edits.len();
        self.edits.push(Edit { start, end, order, text: text.into() });
    }
}

#[derive(Default)]
struct Varargs {
    depth: usize,
    found: bool,
}

impl Visitor for Varargs {
    fn visit_function_body(&mut self, _: &FunctionBody) { self.depth += 1; }
    fn visit_function_body_end(&mut self, _: &FunctionBody) { self.depth -= 1; }
    fn visit_expression(&mut self, expression: &Expression) {
        if let Expression::Symbol(token) = expression {
            self.found |= self.depth == 0 && token.is_symbol(Symbol::Ellipsis);
        }
    }
}

impl Visitor for Lowering {
    fn visit_if(&mut self, node: &If) {
        let mut ends = 0;
        let branches = std::iter::once((node.if_token(), node.then_token(), "do")).chain(
            node.else_if().into_iter().flatten().map(|branch| (branch.else_if_token(), branch.then_token(), "else do")),
        );
        for (keyword, then, opening) in branches {
            let Some(binding) = self.site(keyword) else { continue };
            let temporary = self.temporary();
            ends += if opening == "do" { 1 } else { 2 };
            self.edit(span(keyword), opening);
            self.edit(binding.name, temporary.as_str());
            self.edit(span(then), format!("if {temporary} then {} {} = {temporary};", binding.keyword(), binding.text));
        }
        if ends > 0 {
            self.edit(span(node.end_token()), format!("end{}", " end".repeat(ends)));
        }
    }

    fn visit_while(&mut self, node: &While) {
        let Some(binding) = self.site(node.while_token()) else { return };
        self.edit(binding.declaration, format!("true do {}", binding.keyword()));
        self.edit(span(node.do_token()), format!("if not {} then break end", binding.text));
    }

    fn visit_if_expression(&mut self, node: &IfExpression) {
        let branches = std::iter::once((node.if_token(), node.condition(), node.then_token(), node.if_expression()))
            .chain(node.else_if_expressions().into_iter().flatten().map(|branch| {
                (branch.else_if_token(), branch.condition(), branch.then_token(), branch.expression())
            }))
            .collect::<Vec<_>>();
        let Some(first) = branches.iter().position(|branch| self.sites.contains_key(&span(branch.0).0)) else {
            return;
        };
        // Everything after the first initializer moves into closures.
        let mut varargs = Varargs::default();
        for (index, (_, condition, _, value)) in branches.iter().enumerate().skip(first) {
            if index > first {
                condition.visit(&mut varargs);
            }
            value.visit(&mut varargs);
        }
        node.else_expression().visit(&mut varargs);
        let dots = if varargs.found { ", ..." } else { "" };
        let mut bound = 0;
        let mut previous = false;
        for (index, (keyword, _, then, _)) in branches.iter().enumerate() {
            let binding = self.site(keyword);
            let opening = match (previous, binding.is_some()) {
                (true, true) => ") end return ((function(",
                (true, false) => ") end return (if",
                (false, true) if index == 0 => "(function(",
                (false, true) => "else (function(",
                (false, false) => "",
            };
            if !opening.is_empty() {
                self.edit(span(keyword), opening);
            }
            previous = binding.is_some();
            let Some(binding) = binding else { continue };
            bound += 1;
            let value = self.temporary();
            let function = self.temporary();
            self.edit(binding.declaration, "");
            self.edit(binding.name, value.as_str());
            self.edit(binding.equal, format!(", {function}{dots}) return {function}({value}{dots}) end)("));
            self.edit(
                span(then),
                format!(", function({value}{dots}) if {value} then {} {} = {value}; return (", binding.keyword(), binding.text),
            );
        }
        if previous {
            self.edit(span(node.else_token()), ") end return (");
        }
        let end = super::cfx_optional::expression_end(node.else_expression());
        self.edit((end, end), format!(") end{dots})").repeat(bound));
    }
}

#[cfg(test)]
mod tests {
    use super::super::{normalize, normalize_with_locations, Dialect};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn lower(source: &str) -> String {
        let output = normalize(source, Dialect::Standard);
        luaris_ast::parse(&output).unwrap_or_else(|errors| panic!("{errors:?}\n{output}"));
        output
    }

    fn run_luau(source: &str) -> Option<String> {
        static ID: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "luaris-binding-{}-{}.luau",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, source).unwrap();
        let output = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".to_owned()))
            .arg(&path)
            .output();
        let _ = std::fs::remove_file(path);
        match output {
            Ok(output) => {
                assert!(output.status.success(), "{}\n{source}", String::from_utf8_lossy(&output.stderr));
                Some(String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("failed to run Luau: {error}"),
        }
    }

    // Each pair is a conditional binding program and its hand-desugared form.
    const CASES: &[(&str, &str)] = &[
        (
            "local function f() return 5, 6 end\nif local x = f() then print('if', x) end\nprint(x)",
            "local function f() return 5, 6 end\ndo local x = f() if x then print('if', x) end end\nprint(x)",
        ),
        (
            "local x, guest = 'outer', 'g'\nif local x = false then print('t', x)\nelseif local g = guest then print('elseif', g, x)\nelse print('else', x, g) end\nprint(x, g)",
            "local x, guest = 'outer', 'g'\ndo local x0 = false if x0 then local x = x0 print('t', x)\nelse do local g0 = guest if g0 then local g = g0 print('elseif', g, x)\nelse print('else', x, g) end end end end\nprint(x, g)",
        ),
        (
            "local a = 'outer'\nif local a = nil then print(1) elseif local b = a then print('b', b) elseif a then print('plain', a) else print('none') end",
            "local a = 'outer'\nif false then elseif a then local b = a print('b', b) elseif a then print('plain', a) else print('none') end",
        ),
        (
            "local n = 0\nlocal function g() n += 1 if n <= 3 then return n end return nil end\nlocal fs = {}\nwhile local v: number? = g() do\n  fs[#fs + 1] = function() return v end\n  if v == 2 then continue end\n  print('body', v)\n  v = 10\nend\nfor _, f in fs do print(f()) end\nprint(v)",
            "local n = 0\nlocal function g() n += 1 if n <= 3 then return n end return nil end\nlocal fs = {}\nwhile true do local v = g() if not v then break end\n  fs[#fs + 1] = function() return v end\n  if v == 2 then continue end\n  print('body', v)\n  v = 10\nend\nfor _, f in fs do print(f()) end\nprint(v)",
        ),
        (
            "local x = {next = {v = 2}, v = 1}\nlocal seen = 0\nwhile local x = x.next do seen += 1 print(x.v) if seen == 2 then break end end\nprint(x.v)",
            "local x = {next = {v = 2}, v = 1}\nlocal seen = 0\nwhile true do local y = x.next if not y then break end seen += 1 print(y.v) if seen == 2 then break end end\nprint(x.v)",
        ),
        (
            "local const = true\nif const then print('name') end\nif const c = 4 then print('const', c) end\nwhile const then_ = false do end",
            "local const = true\nif const then print('name') end\ndo local c = 4 if c then print('const', c) end end",
        ),
        (
            "local function two() return 1, 2 end\nlocal users = {[1] = {name = 'ann'}}\nprint(if local u = users[1] then u.name else 'anon', if local u = users[2] then u.name else 'anon')\nprint(select('#', if local p = two() then two() else 0), (if local q = two() then q else 0) + 1)\nlocal label = if local a = users[3] then a.name elseif local b = users[1] then b.name .. '!' else 'unknown'\nprint(label, `v={if local z = 3 then z else 0}`)",
            "local function two() return 1, 2 end\nlocal users = {[1] = {name = 'ann'}}\nprint('ann', 'anon')\nprint(1, 2)\nprint('ann!', 'v=3')",
        ),
        (
            "local function va(...)\n  local r = if local first = ... then select('#', ...) elseif ... then 'never' else -1\n  return r\nend\nprint(va(1, nil, 3), va())\nlocal function plain(x)\n  return if local y = x then y + 1 elseif x == false then 'f' else 'nil'\nend\nprint(plain(1), plain(false), plain(nil))",
            "print(3, -1)\nprint(2, 'f', 'nil')",
        ),
        (
            "local log = {}\nlocal function f(tag, v) log[#log + 1] = tag return v end\nif local a = f('a', false) then f('A', a) elseif local b = f('b', 1) then f('B', b) elseif local c = f('c', 2) then f('C', c) end\nlocal r = if local x = f('x', nil) then f('X', x) elseif local y = f('y', 'Y') then f('Y!', y) else f('else', 0)\nprint(table.concat(log, ','), r)",
            "print('a,b,B,x,y,Y!', 'Y')",
        ),
    ];

    #[test]
    fn conditional_bindings_lower_to_standard_syntax_with_rfc_semantics() {
        for (source, reference) in CASES {
            let lowered = lower(source);
            assert!(!lowered.contains("if local") && !lowered.contains("while local"), "{lowered}");
            let Some(expected) = run_luau(reference) else {
                eprintln!("skipping Luau runtime assertion: executable not found");
                return;
            };
            assert_eq!(run_luau(&lowered).unwrap(), expected, "{lowered}");
        }
    }

    #[test]
    fn protected_conditional_bindings_match_the_desugared_program() {
        use crate::bytecode_vm::BytecodeVm;
        use luaris_ast::Transform;
        for (index, (source, reference)) in CASES.iter().enumerate() {
            let lowered = lower(source);
            let protected = std::thread::Builder::new()
                .stack_size(256 * 1024 * 1024)
                .spawn(move || luaris_ast::print(&BytecodeVm::new(41 + index as u64).apply(luaris_ast::parse(&lowered).unwrap())))
                .unwrap()
                .join()
                .unwrap();
            let Some(expected) = run_luau(reference) else { return };
            assert_eq!(run_luau(&protected).unwrap(), expected, "{source}");
        }
    }

    #[test]
    fn invalid_or_ordinary_conditions_are_not_rewritten() {
        for invalid in [
            "if local a, b = 1, 2 then end",
            "if local x then end",
            "if local x = then end",
            "while local function f() end do end",
            "if local x: = 1 then end",
            "if local x = 1 in x > 0 then end",
            "local y = if local x = 1 then x",
        ] {
            assert!(luaris_ast::parse(&normalize(invalid, Dialect::Standard)).is_err(), "{invalid}");
        }
        for ordinary in [
            "local const = 1 if const then end while const do break end",
            "local s = 'if local x = 1 then' -- while local y = 2 do\nreturn s",
            "if const(1) then end",
        ] {
            assert_eq!(normalize(ordinary, Dialect::Standard), ordinary);
        }
    }

    #[test]
    fn lowering_keeps_lines_comments_and_avoids_customer_names() {
        let source = "local __bind0_0 = 1\nif --[[c]] local x: {\n  n: number\n} = {n = 2} then\n  print(x.n)\nelseif local y = 3 then print(y)\nend\nwhile local z = nil do end\nreturn __bind0_0";
        let out = normalize_with_locations(source, Dialect::Standard);
        luaris_ast::parse(&out.source).unwrap();
        assert_eq!(out.source.matches("__bind0_0").count(), 2, "{}", out.source);
        assert!(out.source.contains("--[[c]] local __bind1_0: {"), "{}", out.source);
        assert_eq!(out.source.lines().count(), source.lines().count());
        for (word, line) in [("print(x.n)", 5), ("print(y)", 6), ("break", 8), ("return", 9)] {
            assert_eq!(out.original_line(out.source.find(word).unwrap()), Some(line), "{word}: {}", out.source);
        }
        let error = luaris_ast::parse(&normalize("if local x = 1 then end\nlocal = 2", Dialect::Standard)).unwrap_err();
        assert_eq!(error[0].range().0.line(), 2);
    }
}
