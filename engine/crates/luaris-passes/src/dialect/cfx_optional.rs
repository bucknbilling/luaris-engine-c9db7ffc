use std::collections::{BTreeMap, BTreeSet, HashSet};

use full_moon::{
    ast::{Assignment, BinOp, CompoundOp, Expression, FunctionArgs, FunctionBody, FunctionCall, Index, LocalAssignment, Prefix, Stmt, Suffix, Var, VarExpression},
    node::Node,
    tokenizer::{Lexer, LexerResult, Symbol, Token, TokenType},
    visitors::{Visit, Visitor},
    LuaVersion,
};

use super::NormalizedSource;

struct Chain {
    start: usize,
    end: usize,
    guards: Vec<usize>,
    forwards_varargs: bool,
    statement: bool,
    compound: Option<CompoundWrite>,
    unpack: Option<UnpackWrite>,
}

enum Usage<'a> {
    Read,
    Call,
    Assignment(&'a Assignment),
    Compound(CompoundWrite),
    Unpack(UnpackWrite),
}

#[derive(Clone)]
struct CompoundWrite {
    receiver_end: usize,
    key: CompoundKey,
    rhs_start: usize,
    end: usize,
    operator: &'static str,
    bitwise: bool,
}

#[derive(Clone)]
enum CompoundKey {
    Name(String),
    Field(String),
    Expression(usize, usize),
}

#[derive(Clone)]
struct UnpackWrite {
    keyword: usize,
    rhs_start: usize,
    end: usize,
    keys: Vec<String>,
}

struct Chains {
    pending: BTreeSet<usize>,
    unpacks: BTreeSet<usize>,
    bitwise: BTreeMap<usize, (usize, &'static str)>,
    found: Vec<Chain>,
}

impl Chains {
    fn plain_unpack(&mut self, start: usize, write: UnpackWrite) {
        self.found.push(Chain {
            start, end: write.end, guards: Vec::new(), forwards_varargs: false,
            statement: true, compound: None, unpack: Some(write),
        });
    }

    fn read<'a>(&mut self, prefix: &Prefix, suffixes: impl Iterator<Item = &'a Suffix>, usage: Usage<'_>) {
        let statement = !matches!(usage, Usage::Read);
        let Some((start, end)) = prefix.range() else { return };
        let mut previous_end = match prefix {
            Prefix::Expression(expression) => match expression.as_ref() {
                Expression::Parentheses { contained, .. } => contained.tokens().1.token().end_position().bytes(),
                _ => end.bytes(),
            },
            _ => end.bytes(),
        };
        let mut guards = Vec::new();
        let mut dots = FreeVarargs::default();
        for suffix in suffixes {
            let Some((start, end)) = suffix.range() else { return };
            if previous_end > start.bytes() {
                return;
            }
            let mut marks = self.pending.range(previous_end..start.bytes());
            if let Some(&guard) = marks.next() {
                if marks.next().is_some() {
                    return;
                }
                guards.push(guard);
            }
            if !statement && !guards.is_empty() && !dots.found {
                suffix.visit(&mut dots);
            }
            previous_end = match suffix {
                Suffix::Index(Index::Brackets { brackets, .. }) => brackets.tokens().1.token().end_position().bytes(),
                _ => end.bytes(),
            };
        }
        if !guards.is_empty() || matches!(usage, Usage::Unpack(_) | Usage::Compound(_)) {
            for guard in &guards {
                self.pending.remove(guard);
            }
            let end = match &usage {
                Usage::Assignment(node) => node.expressions().iter().last()
                    .map(expression_end).unwrap_or(previous_end),
                Usage::Compound(write) => write.end,
                Usage::Unpack(write) => write.end,
                _ => previous_end,
            };
            let (compound, unpack) = match usage {
                Usage::Compound(write) => (Some(write), None),
                Usage::Unpack(write) => (None, Some(write)),
                _ => (None, None),
            };
            self.found.push(Chain {
                start: start.bytes(), end, guards,
                forwards_varargs: dots.found, statement, compound, unpack,
            });
        }
    }
}

impl Visitor for Chains {
    fn visit_stmt(&mut self, statement: &Stmt) {
        match statement {
            Stmt::FunctionCall(call) => self.read(call.prefix(), call.suffixes(), Usage::Call),
            Stmt::CompoundAssignment(write) => {
                let Some(rhs_start) = write.rhs().start_position().map(|pos| pos.bytes()) else { return; };
                let offset = write.compound_operator().token().token().start_position().bytes();
                let (operator, bitwise) = if let Some(&(_, operator)) = self.bitwise.get(&offset) {
                    (operator, true)
                } else {
                    let op = match write.compound_operator() {
                        CompoundOp::PlusEqual(_) => "+",
                        CompoundOp::MinusEqual(_) => "-",
                        CompoundOp::StarEqual(_) => "*",
                        CompoundOp::SlashEqual(_) => "/",
                        _ => return,
                    };
                    (op, false)
                };
                let end = expression_end(write.rhs());
                match write.lhs() {
                    Var::Name(name) => {
                        let start = name.token().start_position().bytes();
                        let key = CompoundKey::Name(name.token().to_string());
                        self.found.push(Chain {
                            start, end, guards: Vec::new(), forwards_varargs: false,
                            statement: true, unpack: None,
                            compound: Some(CompoundWrite { receiver_end: start, key, rhs_start, end, operator, bitwise }),
                        });
                    }
                    Var::Expression(target) => {
                        let Some(Suffix::Index(index)) = target.suffixes().last() else { return; };
                        let Some(receiver_end) = index.start_position().map(|pos| pos.bytes()) else { return; };
                        let key = match index {
                            Index::Dot { name, .. } => CompoundKey::Field(name.token().to_string()),
                            Index::Brackets { brackets, .. } => {
                                let (open, close) = brackets.tokens();
                                CompoundKey::Expression(open.token().end_position().bytes(), close.token().start_position().bytes())
                            }
                            _ => return,
                        };
                        self.read(target.prefix(), target.suffixes(), Usage::Compound(CompoundWrite {
                            receiver_end, key, rhs_start, end, operator, bitwise,
                        }));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn visit_assignment(&mut self, node: &Assignment) {
        let keyword = node.equal_token().token().start_position().bytes();
        let mut usage = Usage::Assignment(node);
        if self.unpacks.contains(&keyword) {
            let keys = node.variables().iter().map(assignment_key).collect::<Option<Vec<_>>>();
            let Some(keys) = keys else { return; };
            let Some(write) = UnpackWrite::new(keyword, node.expressions().iter(), keys) else { return; };
            usage = Usage::Unpack(write);
        }
        // The Cfx parser lets the first guarded target skip the whole assignment.
        if let Some(Var::Expression(target)) = node.variables().iter().next() {
            self.read(target.prefix(), target.suffixes(), usage);
        } else if let Usage::Unpack(write) = usage {
            if let Some(start) = node.start_position() {
                self.plain_unpack(start.bytes(), write);
            }
        }
    }

    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        let Some(equal) = node.equal_token() else { return; };
        let keyword = equal.token().start_position().bytes();
        if !self.unpacks.contains(&keyword) {
            return;
        }
        let keys = node.names().iter().map(|name| format!("\"{}\"", name.token())).collect();
        if let Some(write) = UnpackWrite::new(keyword, node.expressions().iter(), keys) {
            self.plain_unpack(node.local_token().token().start_position().bytes(), write);
        }
    }

    fn visit_var_expression(&mut self, node: &VarExpression) {
        self.read(node.prefix(), node.suffixes(), Usage::Read);
    }
    fn visit_function_call(&mut self, node: &FunctionCall) {
        self.read(node.prefix(), node.suffixes(), Usage::Read);
    }
}

impl UnpackWrite {
    fn new<'a>(keyword: usize, mut values: impl Iterator<Item = &'a Expression>, keys: Vec<String>) -> Option<Self> {
        let rhs = values.next()?;
        if values.next().is_some() {
            return None;
        }
        Some(Self {
            keyword, rhs_start: rhs.start_position()?.bytes(), end: expression_end(rhs), keys,
        })
    }
}

fn assignment_key(variable: &Var) -> Option<String> {
    match variable {
        Var::Name(name) => Some(format!("\"{}\"", name.token())),
        Var::Expression(target) => match target.suffixes().last()? {
            Suffix::Index(Index::Dot { name, .. }) => Some(format!("\"{}\"", name.token())),
            Suffix::Index(Index::Brackets { expression, .. }) => match expression {
                Expression::String(token) => Some(token.token().to_string()),
                Expression::Number(token) => {
                    let text = token.token().to_string();
                    let key = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                        Some(hex) => u8::from_str_radix(hex, 16).ok()?,
                        None => text.parse::<u8>().ok()?,
                    };
                    Some(key.to_string())
                }
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn expression_end(expression: &Expression) -> usize {
    #[derive(Default)]
    struct End(usize);
    impl Visitor for End {
        fn visit_token(&mut self, token: &Token) {
            if !matches!(token.token_type(), TokenType::Whitespace { .. } | TokenType::SingleLineComment { .. } | TokenType::MultiLineComment { .. }) {
                self.0 = self.0.max(token.end_position().bytes());
            }
        }
    }
    let mut end = End::default();
    expression.visit(&mut end);
    end.0
}

#[derive(Default)]
struct FreeVarargs {
    depth: usize,
    found: bool,
}

impl Visitor for FreeVarargs {
    fn visit_function_body(&mut self, _: &FunctionBody) { self.depth += 1; }
    fn visit_function_body_end(&mut self, _: &FunctionBody) { self.depth -= 1; }
    fn visit_token(&mut self, token: &Token) {
        self.found |= self.depth == 0 && matches!(token.token_type(), TokenType::Symbol { symbol: Symbol::Ellipsis });
    }
}

pub(super) fn lower_hashes(source: NormalizedSource, prefix: &str) -> NormalizedSource {
    #[derive(Default)]
    struct HashContexts {
        calls: HashSet<usize>,
        exponents: HashSet<usize>,
    }
    impl Visitor for HashContexts {
        fn visit_function_args(&mut self, args: &FunctionArgs) {
            if let FunctionArgs::String(token) = args {
                self.calls.insert(token.token().start_position().bytes());
            }
        }
        fn visit_expression(&mut self, expression: &Expression) {
            if let Expression::BinaryOperator { lhs, binop: BinOp::Caret(_), .. } = expression {
                if let Expression::String(token) = lhs.as_ref() {
                    self.exponents.insert(token.token().start_position().bytes());
                }
            }
        }
    }
    let mut contexts = HashContexts::default();
    if let Ok(ast) = luaris_ast::parse(&source.source) {
        contexts.visit_ast(&ast);
    }
    let prefix = format!("{prefix}_");
    let mut lexer = Lexer::new(&source.source, LuaVersion::luau().with_lua53());
    let mut output = NormalizedSource::default();
    let mut cursor = 0;
    while let Some(token) = lexer.consume() {
        let LexerResult::Ok(token) = token else { return source; };
        let TokenType::StringLiteral { literal, .. } = token.token_type() else { continue; };
        let Some(value) = literal.strip_prefix(&prefix).and_then(|value| value.parse::<i32>().ok()) else { continue; };
        let start = token.token().start_position().bytes();
        let end = token.token().end_position().bytes();
        let left = start.checked_sub(1).and_then(|offset| source.source.as_bytes().get(offset)).copied();
        let right = source.source.as_bytes().get(end).copied();
        let joins_number = |byte: u8| byte == b'.' || byte == b'_' || byte.is_ascii_alphanumeric();
        let generated = if contexts.calls.contains(&start) || (value < 0 && contexts.exponents.contains(&start)) {
            format!("({value})")
        } else {
            let before = if left.is_some_and(joins_number) || (value < 0 && left == Some(b'-')) { " " } else { "" };
            let after = if right.is_some_and(joins_number) { " " } else { "" };
            format!("{before}{value}{after}")
        };
        output.append(source.slice(cursor, start));
        output.generated(&generated, source.original_line(start).unwrap_or(1));
        cursor = end;
    }
    output.append(source.slice(cursor, source.source.len()));
    output
}

pub(super) fn lower(source: NormalizedSource) -> NormalizedSource {
    let possible_compound = source.source.match_indices('=').any(|(at, _)| {
        at > 0 && matches!(source.source.as_bytes()[at - 1], b'+' | b'-' | b'*' | b'/' | b'<' | b'>' | b'^' | b'&' | b'|')
    });
    if !possible_compound && !source.source.contains('?') {
        let bytes = source.source.as_bytes();
        let identifier = |byte: u8| byte == b'_' || byte.is_ascii_alphanumeric();
        if !source.source.match_indices("in").any(|(at, _)| {
            (at == 0 || !identifier(bytes[at - 1])) && !bytes.get(at + 2).copied().is_some_and(identifier)
        }) {
            return source;
        }
    }
    let mut lexer = Lexer::new(&source.source, LuaVersion::luau().with_lua53());
    let mut question = None;
    let mut for_header = false;
    let mut unpacks = BTreeSet::new();
    let mut bitwise = BTreeMap::new();
    let mut has_compound = false;
    let mut pending = BTreeSet::new();
    let mut reserved = HashSet::new();
    while let Some(token) = lexer.consume() {
        let LexerResult::Ok(token) = token else { return source };
        if let Some(guard) = question.take() {
            if matches!(token.token_type(), TokenType::StringLiteral { .. } | TokenType::Symbol {
                symbol: Symbol::Dot | Symbol::LeftBracket | Symbol::Colon | Symbol::LeftParen | Symbol::LeftBrace,
            }) {
                pending.insert(guard);
            }
        }
        if possible_compound {
            let start = token.token().start_position().bytes();
            if let Some(rest) = source.source.get(start..) {
                for (spelling, op) in [("<<=", "<<"), (">>=", ">>"), ("&=", "&"), ("|=", "|"), ("^=", "~")] {
                    if rest.starts_with(spelling) {
                        bitwise.insert(start, (spelling.len(), op));
                        break;
                    }
                }
            }
            has_compound |= matches!(token.token_type(), TokenType::Symbol {
                symbol: Symbol::PlusEqual | Symbol::MinusEqual | Symbol::StarEqual | Symbol::SlashEqual,
            });
        }
        if token.is_symbol(Symbol::For) {
            for_header = true;
        } else if token.is_symbol(Symbol::Equal) {
            for_header = false;
        } else if token.is_symbol(Symbol::In) {
            if !for_header {
                unpacks.insert(token.token().start_position().bytes());
            }
            for_header = false;
        }
        if token.is_symbol(Symbol::QuestionMark) {
            question = Some(token.token().start_position().bytes());
        } else if let TokenType::Identifier { identifier } = token.token_type() {
            if identifier.starts_with("__cfxq_") {
                reserved.insert(identifier.to_string());
            }
        }
    }
    if pending.is_empty() && unpacks.is_empty() && bitwise.is_empty() && !has_compound {
        return source;
    }
    let mut masked = source.source.clone();
    for &guard in &pending {
        masked.replace_range(guard..guard + 1, " ");
    }
    for &keyword in &unpacks {
        masked.replace_range(keyword..keyword + 2, "= ");
    }
    for (&offset, &(length, _)) in &bitwise {
        masked.replace_range(offset..offset + length, if length == 3 { "+= " } else { "+=" });
    }
    let Ok(ast) = luaris_ast::parse(&masked) else { return source };
    let mut chains = Chains { pending, unpacks, bitwise, found: Vec::new() };
    chains.visit_ast(&ast);
    if chains.found.is_empty() {
        return source;
    }
    chains.found.sort_unstable_by_key(|chain| (chain.start, std::cmp::Reverse(chain.end)));

    struct Render<'a> {
        source: &'a NormalizedSource,
        chains: Vec<Chain>,
        serial: usize,
        reserved: HashSet<String>,
    }
    impl Render<'_> {
        fn temporary(&mut self) -> String {
            loop {
                let name = format!("__cfxq_{}", self.serial);
                self.serial += 1;
                if !self.reserved.contains(&name) {
                    return name;
                }
            }
        }

        fn range(&mut self, output: &mut NormalizedSource, start: usize, end: usize) {
            let mut cursor = start;
            let mut index = self.chains.partition_point(|chain| chain.start < start);
            while let Some(chain) = self.chains.get(index) {
                if chain.start >= end {
                    break;
                }
                if chain.end > end {
                    index += 1;
                    continue;
                }
                output.append(self.source.slice(cursor, chain.start));
                cursor = chain.end;
                self.chain(output, index);
                index += self.chains[index..].partition_point(|chain| chain.start < cursor);
            }
            output.append(self.source.slice(cursor, end));
        }

        fn unpack_rhs(&mut self, output: &mut NormalizedSource, write: &UnpackWrite, line: usize) {
            let name = self.temporary();
            let values = write.keys.iter().map(|key| format!("{name}[ {key} ]")).collect::<Vec<_>>().join(",");
            output.generated(&format!("=(function({name}) return {values} end)(("), line);
            self.range(output, write.rhs_start, write.end);
            output.generated("\n))", line);
        }

        fn compound_rhs(&mut self, output: &mut NormalizedSource, write: &CompoundWrite, start: usize, prefix: Option<&str>, line: usize) {
            let lvalue = if let CompoundKey::Name(name) = &write.key {
                name.clone()
            } else {
                let receiver = self.temporary();
                output.generated(&format!("local {receiver}=({}", prefix.unwrap_or("")), line);
                self.range(output, start, write.receiver_end);
                output.generated("\n);", line);
                match &write.key {
                    CompoundKey::Field(field) => format!("{receiver}.{field}"),
                    &CompoundKey::Expression(start, end) => {
                        let key = self.temporary();
                        output.generated(&format!("local {key}=("), line);
                        self.range(output, start, end);
                        output.generated("\n);", line);
                        format!("{receiver}[{key}]")
                    }
                    CompoundKey::Name(_) => unreachable!(),
                }
            };
            if write.bitwise {
                let bridge = format!(
                    "return function(a,b) return _ENV.assert(_ENV.load(\"return function(x,y) return x {} y end\",nil,'t'))()(a,b) end",
                    write.operator
                );
                let bridge = luaris_ast::provenance::mark_generated_kernels(
                    luaris_ast::parse(&bridge).expect("owned Cfx operator bridge"),
                );
                let Some(full_moon::ast::LastStmt::Return(ret)) = bridge.nodes().last_stmt() else { unreachable!(); };
                let function = ret.returns().iter().next().unwrap();
                output.generated(&format!("{lvalue}=({function})({lvalue},("), line);
                self.range(output, write.rhs_start, write.end);
                output.generated("\n))\n", line);
            } else {
                output.generated(&format!("{lvalue}={lvalue}{}(", write.operator), line);
                self.range(output, write.rhs_start, write.end);
                output.generated("\n)\n", line);
            }
        }

        fn chain(&mut self, output: &mut NormalizedSource, index: usize) {
            let chain = &self.chains[index];
            let (start, end, forwards_varargs) = (chain.start, chain.end, chain.forwards_varargs);
            let guards = chain.guards.clone();
            let unpack = chain.unpack.clone();
            let compound = chain.compound.clone();
            if guards.is_empty() {
                if let Some(write) = compound {
                    let line = self.source.original_line(start).unwrap_or(1);
                    output.generated("do ", line);
                    self.compound_rhs(output, &write, start, None, line);
                    output.generated("end ", line);
                    return;
                }
                let write = unpack.expect("standalone table unpack");
                let line = self.source.original_line(write.keyword).unwrap_or(1);
                self.range(output, start, write.keyword);
                self.unpack_rhs(output, &write, line);
                return;
            }
            let first = guards[0];
            let line = self.source.original_line(first).unwrap_or(1);
            let statement = chain.statement;
            let temporary = self.temporary();
            if statement {

                output.generated(&format!("repeat local {temporary}=("), line);
                self.range(output, start, first);
                output.generated("\n);", line);
                for (position, &guard) in guards.iter().enumerate() {
                    let line = self.source.original_line(guard).unwrap_or(line);
                    output.generated(&format!("if not {temporary} then break end;"), line);
                    if let Some(&next) = guards.get(position + 1) {
                        output.generated(&format!("{temporary}=({temporary}"), line);
                        self.range(output, guard + 1, next);
                        output.generated("\n);", line);
                    } else if let Some(ref write) = compound {
                        self.compound_rhs(output, write, guard + 1, Some(&temporary), line);
                    } else {
                        output.generated(&temporary, line);
                        if let Some(ref write) = unpack {
                            self.range(output, guard + 1, write.keyword);
                            self.unpack_rhs(output, write, line);
                        } else {
                            self.range(output, guard + 1, end);
                        }
                        output.generated("\n", line);
                    }
                }
                output.generated("until true ", line);
                return;
            }
            let forward = if forwards_varargs { ",..." } else { "" };
            output.generated(&format!("(function({temporary}{forward})\n"), line);
            for (position, &guard) in guards.iter().enumerate() {
                let line = self.source.original_line(guard).unwrap_or(line);
                output.generated(&format!("if not {temporary} then return {temporary} end;"), line);
                let next = guards.get(position + 1).copied();
                if let Some(next) = next {
                    output.generated(&format!("{temporary}=({temporary}"), line);
                    self.range(output, guard + 1, next);
                    output.generated("\n);", line);
                } else {
                    output.generated(&format!("return ({temporary}"), line);
                    self.range(output, guard + 1, end);
                    output.generated("\n) end)((", line);
                }
            }
            self.range(output, start, first);
            output.generated(&format!("\n){forward})"), line);
        }
    }
    let mut output = NormalizedSource::default();
    Render { source: &source, chains: chains.found, serial: 0, reserved }.range(&mut output, 0, source.source.len());
    output
}
