//! Build-scoped provenance for compiler-owned runtime kernels.
//!
//! A source comment alone grants no authority. Kernel annotations select the
//! native-case VM backend, which still seals instructions and enforces gates.
//! Separate data annotations bound arithmetic expansion without changing routing.

use std::{cell::RefCell, collections::{HashMap,HashSet}};

use full_moon::{
    ast::{span::ContainedSpan, Ast, BinOp, Call, Expression, FunctionArgs, FunctionBody, Prefix, Suffix, TableConstructor, UnOp},
    node::Node,
    tokenizer::{Token, TokenReference, TokenType},
    visitors::{VisitMut, VisitorMut, Visitor},
};

#[derive(Default)]
struct Build {
    input: String,
    lexical_environment: bool,
    reserved_annotations: [HashSet<usize>; 6],
    numeric_annotation: Option<String>,
    proxy_annotations: Option<(String, String)>,
    gc_finalizer_annotation: Option<String>,
    restored_gc_finalizers: usize,
    issued: HashSet<String>,
    data_tables: HashSet<String>,
    literal_values: HashMap<String,Option<(String,String)>>,
    literal_factories: HashMap<String,HashSet<String>>,
    literal_helpers: HashMap<String,HashSet<String>>,
    literal_helper_names:HashSet<String>,
    literal_expected: HashMap<String,usize>,
    literal_consumed: HashMap<String,usize>,
    literal_native: HashSet<String>,
    literal_native_helpers: HashSet<String>,
    literal_receipts: HashSet<u64>,
    literal_next_receipt:u64,
    literal_identity:std::sync::Arc<()>,
    literal_uncertain:bool,
    authenticated_ciphertexts: HashSet<Vec<u8>>,
    fragment_ciphertexts: HashSet<Vec<u8>>,
    next: usize,
}

fn reserved_annotations(input: &str) -> [HashSet<usize>; 6] {
    ["!luaris:kernel:", "!luaris:data:", "!luaris:literal:", "!luaris:number:", "!luaris:proxy:", "!luaris:finalizer:"].map(|prefix| {
        let mut reserved = HashSet::new();
        for (offset, _) in input.match_indices(prefix) {
            let mut number = 0usize;
            for byte in input[offset + prefix.len()..].bytes().take_while(u8::is_ascii_digit) {
                let Some(next) = number.checked_mul(10).and_then(|value| value.checked_add(usize::from(byte - b'0'))) else { break; };
                number = next;
                // Preserve contains(marker) semantics, including numeric prefixes.
                reserved.insert(number);
                if number == 0 { break; }
            }
        }
        reserved
    })
}

thread_local! {
    static ACTIVE: RefCell<Option<Build>> = const { RefCell::new(None) };
}

pub struct Scope(Option<Build>);

impl Scope {
    pub(crate) fn enter_unless_active(input: &str) -> Option<Self> {
        if ACTIVE.with(|active| active.borrow().is_some()) {
            None
        } else {
            Some(Self::enter(input))
        }
    }
    pub(crate) fn enter(input: &str) -> Self {
        Self(ACTIVE.with(|active| {
            active.replace(Some(Build {
                input: input.to_owned(),
                reserved_annotations: reserved_annotations(input),
                ..Build::default()
            }))
        }))
    }
}

/// Cover macro generation and the subsequent AST pipeline with one capability
/// scope. The supplied input is the original, untrusted customer source.
pub fn build_scope(input: &str) -> Scope {
    Scope::enter(input)
}

pub fn build_scope_with_environment(input: &str, lexical: bool) -> Scope {
    let scope = build_scope(input);
    ACTIVE.with(|active| active.borrow_mut().as_mut().unwrap().lexical_environment = lexical);
    scope
}

pub fn uses_lexical_environment() -> bool {
    ACTIVE.with(|active| active.borrow().as_ref().is_some_and(|build| build.lexical_environment))
}

/// Inspect original customer input without copying it. Generated helpers must
/// never opt a build into source-dependent runtime capabilities.
pub fn inspect_input<T>(inspect: impl FnOnce(&str) -> T) -> Option<T> {
    ACTIVE.with(|active| active.borrow().as_ref().map(|build| inspect(&build.input)))
}

pub fn gc_finalizer_annotation() -> Option<String> {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        let build = active.as_mut()?;
        if build.gc_finalizer_annotation.is_none() {
            let index = (0..).find(|index| !build.reserved_annotations[5].contains(index))?;
            build.gc_finalizer_annotation = Some(format!("!luaris:finalizer:{index}"));
        }
        build.gc_finalizer_annotation.clone()
    })
}

pub fn is_gc_finalizer_annotation(token: &Token) -> bool {
    let TokenType::MultiLineComment { comment, .. } = token.token_type() else { return false; };
    ACTIVE.with(|active| active.borrow().as_ref()
        .and_then(|build| build.gc_finalizer_annotation.as_deref()) == Some(comment.as_str()))
}

pub fn record_restored_gc_finalizers(count: usize) {
    ACTIVE.with(|active| {
        if let Some(build) = active.borrow_mut().as_mut() {
            build.restored_gc_finalizers = build.restored_gc_finalizers.saturating_add(count);
        }
    });
}

pub fn restored_gc_finalizers() -> usize {
    ACTIVE.with(|active| active.borrow().as_ref().map_or(0, |build| build.restored_gc_finalizers))
}

/// One build-owned exemption for generated arithmetic, never a source directive.
pub fn numeric_annotation() -> Option<String> {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        let build = active.as_mut()?;
        if build.numeric_annotation.is_none() {
            loop {
                let index = build.next;
                build.next += 1;
                if !build.reserved_annotations[3].contains(&index) {
                    build.numeric_annotation = Some(format!("!luaris:number:{index}"));
                    break;
                }
            }
        }
        build.numeric_annotation.clone()
    })
}

pub fn is_numeric_annotation(token: &Token) -> bool {
    let TokenType::MultiLineComment { comment, .. } = token.token_type() else { return false; };
    ACTIVE.with(|active| active.borrow().as_ref()
        .and_then(|build| build.numeric_annotation.as_deref()) == Some(comment.as_str()))
}

/// Bind guard/VM local exemptions to this compiler invocation.
pub fn proxy_annotations() -> Option<(String, String)> {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        let build = active.as_mut()?;
        if build.proxy_annotations.is_none() {
            loop {
                let index = build.next;
                build.next += 1;
                if !build.reserved_annotations[4].contains(&index) {
                    build.proxy_annotations = Some((format!("!luaris:proxy:{index}:begin"), format!("!luaris:proxy:{index}:end")));
                    break;
                }
            }
        }
        build.proxy_annotations.clone()
    })
}

pub fn proxy_annotation_kind(token: &Token) -> Option<bool> {
    let TokenType::SingleLineComment { comment } = token.token_type() else { return None; };
    ACTIVE.with(|active| {
        let active = active.borrow();
        let (begin, end) = active.as_ref()?.proxy_annotations.as_ref()?;
        if comment.trim() == begin { Some(true) }
        else if comment.trim() == end { Some(false) }
        else { None }
    })
}

/// Record bytes just produced by the compiler's authenticated encryption. This
/// is build-local data provenance, not a source directive or a VM exemption.
/// Fragmenting these opaque bytes into thousands of separately obfuscated
/// literals adds allocation and instructions without protecting more plaintext.
pub fn register_authenticated_ciphertext(bytes: &[u8]) {
    ACTIVE.with(|active| {
        if let Some(build) = active.borrow_mut().as_mut() {
            build.authenticated_ciphertexts.insert(bytes.to_vec());
        }
    });
}

/// Fragment payloads skip another split, but still enter the shared string pool.
pub fn register_fragment_ciphertext(bytes: &[u8]) {
    ACTIVE.with(|active| {
        if let Some(build) = active.borrow_mut().as_mut() {
            build.fragment_ciphertexts.insert(bytes.to_vec());
        }
    });
}

pub fn is_fragment_ciphertext(bytes: &[u8]) -> bool {
    ACTIVE.with(|active| active.borrow().as_ref().is_some_and(|build| build.fragment_ciphertexts.contains(bytes)))
}

pub fn is_authenticated_ciphertext(bytes: &[u8]) -> bool {
    ACTIVE.with(|active| active.borrow().as_ref()
        .is_some_and(|build| build.authenticated_ciphertexts.contains(bytes)))
}

impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.replace(self.0.take()));
    }
}

pub fn is_kernel_annotation(token: &Token) -> bool {
    let TokenType::MultiLineComment { comment, .. } = token.token_type() else {
        return false;
    };
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|build| build.issued.contains(comment.as_str()))
    })
}

/// Annotate only a freshly generated helper AST, never an AST containing user
/// code. Standalone transforms without a pipeline scope keep ordinary lowering.
pub fn mark_generated_kernels(ast: Ast) -> Ast {
    struct Mark;
    impl VisitorMut for Mark {
        fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
            let marker = ACTIVE.with(|active| {
                let mut active = active.borrow_mut();
                let build = active.as_mut()?;
                loop {
                    let index = build.next;
                    build.next += 1;
                    // A caller may predict the spelling. It cannot acquire a
                    // capability by putting that spelling anywhere in input.
                    if !build.reserved_annotations[0].contains(&index) {
                        let marker = format!("!luaris:kernel:{index}");
                        build.issued.insert(marker.clone());
                        break Some(marker);
                    }
                }
            });
            let Some(marker) = marker else {
                return body;
            };
            let (open, close) = body.parameters_parentheses().tokens();
            let mut trivia = open.trailing_trivia().cloned().collect::<Vec<_>>();
            trivia.push(Token::new(TokenType::MultiLineComment {
                blocks: 0,
                comment: marker.into(),
            }));
            let open = TokenReference::new(
                open.leading_trivia().cloned().collect(),
                open.token().clone(),
                trivia,
            );
            let span = ContainedSpan::new(open, close.clone());
            body.with_parameters_parentheses(span)
        }
    }
    Mark.visit_ast(ast)
}

/// True only for a helper issued by the active build, including after renaming
/// and arithmetic/control-flow transforms preserve its signature trivia.
pub fn is_generated_kernel(body: &FunctionBody) -> bool {
    let (open, close) = body.parameters_parentheses().tokens();
    [open, close]
        .into_iter()
        .flat_map(|token| token.leading_trivia().chain(token.trailing_trivia()))
        .any(is_kernel_annotation)
}

pub fn is_reference_bridge(body: &FunctionBody, name: &str) -> bool {
    use full_moon::ast::{Expression, LastStmt, Var};
    if !is_generated_kernel(body) || body.block().stmts().next().is_some() {
        return false;
    }
    let Some(LastStmt::Return(ret)) = body.block().last_stmt() else { return false; };
    ret.returns().len() == 1
        && matches!(ret.returns().iter().next(), Some(Expression::Var(Var::Name(token)))
            if matches!(token.token_type(), TokenType::Identifier { identifier } if identifier.as_str() == name))
}

fn issued_data(token: &Token) -> bool {
    let TokenType::MultiLineComment {comment,..}=token.token_type() else {return false;};
    ACTIVE.with(|active|active.borrow().as_ref().is_some_and(|build|build.data_tables.contains(comment.as_str())))
}

/// Insert only after the opening brace of freshly authenticated ciphertext data.
/// Code and customer expressions must never acquire this arithmetic exemption.
pub fn generated_data_table_marker() -> String {
    ACTIVE.with(|active| {
        let mut active=active.borrow_mut();let Some(build)=active.as_mut() else {return String::new();};
        loop {
            let index=build.next;build.next+=1;
            if !build.reserved_annotations[1].contains(&index) {
                let marker=format!("!luaris:data:{index}");
                build.data_tables.insert(marker.clone());return format!("--[[{marker}]]");
            }
        }
    })
}

pub fn is_generated_data_table(table: &TableConstructor) -> bool {
    let (open,close)=table.braces().tokens();
    [open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia())).any(issued_data)
}

fn numeric_reconstruction(expression:&Expression,depth:usize,helpers:&[&str])->bool {
    if depth>64 {return false;}
    match expression {
        Expression::Number(_)=>true,
        Expression::Parentheses {expression,..}|Expression::UnaryOperator {unop:UnOp::Minus(_),expression}=>numeric_reconstruction(expression,depth+1,helpers),
        Expression::BinaryOperator {lhs,binop,rhs} if matches!(binop,BinOp::Plus(_)|BinOp::Minus(_)|BinOp::Star(_)|BinOp::Caret(_))=>numeric_reconstruction(lhs,depth+1,helpers)&&numeric_reconstruction(rhs,depth+1,helpers),
        Expression::FunctionCall(call)=>{
            let Prefix::Name(name)=call.prefix() else {return false;};
            if !helpers.contains(&name.token().to_string().as_str()) {return false;}
            let mut suffixes=call.suffixes();
            let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {arguments,..})))=suffixes.next() else {return false;};
            suffixes.next().is_none()&&arguments.iter().all(|argument|numeric_reconstruction(argument,depth+1,helpers))
        }
        _=>false,
    }
}

fn reconstruction_signature(expression:&Expression,limit:usize)->Option<String> {
    let mut signature=String::new();
    for token in expression.tokens() {
        let text=token.token().to_string();
        if signature.len().checked_add(text.len()+1)?>limit {return None;}
        signature.push_str(&text);signature.push('\0');
    }
    Some(signature)
}

/// Remember a typed literal only for its fresh reconstruction and listed compiler helpers.
/// A VM may load it through its sealed constant pool; ordinary output keeps the reconstruction.
pub fn mark_literal_reconstruction(value:Expression,source:&TokenReference,helpers:&[&str])->Expression {
    if !matches!(source.token().token_type(),TokenType::Number {..}|TokenType::StringLiteral {..}) || !matches!(value,Expression::Parentheses {..}) || !numeric_reconstruction(&value,0,helpers) {return value;}
    let marker=ACTIVE.with(|active| {
        let mut active=active.borrow_mut();let build=active.as_mut()?;
        loop {
            let index=build.next;build.next+=1;
            if !build.reserved_annotations[2].contains(&index) {
                let marker=format!("!luaris:literal:{index}");
                build.literal_values.insert(marker.clone(),Some((source.token().to_string(),reconstruction_signature(&value,usize::MAX)?)));
                build.literal_helpers.insert(marker.clone(),helpers.iter().map(|name|(*name).to_owned()).collect());
                build.literal_helper_names.extend(helpers.iter().map(|name|(*name).to_owned()));
                break Some(marker);
            }
        }
    });
    let Some(marker)=marker else {return value;};
    let Expression::Parentheses {contained,expression}=value else {unreachable!()};
    let (open,close)=contained.tokens();
    let mut trivia=open.trailing_trivia().cloned().collect::<Vec<_>>();
    trivia.push(Token::new(TokenType::MultiLineComment {blocks:0,comment:marker.into()}));
    let open=TokenReference::new(open.leading_trivia().cloned().collect(),open.token().clone(),trivia);
    Expression::Parentheses {contained:ContainedSpan::new(open,close.clone()),expression}
}

/// Link only a freshly issued literal reconstruction to its lazy data factory.
pub fn literal_annotation(value:&Expression)->Option<String> {
    let Expression::Parentheses {contained,..}=value else {return None;};
    let (open,close)=contained.tokens();
    [open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia()))
        .find(|token|issued_literal(token)).map(|token|match token.token_type() {
            TokenType::MultiLineComment {comment,..}=>comment.to_string(),_=>unreachable!(),
        })
}

/// Register a fresh, single-function literal factory; incomplete provenance keeps it.
pub fn mark_literal_factory(ast:Ast,origins:&[String])->Ast {
    let ast=mark_generated_kernels(ast);
    struct Kernels(Vec<String>);
    impl Visitor for Kernels {
        fn visit_function_body(&mut self,body:&FunctionBody) {
            let (open,close)=body.parameters_parentheses().tokens();
            self.0.extend([open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia()))
                .filter(|token|is_kernel_annotation(token)).map(|token|match token.token_type() {TokenType::MultiLineComment {comment,..}=>comment.to_string(),_=>unreachable!()}));
        }
    }
    let mut kernels=Kernels(Vec::new());kernels.visit_ast(&ast);
    if kernels.0.len()==1 && !origins.is_empty() {
        ACTIVE.with(|active| {
            let mut active=active.borrow_mut();let Some(build)=active.as_mut() else{return;};
            if origins.iter().all(|origin|build.literal_values.contains_key(origin)) {
                build.literal_factories.insert(kernels.0[0].clone(),origins.iter().cloned().collect());
            }
        });
    }
    ast
}

/// Compiler-owned evidence; constructing or probing a compiler never publishes it.
/// Each receipt is single-use, and only an actual successful replacement commits.
#[derive(Clone,Debug)]
pub struct LiteralUsage {
    identity:Option<std::sync::Arc<()>>,
    receipts:HashSet<u64>,
    consumed:HashMap<String,usize>,
    native:HashSet<String>,
    native_helpers:HashSet<String>,
    uncertain:bool,
}
impl Default for LiteralUsage {
    fn default()->Self {
        let (id,identity)=ACTIVE.with(|active| {
            let mut active=active.borrow_mut();let Some(build)=active.as_mut() else{return (None,None);};
            let identity=Some(build.literal_identity.clone());
            let Some(next)=build.literal_next_receipt.checked_add(1) else {build.literal_uncertain=true;return (None,identity);};
            build.literal_next_receipt=next;(Some(next),identity)
        });
        Self {identity,receipts:id.into_iter().collect(),consumed:HashMap::new(),native:HashSet::new(),native_helpers:HashSet::new(),uncertain:false}
    }
}

fn literal_occurrences(node:&impl full_moon::visitors::Visit)->(HashMap<String,usize>,bool) {
    struct Count {counts:HashMap<String,usize>,overflow:bool}
    impl Visitor for Count {
        fn visit_token_reference(&mut self,reference:&TokenReference) {
            for token in reference.leading_trivia().chain(reference.trailing_trivia()).filter(|token|issued_literal(token)) {
                let TokenType::MultiLineComment {comment,..}=token.token_type() else {unreachable!()};
                let count=self.counts.entry(comment.to_string()).or_default();
                match count.checked_add(1) {Some(next)=>*count=next,None=>self.overflow=true}
            }
        }
    }
    let mut count=Count {counts:HashMap::new(),overflow:false};node.visit(&mut count);(count.counts,count.overflow)
}
impl LiteralUsage {
    fn current_build(&self)->bool {
        ACTIVE.with(|active| {let active=active.borrow();match (&self.identity,active.as_ref()) {
            (Some(identity),Some(build))=>std::sync::Arc::ptr_eq(identity,&build.literal_identity),
            (None,None)=>true,_=>false,
        }})
    }
    pub fn consume(&mut self,node:&impl full_moon::visitors::Visit) {
        if !self.current_build() {self.uncertain=true;return;}
        let (counts,overflow)=literal_occurrences(node);self.uncertain|=overflow;
        for (origin,count) in counts {let current=self.consumed.entry(origin).or_default();match current.checked_add(count) {Some(next)=>*current=next,None=>self.uncertain=true}}
    }
    pub fn merge(&mut self,other:&Self) {
        let same=match (&self.identity,&other.identity) {(Some(a),Some(b))=>std::sync::Arc::ptr_eq(a,b),(None,None)=>true,_=>false};
        if !same {self.uncertain=true;return;}
        self.uncertain|=other.uncertain || !self.receipts.is_disjoint(&other.receipts);
        self.receipts.extend(other.receipts.iter().copied());self.native.extend(other.native.iter().cloned());self.native_helpers.extend(other.native_helpers.iter().cloned());
        for (origin,&count) in &other.consumed {let current=self.consumed.entry(origin.clone()).or_default();match current.checked_add(count) {Some(next)=>*current=next,None=>self.uncertain=true}}
    }
    /// Pin before capture/global rewrites or opaque serialization can erase identity.
    /// An unannotated known helper pins its associated origins without scanning all origins.
    pub fn keep_native(&mut self,node:&impl full_moon::visitors::Visit) {self.keep_native_inner(node,None);}
    /// Exclude only positively resolved local bindings in the exact scanned AST.
    /// Missing/ambiguous resolver entries remain conservative helper escapes.
    pub fn keep_native_excluding_locals(&mut self,node:&impl full_moon::visitors::Visit,locals:&HashSet<usize>) {self.keep_native_inner(node,Some(locals));}
    fn keep_native_inner(&mut self,node:&impl full_moon::visitors::Visit,locals:Option<&HashSet<usize>>) {
        if !self.current_build() {self.uncertain=true;return;}
        struct Native<'a> {usage:&'a mut LiteralUsage,helpers:&'a HashSet<String>,locals:Option<&'a HashSet<usize>>,covered:usize,stack:Vec<bool>}
        impl Native<'_> {
            fn unknown(&mut self,name:&TokenReference) {
                if self.covered!=0 || self.locals.is_some_and(|locals|locals.contains(&name.token().start_position().bytes())) {return;}
                let text=name.token().to_string();if !self.helpers.contains(&text) {return;}
                self.usage.native_helpers.insert(text);
            }
        }
        impl Visitor for Native<'_> {
            fn visit_expression(&mut self,value:&Expression) {
                let marker=literal_annotation(value);
                // A moved/corrupt marker pins its own origin, but cannot hide
                // a different helper or domain from conservative native scan.
                let verified=marker.is_some()&&literal_reconstruction_source(value).is_some();
                if let Some(marker)=marker {self.usage.native.insert(marker);}
                self.stack.push(verified);self.covered+=usize::from(verified);
            }
            fn visit_expression_end(&mut self,_:&Expression) {self.covered-=usize::from(self.stack.pop().expect("native literal scope"));}
            fn visit_function_call(&mut self,call:&full_moon::ast::FunctionCall) {
                if let Prefix::Name(name)=call.prefix() {self.unknown(name);}
            }
            fn visit_var(&mut self,value:&full_moon::ast::Var) {
                if let full_moon::ast::Var::Name(name)=value {self.unknown(name);}
            }
            fn visit_prefix(&mut self,value:&Prefix) {
                if let Prefix::Name(name)=value {self.unknown(name);}
            }
        }
        ACTIVE.with(|active| {let active=active.borrow();if let Some(build)=active.as_ref() {
            node.visit(&mut Native {usage:self,helpers:&build.literal_helper_names,locals,covered:0,stack:Vec::new()});
        }});
    }
    pub fn commit(self) {
        ACTIVE.with(|active| {
            let mut active=active.borrow_mut();let Some(build)=active.as_mut() else{return;};
            let same=self.identity.as_ref().is_some_and(|identity|std::sync::Arc::ptr_eq(identity,&build.literal_identity));
            if !same || self.uncertain || (self.receipts.is_empty()&&!self.consumed.is_empty()) || !build.literal_receipts.is_disjoint(&self.receipts) {build.literal_uncertain=true;return;}
            build.literal_receipts.extend(self.receipts);build.literal_native.extend(self.native);build.literal_native_helpers.extend(self.native_helpers);
            for (origin,count) in self.consumed {let current=build.literal_consumed.entry(origin).or_default();match current.checked_add(count) {Some(next)=>*current=next,None=>build.literal_uncertain=true}}
        });
    }
}
/// Snapshot authoritative occurrence counts once at a production VM pass boundary.
pub fn begin_literal_lowering(node:&impl full_moon::visitors::Visit) {
    let (expected,overflow)=literal_occurrences(node);
    ACTIVE.with(|active| {if let Some(build)=active.borrow_mut().as_mut() {
        build.literal_identity=std::sync::Arc::new(());
        build.literal_expected=expected;build.literal_consumed.clear();build.literal_native.clear();build.literal_native_helpers.clear();build.literal_receipts.clear();build.literal_uncertain=overflow;
    }});
}
pub fn keep_native_literals(node:&impl full_moon::visitors::Visit) {let mut usage=LiteralUsage::default();usage.keep_native(node);usage.commit();}

/// Retire only positively consumed occurrences, never merely missing comments.
pub fn retire_unused_literal_factories(ast:Ast)->Ast {
    let factories=ACTIVE.with(|active|active.borrow().as_ref().map(|build|build.literal_factories.clone())).unwrap_or_default();
    if factories.is_empty() {return ast;}
    struct Remaining {known:HashSet<String>,live:HashSet<String>}
    impl Visitor for Remaining {
        fn visit_token_reference(&mut self,token:&TokenReference) {
            for token in token.leading_trivia().chain(token.trailing_trivia()) {
                if let TokenType::MultiLineComment {comment,..}=token.token_type() {
                    if self.known.contains(comment.as_str()) {self.live.insert(comment.to_string());}
                }
            }
        }
    }
    let mut remaining=Remaining {known:factories.values().flat_map(|origins|origins.iter().cloned()).collect(),live:HashSet::new()};
    remaining.visit_ast(&ast);
    let dead=ACTIVE.with(|active| {
        let active=active.borrow();let Some(build)=active.as_ref() else{return HashSet::new();};
        if build.literal_uncertain {return HashSet::new();}
        factories.into_iter().filter(|(_,origins)|origins.is_disjoint(&remaining.live)&&origins.iter().all(|origin| {
            build.literal_expected.get(origin).is_some_and(|&count|count>0&&build.literal_consumed.get(origin)==Some(&count))
                &&!build.literal_native.contains(origin)
                &&build.literal_helpers.get(origin).is_none_or(|helpers|helpers.is_disjoint(&build.literal_native_helpers))
        })).map(|(kernel,_)|kernel).collect()
    });
    struct Retire {dead:HashSet<String>,empty:full_moon::ast::Block,count:usize,bytes:usize}
    impl VisitorMut for Retire {
        fn visit_function_body_end(&mut self,body:FunctionBody)->FunctionBody {
            let (open,close)=body.parameters_parentheses().tokens();
            if [open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia()))
                .any(|token|matches!(token.token_type(),TokenType::MultiLineComment {comment,..} if self.dead.contains(comment.as_str()))) {
                self.count+=1;self.bytes+=body.block().to_string().len();
                return body.with_block(self.empty.clone());
            }
            body
        }
    }
    let mut retire=Retire {dead,empty:crate::parse("return nil\n").unwrap().nodes().clone(),count:0,bytes:0};
    let ast=retire.visit_ast(ast);
    if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] retired literal factories: {} functions, {} bytes",retire.count,retire.bytes);}
    ast
}

fn exact_literal_reconstruction_source(value:&Expression)->Option<String> {
    let Expression::Parentheses {contained,..}=value else {return None;};
    let (open,close)=contained.tokens();
    ACTIVE.with(|active| {
        let active=active.borrow();let build=active.as_ref()?;
        for token in [open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia())) {
            let TokenType::MultiLineComment {comment,..}=token.token_type() else {continue;};
            let Some(Some((source,signature)))=build.literal_values.get(comment.as_str()) else {continue;};
            if reconstruction_signature(value,signature.len()).as_ref()==Some(signature) {return Some(source.clone());}
        }
        None
    })
}

/// Match issued origins exactly, restoring only independently verified nested literals.
pub fn literal_reconstruction_source(value:&Expression)->Option<String> {
    if let Some(source)=exact_literal_reconstruction_source(value) {return Some(source);}
    let Expression::Parentheses {contained,..}=value else {return None;};
    let (open,close)=contained.tokens();
    let issued=ACTIVE.with(|active|active.borrow().as_ref().is_some_and(|build| {
        [open,close].into_iter().flat_map(|token|token.leading_trivia().chain(token.trailing_trivia())).any(|token| {
            let TokenType::MultiLineComment {comment,..}=token.token_type() else {return false;};
            matches!(build.literal_values.get(comment.as_str()),Some(Some(_)))
        })
    }));
    if !issued || value.tokens().take(4097).count()>4096 {return None;}
    struct Normalize {depth:usize,remaining:usize,valid:bool,changed:bool}
    impl VisitorMut for Normalize {
        fn visit_expression(&mut self,value:Expression)->Expression {
            self.depth+=1;
            if self.depth>64 || self.remaining==0 {self.valid=false;}else{self.remaining-=1;}
            value
        }
        fn visit_expression_end(&mut self,value:Expression)->Expression {
            let nested=self.depth>1;self.depth-=1;
            if self.valid && nested {
                if let Some(source)=exact_literal_reconstruction_source(&value) {
                    // Parse the original token spelling; never evaluate or round its value.
                    let literal=crate::parse(&format!("return {source}")).ok().and_then(|ast| {
                        let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else {return None;};
                        if ret.returns().len()!=1 {return None;}
                        let value=ret.returns().iter().next().cloned().filter(|value|matches!(value,Expression::Number(_)|Expression::String(_)));value
                    });
                    if let Some(literal)=literal {self.changed=true;return literal;}
                    self.valid=false;
                }
            }
            value
        }
    }
    let mut normalize=Normalize {depth:0,remaining:4096,valid:true,changed:false};
    let normalized=value.clone().visit_mut(&mut normalize);
    if !normalize.valid || !normalize.changed {return None;}
    exact_literal_reconstruction_source(&normalized)
}

fn issued_literal(token:&Token)->bool {
    let TokenType::MultiLineComment {comment,..}=token.token_type() else {return false;};
    ACTIVE.with(|active|active.borrow().as_ref().is_some_and(|build|build.literal_values.contains_key(comment.as_str())))
}

/// Retire source/signature buffers after the final VM, retaining strip authority only.
pub fn retire_literal_reconstructions()->usize {
    ACTIVE.with(|active| {
        let mut active=active.borrow_mut();let Some(build)=active.as_mut() else {return 0;};
        build.literal_values.values_mut().filter_map(Option::take)
            .map(|(source,signature)|source.capacity()+signature.capacity()).sum()
    })
}

fn issued_annotation(token:&Token)->bool {is_kernel_annotation(token)||issued_data(token)||issued_literal(token)||is_numeric_annotation(token)||proxy_annotation_kind(token).is_some()||is_gc_finalizer_annotation(token)}

pub(crate) fn strip(ast: Ast) -> Ast {
    struct Strip;
    impl VisitorMut for Strip {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            if !token
                .leading_trivia()
                .chain(token.trailing_trivia())
                .any(issued_annotation)
            {
                return token;
            }
            let leading=token
                    .leading_trivia()
                    .filter(|t| !issued_annotation(t))
                    .cloned()
                    .collect();
            let trailing=token
                    .trailing_trivia()
                    .filter(|t| !issued_annotation(t))
                    .cloned()
                    .collect();
            token.with_trivia(leading,trailing)
        }
    }
    Strip.visit_ast(ast)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_factory_retirement_keeps_live_unknown_and_customer_annotations() {
        fn returned(ast:&Ast)->Expression {
            let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else{panic!()};
            ret.returns().iter().next().unwrap().clone()
        }
        let customer="local user=function(--[[!luaris:kernel:0]]--[[!luaris:literal:0]]) return 99 end\n";
        let _scope=build_scope(customer);
        let Expression::Number(token)=returned(&crate::parse("return 42").unwrap()) else{panic!()};
        let origin=mark_literal_reconstruction(returned(&crate::parse("return (17+25)").unwrap()),&token,&[]);
        let marker=literal_annotation(&origin).unwrap();
        assert_ne!(marker,"!luaris:literal:0");
        let factory=mark_literal_factory(crate::parse("local function factory() return {1,2,3},7,9 end\n").unwrap(),&[marker]);
        let factory=crate::print(&factory);
        let live=crate::parse(&format!("{customer}{factory} local value={origin} return value,#factory(),user() ")).unwrap();
        begin_literal_lowering(live.nodes());
        let live=crate::print(&retire_unused_literal_factories(live));
        assert!(crate::parse(&live).is_ok() && live.contains("return {1,2,3},7,9"));
        let dead=crate::parse(&format!("{customer}{factory} return user() ")).unwrap();
        let mut usage=LiteralUsage::default();usage.consume(&origin);usage.commit();
        let dead=crate::print(&retire_unused_literal_factories(dead));
        assert!(crate::parse(&dead).is_ok() && dead.contains("return nil\n") && dead.contains("return 99"));
        assert!(!dead.contains("return {1,2,3},7,9"));
        let unknown=mark_literal_factory(crate::parse("local function unknown() return {1,2,3} end\n").unwrap(),&["!luaris:literal:999999".into()]);
        let before=crate::print(&unknown);
        assert_eq!(crate::print(&retire_unused_literal_factories(unknown)),before);
    }

    #[test]
    fn literal_retirement_requires_exact_committed_occurrences_and_keeps_uncertain_native_clones() {
        fn expression(source:&str)->Expression {
            let ast=crate::parse(&format!("return {source}")).unwrap();
            let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else {panic!()};
            ret.returns().iter().next().unwrap().clone()
        }
        for mode in ["none","probe","failed","partial-clone","native-clone","stripped-native-clone","stripped-native-alias","duplicate-commit","overflow","duplicate-merge","success","two-success"] {
            let _scope=build_scope("");
            let Expression::String(token)=expression("'PRIVATE_LITERAL'") else {panic!()};
            let origin=mark_literal_reconstruction(expression("(trusted(7,2))"),&token,&["trusted"]);
            let marker=literal_annotation(&origin).unwrap();
            let factory=mark_literal_factory(crate::parse("local function factory() return {7,8,9},11,13 end\n").unwrap(),&[marker.clone()]);
            let factory=crate::print(&factory);
            let cloned=matches!(mode,"partial-clone"|"native-clone"|"two-success");
            let input=crate::parse(&format!("{factory} local first={origin} {} return first",if cloned {format!("local second={origin}")}else{String::new()})).unwrap();
            begin_literal_lowering(input.nodes());
            let mut usage=LiteralUsage::default();
            if mode!="none" {usage.consume(&origin);}
            match mode {
                "none"|"probe"|"failed"=>drop(usage), // No emitted replacement owns this trial's evidence.
                "duplicate-commit"=>{usage.clone().commit();usage.commit();},
                "overflow"=>{usage.consumed.insert(marker.clone(),usize::MAX);usage.consume(&origin);usage.commit();},
                "duplicate-merge"=>{usage.merge(&usage.clone());usage.commit();},
                "native-clone"=>{usage.consume(&origin);usage.keep_native(&origin);usage.commit();},
                "stripped-native-clone"=>{usage.keep_native(&expression("(trusted(7,2))"));usage.commit();},
                "stripped-native-alias"=>{let native=crate::parse("local alias=trusted return alias(7,2)").unwrap();usage.keep_native(native.nodes());usage.commit();},
                "two-success"=>{usage.consume(&origin);usage.commit();},
                _=>usage.commit(),
            }
            let output=crate::print(&retire_unused_literal_factories(crate::parse(&format!("{factory} return 0")).unwrap()));
            let retired=!output.contains("return {7,8,9},11,13");
            assert_eq!(retired,matches!(mode,"success"|"two-success"),"{mode}");
        }
    }

    #[test]
    fn literal_receipts_cannot_cross_sequential_nested_thread_or_pass_boundaries() {
        fn fixture()->(Expression,Ast,Ast) {
            let returned=|source:&str| {let ast=crate::parse(&format!("return {source}")).unwrap();let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else{panic!()};ret.returns().iter().next().unwrap().clone()};
            let Expression::String(token)=returned("'PRIVATE'") else{panic!()};
            let origin=mark_literal_reconstruction(returned("(trusted(7,2))"),&token,&["trusted"]);
            let marker=literal_annotation(&origin).unwrap();
            let factory=crate::print(&mark_literal_factory(crate::parse("local function factory() return {7,8,9},11,13 end\n").unwrap(),&[marker]));
            let input=crate::parse(&format!("{factory} return {origin}")).unwrap();
            let dead=crate::parse(&format!("{factory} return 0")).unwrap();(origin,input,dead)
        }
        let old={let _scope=build_scope("");let(origin,input,_)=fixture();begin_literal_lowering(input.nodes());let mut usage=LiteralUsage::default();usage.consume(&origin);usage};
        {let _scope=build_scope("");let(_,input,dead)=fixture();begin_literal_lowering(input.nodes());old.commit();assert!(crate::print(&retire_unused_literal_factories(dead)).contains("return {7,8,9},11,13"));}
        {let _outer=build_scope("");let(origin,input,_)=fixture();begin_literal_lowering(input.nodes());let mut old=LiteralUsage::default();old.consume(&origin);
            let _inner=build_scope("");let(_,input,dead)=fixture();begin_literal_lowering(input.nodes());let mut current=LiteralUsage::default();current.merge(&old);current.commit();assert!(crate::print(&retire_unused_literal_factories(dead)).contains("return {7,8,9},11,13"));}
        let old={let _scope=build_scope("");let(origin,input,_)=fixture();begin_literal_lowering(input.nodes());let mut usage=LiteralUsage::default();usage.consume(&origin);usage};
        std::thread::spawn(move|| {let _scope=build_scope("");let(_,input,dead)=fixture();begin_literal_lowering(input.nodes());old.commit();assert!(crate::print(&retire_unused_literal_factories(dead)).contains("return {7,8,9},11,13"));}).join().unwrap();
        {let _scope=build_scope("");let(origin,input,dead)=fixture();begin_literal_lowering(input.nodes());let mut old=LiteralUsage::default();old.consume(&origin);begin_literal_lowering(input.nodes());old.commit();assert!(crate::print(&retire_unused_literal_factories(dead)).contains("return {7,8,9},11,13"));}
    }

    #[test]
    fn changed_native_marker_cannot_hide_another_live_helper_or_domain() {
        fn expression(source:&str)->Expression {
            let ast=crate::parse(&format!("return {source}")).unwrap();let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else{panic!()};ret.returns().iter().next().unwrap().clone()
        }
        for different_helper in [false,true] {
            let _scope=build_scope("");
            let Expression::String(a)=expression("'A'") else{panic!()};let Expression::String(b)=expression("'B'") else{panic!()};
            let first=mark_literal_reconstruction(expression("(trusted_a(7,2))"),&a,&["trusted_a"]);
            let target=if different_helper {"(trusted_b(7,2))"}else{"(trusted_a(7,3))"};
            let second=mark_literal_reconstruction(expression(target),&b,&[if different_helper {"trusted_b"}else{"trusted_a"}]);
            let changed=expression(&first.to_string().replace("trusted_a(7,2)",target.strip_prefix('(').unwrap().strip_suffix(')').unwrap()));
            assert!(literal_annotation(&changed).is_some()&&literal_reconstruction_source(&changed).is_none());
            let factory=crate::print(&mark_literal_factory(crate::parse("local function factory() return {7,8,9},11,13 end\n").unwrap(),&[literal_annotation(&second).unwrap()]));
            let input=crate::parse(&format!("{factory} local folded={second} local function native() return {changed} end return folded")).unwrap();
            begin_literal_lowering(input.nodes());let mut usage=LiteralUsage::default();usage.consume(&second);usage.keep_native(&changed);usage.commit();
            let output=crate::print(&retire_unused_literal_factories(crate::parse(&format!("{factory} return 0")).unwrap()));
            assert!(output.contains("return {7,8,9},11,13"));
        }
    }

    #[test]
    fn indexed_reservations_preserve_substring_and_numeric_prefix_semantics() {
        let sources = [
            "λ !luaris:kernel:0 !luaris:kernel:123tail !luaris:data:007 !luaris:literal:42 !luaris:number:123 !luaris:number:007 !luaris:proxy:123:begin 🙂".to_owned(),
            format!("!luaris:kernel:{}9 !luaris:data:{} !luaris:literal:{}", usize::MAX, "9".repeat(4096), usize::MAX),
            (0..1024).map(|index| format!("!luaris:kernel:{index} !luaris:data:{index} !luaris:literal:{index} !luaris:number:{index} !luaris:proxy:{index}\n")).collect(),
        ];
        for input in sources {
            let indexed = reserved_annotations(&input);
            for (kind, prefix) in ["!luaris:kernel:", "!luaris:data:", "!luaris:literal:", "!luaris:number:", "!luaris:proxy:"].iter().enumerate() {
                for index in (0..1100).chain([usize::MAX, usize::MAX / 10]) {
                    assert_eq!(indexed[kind].contains(&index), input.contains(&format!("{prefix}{index}")), "{prefix}{index}");
                }
            }
        }
    }

    #[test]
    fn numeric_annotations_are_issued_exact_scoped_and_cannot_be_forged() {
        let input = "--[[!luaris:number:0]] --[[!luaris:number:123]]";
        let scope = build_scope(input);
        let marker = numeric_annotation().unwrap();
        assert!(!input.contains(&marker));
        assert_eq!(numeric_annotation().as_deref(), Some(marker.as_str()));
        let annotation = Token::new(TokenType::MultiLineComment { blocks: 0, comment: marker.clone().into() });
        assert!(is_numeric_annotation(&annotation));
        for comment in ["LUARIS_INTERNAL_NUMBER", "!luaris:number:0", "!luaris:number:123"] {
            assert!(!is_numeric_annotation(&Token::new(TokenType::MultiLineComment { blocks: 0, comment: comment.into() })));
        }
        {
            let _inner = build_scope(&marker);
            assert!(!is_numeric_annotation(&annotation));
            assert_ne!(numeric_annotation().as_deref(), Some(marker.as_str()));
        }
        assert!(is_numeric_annotation(&annotation));
        assert!(!std::thread::spawn({let annotation=annotation.clone();move || is_numeric_annotation(&annotation)}).join().unwrap());
        let source = format!("return 7--[[{marker}]] --[[!luaris:number:0]]");
        let stripped = crate::print(&strip(crate::parse(&source).unwrap()));
        assert!(!stripped.contains(&marker));
        assert!(stripped.contains("!luaris:number:0"));
        drop(scope);
        assert!(!is_numeric_annotation(&annotation));
    }

    #[test]
    fn proxy_annotations_are_exact_scoped_and_do_not_authorize_numeric_exemptions() {
        let input = "-- !luaris:proxy:0:begin\n-- !luaris:proxy:0:end";
        let scope = build_scope(input);
        let (begin, end) = proxy_annotations().unwrap();
        assert!(!input.contains(&begin));
        let annotation = Token::new(TokenType::SingleLineComment { comment: format!(" {begin}").into() });
        let finish = Token::new(TokenType::SingleLineComment { comment: format!(" {end}").into() });
        assert_eq!(proxy_annotation_kind(&annotation), Some(true));
        assert_eq!(proxy_annotation_kind(&finish), Some(false));
        assert!(!is_numeric_annotation(&annotation));
        for comment in [" LUARIS_SKIP_PROXIFY_BEGIN", " !luaris:proxy:0:begin", " !luaris:proxy:0:end"] {
            assert_eq!(proxy_annotation_kind(&Token::new(TokenType::SingleLineComment { comment: comment.into() })), None);
        }
        {
            let _inner = build_scope(&begin);
            assert_eq!(proxy_annotation_kind(&annotation), None);
            assert_ne!(proxy_annotations().unwrap().0, begin);
        }
        assert_eq!(proxy_annotation_kind(&annotation), Some(true));
        let source = format!("-- {begin}\nlocal x=7 -- {end}\nreturn x\n{input}\n");
        let stripped = crate::print(&strip(crate::parse(&source).unwrap()));
        assert!(!stripped.contains(&begin));
        assert!(!stripped.contains(&end));
        assert!(stripped.contains("!luaris:proxy:0:begin"));
        drop(scope);
        assert_eq!(proxy_annotation_kind(&annotation), None);
    }
    use full_moon::visitors::Visitor;

    #[test]
    fn nested_literal_origins_restore_only_exact_typed_children_inside_an_issued_parent() {
        fn expression(source:&str)->Expression {
            let ast=crate::parse(&format!("return {source}")).unwrap();
            let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else {panic!()};
            let value=ret.returns().iter().next().unwrap().clone();value
        }
        let scope=build_scope("(--[[!luaris:literal:0]]decoder(7,2))");
        let Expression::String(source)=expression(r#""binary\000\255""#) else {panic!()};
        let parent=mark_literal_reconstruction(expression("(decoder(7,2))"),&source,&["decoder"]);
        let Expression::Number(seven)=expression("7") else {panic!()};
        let child=mark_literal_reconstruction(expression("(9-2)"),&seven,&[]);
        let nested=expression(&parent.to_string().replace("7,2",&format!("{child},2")));
        let original=nested.to_string();
        assert!(exact_literal_reconstruction_source(&nested).is_none());
        assert_eq!(literal_reconstruction_source(&nested).as_deref(),Some(r#""binary\000\255""#));
        assert_eq!(nested.to_string(),original,"normalization must not mutate emitted source");
        for changed in [original.replace("decoder(","other("),original.replace("9-2","9-3"),
            original.replace(",2)",",3)"),original.replace(",2)",",2,3)"),format!("({child}+2)")] {
            assert!(literal_reconstruction_source(&expression(&changed)).is_none(),"{changed}");
        }
        assert!(literal_reconstruction_source(&expression("(--[[!luaris:literal:0]]decoder(7,2))")).is_none());
        let numeric=mark_literal_reconstruction(expression("(9-2)"),&seven,&[]);
        assert_eq!(exact_literal_reconstruction_source(&numeric).as_deref(),Some("7"));
        assert_eq!(literal_reconstruction_source(&numeric).as_deref(),Some("7"));
        for spelling in ["7.0","1e2","0x2a","9007199254740993","0.0"] {
            let Expression::Number(token)=expression(spelling) else {panic!()};
            let parent=mark_literal_reconstruction(expression(&format!("({spelling})")),&token,&[]);
            let child=mark_literal_reconstruction(expression(&format!("({spelling})")),&token,&[]);
            let nested=expression(&parent.to_string().replacen(&format!("{spelling})"),&format!("{child})"),1));
            assert!(exact_literal_reconstruction_source(&nested).is_none());
            assert_eq!(literal_reconstruction_source(&nested).as_deref(),Some(spelling),"typed spelling {spelling}");
            if spelling=="0.0" {
                let negated=expression(&format!("(-{nested})"));
                assert!(literal_reconstruction_source(&negated).is_none(),"an unissued signed wrapper must stay intact");
            }
        }
        let mut deep=child;
        for _ in 0..65 {
            let parent=mark_literal_reconstruction(expression("(7)"),&seven,&[]);
            deep=expression(&parent.to_string().replacen("7)",&format!("{deep})"),1));
        }
        assert!(literal_reconstruction_source(&deep).is_none(),"nested fallback must stay bounded");
        {
            let _other=build_scope("");
            assert!(literal_reconstruction_source(&nested).is_none());
        }
        assert_eq!(literal_reconstruction_source(&nested).as_deref(),Some(r#""binary\000\255""#));
        let Expression::Parentheses {contained,..}=&parent else {panic!()};
        let annotation=contained.tokens().0.trailing_trivia().map(ToString::to_string).collect::<String>();
        assert_eq!(count(&crate::parse(&format!("return function({annotation}) return {nested} end")).unwrap()),0);
        let Expression::TableConstructor(table)=expression(&format!("{{{annotation}1}}")) else {panic!()};
        assert!(!is_generated_data_table(&table));
        assert!(retire_literal_reconstructions()>0);
        assert!(literal_reconstruction_source(&nested).is_none());
        drop(scope);
        assert!(literal_reconstruction_source(&nested).is_none());
    }

    #[test]
    fn numeric_origins_are_typed_scoped_exact_and_cannot_authorize_code() {
        fn expression(source:&str)->Expression {
            let ast=crate::parse(&format!("return {source}")).unwrap();
            let Some(full_moon::ast::LastStmt::Return(ret))=ast.nodes().last_stmt() else {panic!()};
            let value=ret.returns().iter().next().unwrap().clone();value
        }
        let input="(--[[!luaris:literal:0]]7+2.0)";
        let scope=build_scope(input);
        let Expression::Number(number)=expression("9.0") else {panic!()};
        let marked=mark_literal_reconstruction(expression("(7+2.0)"),&number,&[]);
        assert_eq!(literal_reconstruction_source(&marked).as_deref(),Some("9.0"));
        assert!(literal_reconstruction_source(&expression(input)).is_none());
        let text=marked.to_string();
        assert_eq!(literal_reconstruction_source(&expression(&text)).as_deref(),Some("9.0"));
        assert!(literal_reconstruction_source(&expression(&text.replace("2.0","3.0"))).is_none());
        let Expression::Parentheses {contained,..}=&marked else {panic!()};
        let annotation=contained.tokens().0.trailing_trivia().map(ToString::to_string).collect::<String>();
        assert_eq!(count(&crate::parse(&format!("return function({annotation}) return 7 end")).unwrap()),0);
        assert!(literal_reconstruction_source(&mark_literal_reconstruction(expression("(observe())"),&number,&[])).is_none());
        assert!(literal_reconstruction_source(&mark_literal_reconstruction(expression("(trusted(observe(),2))"),&number,&["trusted"])).is_none());
        assert!(literal_reconstruction_source(&mark_literal_reconstruction(expression("(trusted.field(7,2))"),&number,&["trusted"])).is_none());
        assert_eq!(literal_reconstruction_source(&mark_literal_reconstruction(expression("(trusted(7,2))"),&number,&["trusted"])).as_deref(),Some("9.0"));
        for source in [r#""binary\000\255""#, "''", "[[long\nvalue]]"] {
            let Expression::String(token)=expression(source) else {panic!()};
            let marked=mark_literal_reconstruction(expression("(decoder(7,2))"),&token,&["decoder"]);
            assert_eq!(literal_reconstruction_source(&marked).as_deref(),Some(source));
            assert!(literal_reconstruction_source(&expression(&marked.to_string().replace("7,2","7,3"))).is_none());
        }
        {
            let _nested=build_scope("");
            assert!(literal_reconstruction_source(&marked).is_none());
        }
        assert_eq!(literal_reconstruction_source(&marked).as_deref(),Some("9.0"));
        let other=text.clone();
        assert!(std::thread::spawn(move||literal_reconstruction_source(&expression(&other))).join().unwrap().is_none());
        assert!(!crate::print(&strip(crate::parse(&format!("return {text}")).unwrap())).contains("!luaris:literal:"));
        assert!(crate::print(&strip(crate::parse(&format!("return {input}")).unwrap())).contains("!luaris:literal:0"));
        assert!(retire_literal_reconstructions()>0);
        assert!(literal_reconstruction_source(&marked).is_none());
        assert_eq!(retire_literal_reconstructions(),0);
        assert!(!crate::print(&strip(crate::parse(&format!("return {text}")).unwrap())).contains("!luaris:literal:"));
        assert!(crate::print(&strip(crate::parse(&format!("return {input}")).unwrap())).contains("!luaris:literal:0"));
        let next=mark_literal_reconstruction(expression("(6+3.0)"),&number,&[]);
        assert_eq!(literal_reconstruction_source(&next).as_deref(),Some("9.0"));
        assert_eq!(count(&crate::parse(&format!("return function({annotation}) return 7 end")).unwrap()),0);
        drop(scope);
        assert!(literal_reconstruction_source(&marked).is_none());
    }

    #[test]
    fn data_provenance_is_separate_unforgeable_build_scoped_and_stripped() {
        fn tables(ast:&Ast)->Vec<TableConstructor> {
            #[derive(Default)]struct Collect(Vec<TableConstructor>);
            impl Visitor for Collect {fn visit_table_constructor(&mut self,table:&TableConstructor){self.0.push(table.clone());}}
            let mut collect=Collect::default();collect.visit_ast(ast);collect.0
        }
        let input="return {--[[!luaris:data:0]]7}";
        let _scope=build_scope(input);
        let customer=crate::parse(input).unwrap();assert!(!is_generated_data_table(&tables(&customer)[0]));
        let marker=generated_data_table_marker();
        let owned=crate::parse(&format!("return {{{marker}11,{{12}}}} ")).unwrap();
        let owned_tables=tables(&owned);assert!(is_generated_data_table(&owned_tables[0]));
        assert!(!is_generated_data_table(&owned_tables[1]),"one annotation covers nested data");
        let marker=owned_tables[0].braces().tokens().0.trailing_trivia().map(ToString::to_string).collect::<String>();
        assert_eq!(count(&crate::parse(&format!("return function({marker}) return 7 end")).unwrap()),0,"data never authorizes native helper lowering");
        {
            let _nested=build_scope("");
            assert!(!is_generated_data_table(&owned_tables[0]));
        }
        assert!(is_generated_data_table(&owned_tables[0]));
        assert!(!crate::print(&strip(owned)).contains("!luaris:data:"));
        assert!(crate::print(&strip(customer)).contains("!luaris:data:0"));
    }

    fn count(ast: &Ast) -> usize {
        struct Count(usize);
        impl Visitor for Count {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                self.0 += usize::from(is_generated_kernel(body));
            }
        }
        let mut count = Count(0);
        count.visit_ast(ast);
        count.0
    }

    #[test]
    fn source_cannot_forge_kernel_provenance_and_nested_scopes_restore() {
        let input = "return function(--[[!luaris:kernel:0]]x) return x end";
        let _outer = Scope::enter(input);
        let customer = crate::parse(input).unwrap();
        assert_eq!(count(&customer), 0);
        let generated =
            mark_generated_kernels(crate::parse("return function(x) return x+1 end").unwrap());
        assert_eq!(count(&generated), 1);
        assert_eq!(count(&customer), 0);
        {
            let _inner = Scope::enter(&crate::print(&generated));
            assert_eq!(count(&generated), 0);
        }
        assert_eq!(count(&generated), 1);
        assert!(!crate::print(&strip(generated)).contains("luaris:kernel"));
        assert!(crate::print(&strip(customer)).contains("luaris:kernel:0"));
    }

    #[test]
    fn capabilities_do_not_escape_a_build_or_a_thread() {
        let ast = {
            let _scope = Scope::enter("");
            mark_generated_kernels(crate::parse("return function() end").unwrap())
        };
        assert_eq!(count(&ast), 0);
        let _scope = Scope::enter("");
        let ast = mark_generated_kernels(crate::parse("return function() end").unwrap());
        assert_eq!(std::thread::spawn(move || count(&ast)).join().unwrap(), 0);
    }

    #[test]
    fn ciphertext_provenance_is_exact_and_scoped_to_the_build() {
        let bytes = b"compiler-produced authenticated ciphertext";
        assert!(!is_authenticated_ciphertext(bytes));
        {
            let _scope = Scope::enter("-- authenticated ciphertext\nreturn 'ordinary plaintext'");
            register_authenticated_ciphertext(bytes);
            assert!(is_authenticated_ciphertext(bytes));
            assert!(!is_authenticated_ciphertext(b"ordinary plaintext"));
            assert!(!is_authenticated_ciphertext(&bytes[..bytes.len()-1]));
            assert!(!std::thread::spawn(move || is_authenticated_ciphertext(bytes)).join().unwrap());
            {
                let _nested = Scope::enter("");
                assert!(!is_authenticated_ciphertext(bytes));
            }
            assert!(is_authenticated_ciphertext(bytes));
        }
        assert!(!is_authenticated_ciphertext(bytes));
    }

    #[test]
    fn stripping_preserves_all_other_tokens_and_trivia() {
        let source = "-- heading\nlocal f=function( --[[customer]] x)\n local g=function(y) return x+y end; return g end;\nreturn f(1)(2), 'literal'; -- EOF\n";
        let _scope = Scope::enter(source);
        let original = crate::parse(source).unwrap();
        let unmarked = strip(original.clone());
        assert_eq!(unmarked.nodes(), original.nodes());
        assert_eq!(unmarked.eof(), original.eof());
        let generated = mark_generated_kernels(original.clone());
        assert_eq!(count(&generated), 2);
        let stripped = strip(generated);
        assert_eq!(stripped.nodes(), original.nodes());
        assert_eq!(stripped.eof(), original.eof());
    }
}
