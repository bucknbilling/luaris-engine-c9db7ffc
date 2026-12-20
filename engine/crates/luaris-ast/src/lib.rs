//! luaris-ast: the parse/print substrate every obfuscation pass builds on.
//!
//! Thin layer over `full_moon` (Luau CST) — we do NOT reinvent a parser. A
//! "transform" is `Ast -> Ast`; a preset is a composed list of transforms. The
//! identity transform is the harness's trust anchor: parse->print must be
//! byte-lossless (proven for the corpus in `spike/`).

pub use full_moon::ast::Ast;
mod extended_syntax;
pub mod provenance;
pub mod source_map;

/// Parse Luau source into a CST. Errors carry full_moon's diagnostics.
pub fn parse(src: &str) -> Result<Ast, Vec<full_moon::Error>> {
    extended_syntax::parse(src)
}

/// Render a CST back to source. Lossless for an unmodified tree.
pub fn print(ast: &Ast) -> String {
    ast.to_string()
}

/// Render an artifact after removing build-owned annotations.
pub fn print_final(ast: Ast) -> String {
    print_final_bounded(ast, usize::MAX).expect("source length fits the address space")
}

/// Count final UTF-8 bytes before allocating the output buffer.
pub fn print_final_bounded(ast: Ast, limit: usize) -> Option<String> {
    use std::fmt::Write;
    struct Length { bytes: usize, limit: usize }
    impl Write for Length {
        fn write_str(&mut self, value: &str) -> std::fmt::Result {
            if value.len() > self.limit - self.bytes {
                return Err(std::fmt::Error);
            }
            self.bytes += value.len();
            Ok(())
        }
    }
    let ast = source_map::strip(provenance::strip(ast));
    let mut length = Length { bytes: 0, limit };
    write!(&mut length, "{ast}").ok()?;
    // Avoid a realloc holding both the old and doubled output beside the CST.
    let mut output = String::with_capacity(length.bytes);
    write!(&mut output, "{ast}").expect("writing source to a string");
    Some(output)
}

/// A source-to-source transform. Every obfuscation pass implements this.
pub trait Transform {
    fn name(&self) -> &'static str;
    fn apply(&self, ast: Ast) -> Ast;
    /// A whole-pass skip in the most recent call to `apply`.
    fn skipped_reason(&self) -> Option<&'static str> { None }
}

/// The trust anchor: changes nothing. If the harness can't prove behavioral
/// equality on Identity, no real pass can be trusted either.
pub struct Identity;

impl Transform for Identity {
    fn name(&self) -> &'static str {
        "identity"
    }
    fn apply(&self, ast: Ast) -> Ast {
        ast
    }
}

/// Run source through a chain of transforms, returning obfuscated source.
pub fn run(src: &str, passes: &[&dyn Transform]) -> Result<String, Vec<full_moon::Error>> {
    run_bounded(src, passes, usize::MAX).map(|out| out.expect("source length fits the address space"))
}

/// Process memory for profile lines: current and peak private commit (Windows)
/// or resident set (Linux), in MB. Empty where the platform gives neither.
pub fn memory_profile() -> String {
    #[cfg(windows)]
    {
        #[repr(C)]
        #[derive(Default)]
        struct Counters { cb: u32, faults: u32, peak_ws: usize, ws: usize, pools: [usize; 4], commit: usize, peak_commit: usize }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn K32GetProcessMemoryInfo(process: isize, counters: *mut Counters, size: u32) -> i32;
        }
        let mut c = Counters { cb: std::mem::size_of::<Counters>() as u32, ..Default::default() };
        if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } != 0 {
            return format!("  mem {:>6}MB peak {:>6}MB", c.commit >> 20, c.peak_commit >> 20);
        }
        String::new()
    }
    #[cfg(not(windows))]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)?.trim().strip_suffix("kB")?.trim().parse::<usize>().ok());
        match (field("VmRSS:"), field("VmHWM:")) {
            (Some(rss), Some(peak)) => format!("  mem {:>6}MB peak {:>6}MB", rss >> 10, peak >> 10),
            _ => String::new(),
        }
    }
}

/// A parsed program that exceeds the final output budget returns Ok(None).
pub fn run_bounded(src: &str, passes: &[&dyn Transform], limit: usize) -> Result<Option<String>, Vec<full_moon::Error>> {
    let _scope = provenance::Scope::enter_unless_active(src);
    let mut ast = parse(src)?;
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        // LUARIS_PROFILE_SIZE adds printed bytes after each pass (an extra print per pass).
        let sizes = std::env::var_os("LUARIS_PROFILE_SIZE").is_some();
        for p in passes {
            let t = std::time::Instant::now();
            ast = p.apply(ast);
            let elapsed = t.elapsed().as_secs_f64() * 1000.0;
            let bytes = if sizes { format!("  bytes {:>10}", print(&ast).len()) } else { String::new() };
            eprintln!("[profile] {:<26} {:>9.1}ms{}{bytes}", p.name(), elapsed, memory_profile());
        }
        let t = std::time::Instant::now();
        let out = print_final_bounded(ast, limit);
        eprintln!(
            "[profile] {:<26} {:>9.1}ms{}",
            "print",
            t.elapsed().as_secs_f64() * 1000.0,
            memory_profile()
        );
        return Ok(out);
    }
    for p in passes {
        ast = p.apply(ast);
    }
    Ok(print_final_bounded(ast, limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_generated_output_in_utf8_bytes() {
        let source = "return 'λ🙂'";
        assert_eq!(run_bounded(source, &[&Identity], source.len()).unwrap().as_deref(), Some(source));
        assert_eq!(run_bounded(source, &[&Identity], source.len() - 1).unwrap(), None);
        assert_eq!(run_bounded("", &[], 0).unwrap().as_deref(), Some(""));
        assert!(run_bounded("local =", &[], 0).is_err());
    }

    #[test]
    fn final_print_reserves_exact_utf8_bytes_and_preserves_issued_marker_stripping() {
        for source in ["return 'λ🙂\\000\\255' -- tail\n","return -7, 3 - -2", "local t={a=1}; return t", "return `v={3}`"] {
            let _provenance=provenance::build_scope(source);
            let _locations=source_map::Scope::enter(source);
            let ast=source_map::mark_original(parse(source).unwrap());
            let expected=print(&source_map::strip(provenance::strip(ast.clone())));
            let output=print_final(ast);
            assert_eq!(output,expected);
            assert_eq!(output.len(),output.capacity());
        }
    }

    #[test]
    fn changing_trivia_reuses_the_owned_token_without_changing_its_bytes_or_position() {
        use full_moon::{node::Node,tokenizer::{Token,TokenType}};
        let ast=parse("return 'owned payload' -- tail\n").unwrap();
        let reference=ast.nodes().tokens().find(|token|matches!(token.token().token_type(),TokenType::StringLiteral {..})).unwrap().clone();
        let original=reference.token().clone();let address=reference.token()as *const Token;
        let updated=reference.with_trivia(vec![Token::new(TokenType::spaces(2))],vec![]);
        assert_eq!(updated.token()as *const Token,address);
        assert_eq!(updated.token(),&original);
        assert_eq!(updated.to_string(),"  'owned payload'");
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn common_parser_nodes_keep_rare_syntax_out_of_their_inline_budget() {
        use full_moon::ast::{Expression, Field, punctuated::Pair};
        assert!(std::mem::size_of::<Expression>() <= 48);
        assert!(std::mem::size_of::<Pair<Field>>() <= 48);
        assert!(std::mem::size_of::<full_moon::ast::Stmt>()<=256);
        assert!(std::mem::size_of::<full_moon::ast::FunctionBody>()<=176);
        assert_eq!(std::mem::size_of::<full_moon::ast::span::ContainedSpan>(),std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<full_moon::tokenizer::TokenReference>(),std::mem::size_of::<usize>());
        assert_eq!(std::mem::size_of::<full_moon::tokenizer::Position>(),12);
        assert!(std::mem::size_of::<full_moon::tokenizer::Token>()<=80);
    }

    #[test]
    fn compact_positions_preserve_utf8_and_newline_token_coordinates() {
        use full_moon::node::Node;
        for newline in ["\n", "\r\n"] {
            let source=format!("local value = {{['λ🙂'] = if true then 1 else 0, named = 2, 3}}{newline}-- é{newline}return value{newline}");
            let ast=parse(&source).unwrap();
            let tokens=ast.tokens().cloned().collect::<Vec<_>>();
            let returned=tokens.iter().find(|token| token.token().to_string()=="return").unwrap();
            assert_eq!(returned.token().start_position().bytes(),source.find("return").unwrap());
            assert_eq!(returned.token().start_position().line(),3);
            assert_eq!(returned.token().start_position().character(),1);
            let updated=ast.update_positions();
            assert_eq!(updated.tokens().cloned().collect::<Vec<_>>(),tokens);
            let positions = |references: &[full_moon::tokenizer::TokenReference]| {
                references.iter().flat_map(|reference| {
                    reference.leading_trivia().chain(std::iter::once(reference.token())).chain(reference.trailing_trivia())
                }).map(|token| (token.start_position(), token.end_position())).collect::<Vec<_>>()
            };
            assert_eq!(positions(&updated.tokens().cloned().collect::<Vec<_>>()), positions(&tokens));
            assert_eq!(updated.to_string(),source);
        }
    }

    #[test]
    fn compact_token_references_keep_public_shape_trivia_positions_and_identity_storage() {
        use full_moon::{node::Node,tokenizer::{Token,TokenReference},visitors::{VisitMut,VisitorMut}};
        let ast=parse("-- header\nreturn value -- tail\n").unwrap();
        let first=ast.nodes().tokens().next().unwrap().clone();
        assert_eq!(first.token().start_position().line(),2);
        struct Identity;
        impl VisitorMut for Identity {}
        for reference in [first,ast.eof().clone()] {
            let TokenReference { .. }=reference.clone();
            let token=reference.token().clone();
            let leading=reference.leading_trivia().cloned().collect::<Vec<_>>();
            let trailing=reference.trailing_trivia().cloned().collect::<Vec<_>>();
            let display=reference.to_string();
            let debug=format!("TokenReference {{ leading_trivia: {leading:?}, token: {token:?}, trailing_trivia: {trailing:?} }}");
            let address=reference.token() as *const Token;
            let visited=reference.visit_mut(&mut Identity);
            let dereferenced:&Token=&visited;
            assert_eq!(dereferenced,&token);
            assert_eq!(visited.token() as *const Token,address);
            assert_eq!(visited.to_string(),display);
            assert_eq!(format!("{visited:?}"),debug);
            assert_eq!(visited.with_token(token.clone()),TokenReference::new(leading,token,trailing));
        }
    }

    #[test]
    fn typed_and_loop_nodes_preserve_lossless_owning_visits() {
        let source="type Callback = (number) -> string\nlocal function choose(value: number): number\n return (if value>0 then value else -value)::number\nend\nfor index: number=1,choose(3),1 do\n print(index)\nend\nfor index=1,2 do print(index) end\n";
        let ast=parse(source).unwrap();
        struct IdentityVisit;
        impl full_moon::visitors::VisitorMut for IdentityVisit {}
        let visited=full_moon::visitors::VisitorMut::visit_ast(&mut IdentityVisit,ast.clone());
        assert_eq!(visited.nodes(),ast.nodes());
        assert_eq!(visited.eof(),ast.eof());
        assert_eq!(print(&visited),source);
    }

    #[test]
    fn borrowed_and_owning_token_references_keep_delimiter_order() {
        use full_moon::tokenizer::TokenReference;
        use full_moon::visitors::{Visit, VisitMut, Visitor, VisitorMut};
        #[derive(Default)]
        struct Borrowed { references:Vec<TokenReference>,instantiations:usize }
        impl Visitor for Borrowed {
            fn visit_token_reference(&mut self,node:&TokenReference) {self.references.push(node.clone());}
            fn visit_type_instantiation(&mut self,_:&full_moon::ast::luau::TypeInstantiation) {self.instantiations+=1;}
        }
        #[derive(Default)]
        struct Owning(Vec<TokenReference>);
        impl VisitorMut for Owning {
            fn visit_token_reference(&mut self,node:TokenReference)->TokenReference {self.0.push(node.clone());node}
        }
        for source in [
            "local function choose<T>(value:T):T return value end\nfor index:number=1,3,1 do choose(index) end\n",
            "return (value + (2)),({})[1]\n",
            "-- leading\nreturn value -- trailing\n",
            "return `hello {value} {({a=1}).a}` -- tail\n",
            "local function identity<T>(value:T):T return value end\nreturn identity<<number>>(7)\n",
            "type Shape=typeof((function() return {a=1} end)())\nlocal value: Shape={}\n",
            "local function choose(first:number,second:string,...) return first,second,... end\n",
            "local first:number,second:string=1,\"value\"\nreturn first,second\n",
            "for key:number,value:string in pairs({[1]=\"value\"}) do print(key,value) end\n",
            "const first:number,second:string=1,\"value\"\nreturn first,second\n",
        ] {
            // Pin Luau so <<T>> is an instantiation, rather than Lua 5.3 shifts.
            let ast=full_moon::parse_fallible(source,full_moon::LuaVersion::luau()).into_result().unwrap();
            let mut borrowed=Borrowed::default();
            ast.nodes().visit(&mut borrowed);
            let mut owning=Owning::default();
            let visited=ast.nodes().clone().visit_mut(&mut owning);
            assert_eq!(&visited,ast.nodes());
            assert_eq!(borrowed.references,owning.0,"source: {source}");
            if source.contains("<<") {assert_eq!(borrowed.instantiations,1);}
        }
    }

    #[test]
    fn identity_is_lossless() {
        let src = "local x = 1\nprint(`hi {x}`)\n";
        let out = run(src, &[&Identity]).unwrap();
        assert_eq!(out, src, "identity transform must be byte-lossless");
    }

    #[test]
    fn empty_pass_list_is_lossless() {
        let src = "return 42\n";
        assert_eq!(run(src, &[]).unwrap(), src);
    }
}
