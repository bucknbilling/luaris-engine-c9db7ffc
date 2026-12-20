//! Authenticated macro constants: RFC 8439 ChaCha20-Poly1305. Deterministic
//! nonces use domain-separated HMAC-SHA256(key, plaintext); equal plaintexts
//! under the same key intentionally produce equal envelopes. Integer keys
//! retain only their original entropy. The Lua decoder is not constant-time.
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use full_moon::ast::{Ast, Call, Expression, Field, FunctionArgs, FunctionCall, Prefix, Suffix};
use full_moon::visitors::VisitorMut;
use sha2::{Digest, Sha256};
const AAD: &[u8] = b"Luaris macro v3";
const NUMERIC_DOMAIN: &[u8] = b"Luaris numeric key v3\0";
pub(super) fn runtime_source() -> &'static str {
    static RUNTIME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| include_str!("keyed_crypto.lua").replace(
        "-- LUARIS_FAST_POLY1305", include_str!("../crypto_vendor/poly1305.lua"))
        .replace("-- LUARIS_FAST_CHACHA20", include_str!("../crypto_vendor/chacha20.lua")))
}

fn numeric_key(values: &[i64]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(NUMERIC_DOMAIN);
    for value in values {
        hash.update(value.to_le_bytes());
    }
    hash.finalize().into()
}
fn material(spec: &super::KeySpec) -> ([u8; 32], usize) {
    match spec {
        super::KeySpec::Int(n) => (numeric_key(&[*n]), 1),
        super::KeySpec::Bytes(bytes) => (*bytes, 0),
    }
}
fn nonce(key: &[u8; 32], plain: &[u8]) -> [u8; 12] {
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for i in 0..32 {
        inner_pad[i] ^= key[i];
        outer_pad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(b"Luaris macro nonce v3\0");
    inner.update(plain);
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner.finalize());
    outer.finalize()[..12].try_into().unwrap()
}
fn envelope(plain: &[u8], key: &[u8; 32]) -> (Vec<u8>, [u8; 12]) {
    let nonce = nonce(key, plain);
    let luaris = ChaCha20Poly1305::new_from_slice(key).unwrap();
    let sealed = luaris
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: AAD,
            },
        )
        .expect("bounded macro constant must encrypt");
    (sealed, nonce)
}
fn literal(bytes: &[u8]) -> String {
    format!("\"{}\"", super::lua_string_content(bytes))
}
fn expression(plain: &[u8], key: &[u8; 32], runtime: &str, mode: usize, decoder: &str) -> String {
    let (sealed, nonce) = envelope(plain, key);
    luaris_ast::provenance::register_authenticated_ciphertext(&sealed);
    format!(
        "{decoder}({},{},({runtime}),{mode})",
        literal(&sealed),
        literal(&nonce)
    )
}
fn result_expression(
    plain: &[u8],
    key: &[u8; 32],
    runtime: &str,
    mode: usize,
    decoder: &str,
    kind: u8,
) -> String {
    let mut source = expression(plain, key, runtime, mode, decoder);
    source.pop();
    source.push_str(&format!(",{kind})"));
    source
}
pub(super) fn program(plain: &[u8], spec: &super::KeySpec, runtime: &str, decoder: &str) -> String {
    let (key, mode) = material(spec);
    result_expression(plain, &key, runtime, mode, decoder, 3)
}
pub(super) fn with_runtime(ast: Ast, decoder: &str, lexical: bool) -> Ast {
    let mut runtime = std::borrow::Cow::Borrowed(runtime_source());
    if lexical {
        runtime = std::borrow::Cow::Owned(runtime.replace("loadstring or load", "load")
            .replace("load_(plain)", "load_(plain,nil,'t',_ENV)"));
    }
    let prelude = luaris_ast::provenance::mark_generated_kernels(
        luaris_ast::parse(&format!("local {decoder}=(function()\n{runtime}\nend)()\n")).unwrap(),
    );
    let mut statements = ast
        .nodes()
        .stmts_with_semicolon()
        .cloned()
        .collect::<Vec<_>>();
    let at = usize::from(
        statements
            .first()
            .is_some_and(|(s, _)| super::is_attributes_call(s)),
    );
    statements.splice(at..at, prelude.nodes().stmts_with_semicolon().cloned());
    let block = ast.nodes().clone().with_stmts(statements);
    ast.with_nodes(block)
}
pub(super) fn standalone(plain: &[u8], spec: &super::KeySpec, runtime: &str) -> String {
    let (key, mode) = material(spec);
    let decoder = format!("(function()\n{}\nend)()", runtime_source());
    expression(plain, &key, runtime, mode, &format!("({decoder})"))
}
fn is_macro(name: &str) -> bool {
    matches!(
        name,
        "LUARIS_ENCSTR"
            | "LPH_ENCSTR"
            | "LPH_STRENC"
            | "LUARIS_ENCBUF"
            | "LPH_ENCBUF"
            | "LPH_BUFENC"
            | "LUARIS_ENCNUM"
            | "LPH_ENCNUM"
            | "LPH_NUMENC"
    )
}
fn numeric_literal(expression: &Expression) -> Option<(String, bool)> {
    match expression {
        Expression::Number(token) => {
            let spelling = token.token().to_string().replace('_', "");
            let value = crate::numbers::parse_number(&spelling)?;
            let literal = if spelling.starts_with("0b") || spelling.starts_with("0B") {
                value.to_string()
            } else {
                spelling
            };
            Some((literal, false))
        }
        Expression::UnaryOperator { unop: full_moon::ast::UnOp::Minus(_), expression } => {
            let (literal, negative) = numeric_literal(expression)?;
            Some((literal, !negative))
        }
        Expression::Parentheses { expression, .. } => numeric_literal(expression),
        _ => None,
    }
}
struct Rewrite {
    decoder: String,
    used: bool,
}
impl Rewrite {
    fn expand(&mut self, call: &FunctionCall) -> Option<String> {
        let Prefix::Name(name) = call.prefix() else {
            return None;
        };
        let name = name.token().to_string();
        if !is_macro(&name) {
            return None;
        }
        let suffixes = call.suffixes().collect::<Vec<_>>();
        let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
            arguments, ..
        }))) = suffixes.first().copied()
        else {
            super::reject_macro("Encryption macros require a direct parenthesized call");
        };
        let args = arguments.iter().collect::<Vec<_>>();
        let Some(first) = args.first() else {
            super::reject_macro("Encryption macros require a literal value");
        };
        let numeric = name.ends_with("NUM") || name.ends_with("NUMENC");
        let buffer = name.ends_with("BUF") || name.ends_with("BUFENC");
        let (plain, negative) = if numeric {
            let (literal, negative) = numeric_literal(first)
                .unwrap_or_else(|| super::reject_macro("ENCNUM requires a finite numeric literal"));
            (literal.into_bytes(), negative)
        } else {
            let plain = crate::string_encrypt::expression_string_bytes(first).unwrap_or_else(|| {
                super::reject_macro("ENCSTR and ENCBUF require a string literal")
            });
            (plain, false)
        };
        let (key,runtime,mode)=match args.as_slice() {
            [_]=>{
                // Unkeyed macros are obfuscation: their generated key is present
                // in the artifact and receives the ordinary compiler passes.
                let mut hash=Sha256::new();hash.update(b"Luaris embedded macro key v3\0");hash.update(&plain);
                let key:[u8;32]=hash.finalize().into();
                let hex=key.iter().map(|v|format!("{v:02x}")).collect::<String>();
                (key,format!("\"{hex}\""),0)
            },
            [_,keys] if numeric=>{
                let Expression::TableConstructor(table)=keys else{super::reject_macro("ENCNUM expects a table of one to eight [runtime] = integer keys");};
                let mut values=Vec::new();let mut runtimes=Vec::new();
                for field in table.fields().iter(){
                    let Field::ExpressionKey{key,value,..}=field else{super::reject_macro("ENCNUM keys require [runtime] = integer entries");};
                    values.push(super::signed_integer_literal(value).unwrap_or_else(||super::reject_macro("ENCNUM keys must be exact integers within the Lua number range")));
                    runtimes.push(format!("({})",key));
                }
                if values.is_empty()||values.len()>8{super::reject_macro("ENCNUM accepts one to eight numeric keys");}
                (numeric_key(&values),format!("{{{}}}",runtimes.join(",")),values.len()+1)
            },
            [_,key,runtime]=>{
                let spec=super::parse_key_spec(key).unwrap_or_else(||super::reject_macro("Encryption keys require an exact integer, 64 hex digits or 32 literal bytes"));
                let (key,mode)=material(&spec);(key,runtime.to_string(),mode)
            },
            _=>super::reject_macro("Encryption macros expect one value, a keyed ENCNUM table, or (value, key, runtimeKey)"),
        };
        self.used = true;
        let result = result_expression(
            &plain,
            &key,
            &runtime,
            mode,
            &self.decoder,
            if numeric {
                1
            } else if buffer {
                2
            } else {
                0
            },
        );
        let result = if negative { format!("(-({result}))") } else { result };
        Some(if suffixes.len() > 1 {
            format!(
                "({result}){}",
                suffixes[1..]
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<String>()
            )
        } else {
            result
        })
    }
}
impl VisitorMut for Rewrite {
    fn visit_expression(&mut self, e: Expression) -> Expression {
        let source = match &e {
            Expression::FunctionCall(call) => self.expand(call),
            Expression::Var(full_moon::ast::Var::Expression(v)) => self.expand(
                &FunctionCall::new(v.prefix().clone())
                    .with_suffixes(v.suffixes().cloned().collect()),
            ),
            _ => None,
        };
        let Some(source) = source else { return e };
        let (l, t) = crate::util::source_trivia(&e);
        crate::util::graft_parsed_trivia(
            crate::util::parse_expr(&source).expect("encrypted macro expression must parse"),
            l,
            t,
        )
    }
    fn visit_stmt(&mut self, s: full_moon::ast::Stmt) -> full_moon::ast::Stmt {
        if let full_moon::ast::Stmt::FunctionCall(call) = &s {
            if let Some(source) = self.expand(call) {
                return crate::util::parse_stmt(&format!("do local _=({source}) end\n")).unwrap();
            }
        }
        s
    }
}
/// Returns the rewritten tree and whether the vendored cipher runtime was embedded.
pub(super) fn rewrite(ast: Ast) -> (Ast, bool) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.iter().any(|name| is_macro(name)) {
        return (ast, false);
    }
    let ast =
        luaris_ast::parse(&luaris_ast::print(&ast)).expect("macro encryption input must parse");
    let mut names = crate::namegen::NameGen::new(0x454E_4352_5950_5433, reserved);
    let decoder = names.fresh();
    let mut rewrite = Rewrite {
        decoder: decoder.clone(),
        used: false,
    };
    let ast = rewrite.visit_ast(ast);
    if !rewrite.used {
        return (ast, false);
    }
    (luaris_ast::parse(&luaris_ast::print(&with_runtime(ast, &decoder, false)))
        .expect("encrypted macro output must parse"), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(source: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "luaris-aead-{}-{:?}.luau",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, source).unwrap();
        let out = std::process::Command::new("luau.exe")
            .arg(&path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(path);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }
    #[test]
    fn independent_lua_decoder_matches_rustcrypto_on_boundaries_and_keys() {
        for prefix in ["", "local bit32=nil\n", "local bit32={bxor=bit32.bxor}\n", "local bit32={bxor=bit32.bxor,band=bit32.band}\n", "local bit32={bxor=bit32.bxor,band=bit32.band,rrotate=bit32.rrotate}\n"] {
            let mut source = prefix.to_owned();
            source.push_str(&format!("local decode=(function()\n{}\nend)()\n", runtime_source()));
            for length in [0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 255, 1025] {
                let plain = (0..length)
                    .map(|i| (i * 71 + length * 11) as u8)
                    .collect::<Vec<_>>();
                let key: [u8; 32] = std::array::from_fn(|i| (i * 13 + length) as u8);
                let runtime = format!(
                    "{{{}}}",
                    key.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
                );
                source.push_str(&format!(
                    "assert({}=={})\n",
                    expression(&plain, &key, &runtime, 0, "decode"),
                    literal(&plain)
                ));
            }
            for n in [0, 1, -1, 12345, 9007199254740991, -9007199254740991] {
                source.push_str(&format!(
                    "assert({}=='numeric')\n",
                    expression(b"numeric", &numeric_key(&[n]), &n.to_string(), 1, "decode")
                ));
            }
            source.push_str("print('aead-ok')");
            assert_eq!(run(&source), "aead-ok");
        }
    }
    #[test]
    fn buffer_kernel_matches_rustcrypto_for_diverse_binary_messages() {
        let mut source = format!("local decode=(function()\n{}\nend)()\n", runtime_source());
        let mut state = 0x62d9c134a97bu64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for case in 0..128 {
            let length = if case < 64 { case } else { (next() % 8193) as usize };
            let plain = (0..length).map(|_| next() as u8).collect::<Vec<_>>();
            let key = std::array::from_fn(|_| next() as u8);
            let runtime = format!("{{{}}}", key.iter().map(u8::to_string).collect::<Vec<_>>().join(","));
            source.push_str(&format!("assert({}=={})\n", expression(&plain, &key, &runtime, 0, "decode"), literal(&plain)));
        }
        source.push_str("print('binary-ok')");
        assert_eq!(run(&source), "binary-ok");
    }
    #[test]
    fn tampered_envelopes_and_wrong_keys_fail_before_returning_plaintext() {
        let key = [0xabu8; 32];
        let (sealed, nonce) = envelope(b"authenticated message", &key);
        let runtime = format!("\"{}\"", "ab".repeat(32));
        let mut source = format!("local decode=(function()\n{}\nend)()\n", runtime_source());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            source.push_str(&format!(
                "assert(not pcall(decode,{},{},{runtime},0))\n",
                literal(&bad),
                literal(&nonce)
            ));
        }
        for i in 0..nonce.len() {
            let mut bad = nonce;
            bad[i] ^= 1;
            source.push_str(&format!(
                "assert(not pcall(decode,{},{},{runtime},0))\n",
                literal(&sealed),
                literal(&bad)
            ));
        }
        for bad in [
            "nil".to_owned(),
            "3".to_owned(),
            "{}".to_owned(),
            "'gg'".to_owned(),
            format!("'{}'", "aa".repeat(32)),
        ] {
            source.push_str(&format!(
                "assert(not pcall(decode,{},{},{bad},0))\n",
                literal(&sealed),
                literal(&nonce)
            ));
        }
        source.push_str("print('rejected')");
        assert_eq!(run(&source), "rejected");
    }
    #[test]
    fn macro_forms_preserve_key_order_buffers_and_exact_numeric_values() {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(|| {
        let source = r#"
            local order=''
            local function key(tag,value) order=order..tag return value end
            local n=LUARIS_ENCNUM(-1234.5,{[key('a',42)]=42,[key('b',7)]=7})
            assert(n==-1234.5 and order=='ab')
            local ok=pcall(function() return LUARIS_ENCNUM(1000,{[45]=42,[5]=7}) end)
            assert(not ok,'old weighted-sum collision must fail')
            local k='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
            assert(LUARIS_ENCSTR('hello',k,k)=='hello')
        "#;
        // Compile-time key expressions must be literals; runtime keys may vary.
        let source=source.replace("LUARIS_ENCSTR('hello',k,k)","LUARIS_ENCSTR('hello','0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',k)");
        let source=format!("{source}\nassert(LUARIS_ENCSTR('hello',-17,-17):upper()=='HELLO')\nlocal b=LUARIS_ENCBUF('a\\000b',7,7) assert(typeof(b)=='buffer' and buffer.tostring(b)=='a\\000b')\nassert(LUARIS_ENCNUM(-0)==0 and 1/LUARIS_ENCNUM(-0)==-math.huge)\nlocal buffer,tonumber,type,error=nil,nil,nil,nil\nassert(typeof(LUARIS_ENCBUF('abc',7,7))=='buffer')\nassert(LUARIS_ENCNUM(0b1010)==10 and LUARIS_ENCNUM(1_234)==1234 and LUARIS_ENCNUM(-(-42))==42)\nprint('macros-ok')");
        let output =
            super::super::apply_macros(&source, &super::super::MacroOptions::default()).unwrap();
        assert_eq!(run(&output), "macros-ok");
        }).unwrap().join().unwrap();
    }
    #[test]
    fn absent_buffer_and_shadowed_program_intrinsics_are_handled_at_the_root() {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(|| {
            let source = "local math,string,table,type,error,tonumber,load,loadstring=nil,nil,nil,nil,nil,nil,nil,nil\nassert(SEALED()==17)\nprint('program-ok')";
            let (source, decoder) = super::super::encrypted_program_runtime(source, false).unwrap();
            let sealed = super::super::seal_program_with_runtime("return function() return 17 end", "7", "7", &decoder).unwrap();
            assert_eq!(run(&source.replace("SEALED", &format!("({sealed})"))), "program-ok");
            let output = super::super::apply_macros("return LUARIS_ENCBUF('abc')", &Default::default()).unwrap();
            assert_eq!(run(&format!("local buffer=nil\nlocal ok,why=pcall(function()\n{output}\nend)\nassert(not ok and why=='LUARIS_BUFFER_UNAVAILABLE') print('buffer-ok')")), "buffer-ok");
        }).unwrap().join().unwrap();
    }
    #[test]
    fn invalid_encryption_requests_are_diagnosed_instead_of_using_shims() {
        for source in [
            "return LUARIS_ENCSTR('x','short',k)",
            "return LUARIS_ENCSTR('x',{},k)",
            "return LUARIS_ENCSTR(value,7,k)",
            "return LUARIS_ENCNUM(1,{})",
            "return LUARIS_ENCNUM(1,{[1]=1.5})",
            "return LUARIS_ENCNUM(1,2)",
            "return LUARIS_ENCBUF('x',1)",
        ] {
            let failed = std::panic::catch_unwind(|| {
                super::super::apply_macros(source, &super::super::MacroOptions::default())
            });
            assert!(failed.is_err(), "{source}");
            assert!(failed.unwrap_err().is::<super::super::MacroError>());
        }
    }
}
