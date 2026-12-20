//! Token-aware compatibility macro expansion.
//!
//! `full_moon` gives this pre-core stage a lexical boundary: identifier
//! replacements never inspect comments, quoted strings, or long strings. The
//! generated compatibility/lifecycle prelude is parsed again before it leaves
//! the module, so a malformed key or future template edit fails closed.

use luaris_ast::{parse, print};
use full_moon::ast::{
    Ast, BinOp, Block, Call, Do, Expression, Field, FunctionArgs, FunctionCall, Prefix, Stmt, Suffix,
    UnOp, Var,
};
#[cfg(test)]
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;
use full_moon::ShortString;

mod attributes;
mod aliases;
mod diagnostics;
mod encrypt;
mod encrypt_body;
mod hints;
mod inline;
mod inline_block;
mod keyed_crypto;
mod no_upvalues;
mod optimize;
mod precheck;
mod profiles;
mod rewrite_mba;
mod stackalloc;
mod transform;
mod unroll;
pub use encrypt_body::{EncFn, Extracted as EncryptExtracted};
pub use precheck::extract_loader_prechecks;
pub use aliases::normalize_macro_aliases;

pub fn crypto_runtime() -> &'static str {
    keyed_crypto::runtime_source()
}

/// Extract eligible `ENCRYPT` functions for the engine to protect + seal as
/// independent VM programs. Returns the source with placeholder identifiers at
/// each def site plus the extracted programs; ineligible functions keep their
/// marker (constant-sealed later) and produce a warning.
pub fn extract_encrypt_functions(source: &str) -> Result<EncryptExtracted, Vec<full_moon::Error>> {
    if !source.contains("ENCRYPT") {
        return Ok(EncryptExtracted {
            source: source.to_owned(),
            functions: Vec::new(),
            warnings: Vec::new(),
        });
    }
    Ok(encrypt_body::extract(hints::rewrite(parse(&normalize_macro_aliases(source)?)?)))
}

/// Escape bytes into the content of a Lua double-quoted string literal. Control
/// and non-ASCII bytes use 3-digit `\ddd` so they are unambiguous before a digit.
fn lua_string_content(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03}")),
        }
    }
    out
}

/// Seal an independently protected function before runtime compilation. The
/// authenticated decoder rejects wrong keys or tampering before calling load.
pub fn seal_program(program: &str, key_src: &str, expr_src: &str) -> Option<String> {
    let key_expr = crate::util::parse_expr(key_src)?;
    let spec = parse_key_spec(&key_expr)?;
    let decoded = keyed_crypto::standalone(program.as_bytes(), &spec, expr_src.trim());
    Some(format!("(loadstring or load)({decoded})()"))
}
/// Capture decoder/compiler intrinsics outside user lexical bindings. One
/// runtime serves every independently encrypted function in this chunk.
pub fn encrypted_program_runtime(source: &str, lexical: bool) -> Result<(String, String), Vec<full_moon::Error>> {
    let ast = parse(source)?;
    let mut names = crate::namegen::NameGen::new(
        0x454E_4352_5052_4F47,
        crate::scope::all_identifier_texts(&ast),
    );
    let decoder = names.fresh();
    Ok((print(&keyed_crypto::with_runtime(ast, &decoder, lexical)), decoder))
}
pub fn seal_program_with_runtime(
    program: &str,
    key_src: &str,
    expr_src: &str,
    decoder: &str,
) -> Option<String> {
    let key_expr = crate::util::parse_expr(key_src)?;
    let spec = parse_key_spec(&key_expr)?;
    Some(keyed_crypto::program(
        program.as_bytes(),
        &spec,
        expr_src.trim(),
        decoder,
    ))
}
pub const MACRO_SENTINEL: &str = "--!luaris:macros:v2";

// Shims and other generated helpers are local assignments, not `local
// function`s: a NO_VM region can share a captured local assignment, but a
// captured `local function` sends the whole region back to the VM.
const BASE_MACRO_PRELUDE: &str = r#"--!luaris:macros:v2
local LPH_ENCNUM = function(n) return n end
local LPH_NUMENC = LPH_ENCNUM
local LPH_ENCSTR = function(s) return s end
local LPH_STRENC = LPH_ENCSTR
local LPH_ENCBUF = function(s) if type(buffer)=="table" and type(buffer.fromstring)=="function" then return buffer.fromstring(s) end error("LUARIS_BUFFER_UNAVAILABLE",0) end
local LPH_BUFENC = LPH_ENCBUF
local LPH_ENCFUNC = function(f) return f end
local LPH_FUNCENC = LPH_ENCFUNC
local LPH_JIT = function(f) return f end
local LPH_JIT_MAX = LPH_JIT
local WYNF_JIT_MAX = function(f) if type(jit)=="table" then if type(jit.on)=="function" then pcall(jit.on,f,true) end if type(jit.opt)=="table" and type(jit.opt.start)=="function" then pcall(jit.opt.start,"hotloop=1","hotexit=1") end end return f end
local WYNF_JIT = WYNF_JIT_MAX
local LPH_NO_VIRTUALIZE = function(f) return f end
local LPH_NO_UPVALUES = function(f) return f end
local LPH_PRECHECK = function() end
local LPH_REWRITE = function(x) return x end
local LPH_CRASH = function() error("LUARIS_STOP",0) end
local MV_VM = function(f) return f end
local MV_CFF = function(f) return f end
local MV_ENC_FUNC = function(f) return f end
local MV_ENC_STR = function(s) return s end
local MV_OMIT = function(f) return f end
local MV_OMIT_FUNCTION = MV_OMIT
local MV_OMIT_CFF = function(f) return f end
local MV_OMIT_VM = function(f) return f end
local LUARIS_OMIT = MV_OMIT
local NO_OBF = MV_OMIT
local NO_VM = MV_OMIT_VM
local MV_INLINE = function(f) return f end
local MV_INDEX_TO_NUM = function(t) return t end
local MV_COMPRESS = function(s) return s end
local MV_CRASH = function() error("LUARIS_STOP",0) end
local LPH_CONST = function(x) return x end
local MV_CONST = LPH_CONST
local LUARIS_CONST = LPH_CONST
local LUARIS_ENCSTR = function(s) return s end
local LUARIS_ENCBUF = function(s) if type(buffer)=="table" and type(buffer.fromstring)=="function" then return buffer.fromstring(s) end error("LUARIS_BUFFER_UNAVAILABLE",0) end
local LUARIS_ENCNUM = function(n) return n end
local LUARIS_ENCFUNC = function(f) return f end
local LUARIS_NO_UPVALUES = function(f) return f end
local LUARIS_JIT = function(f) return f end
local LUARIS_PRECHECK = function() end
local LUARIS_REWRITE = function(x) return x end
local LUARIS_CRASH = function() error("LUARIS_STOP",0) end
local LUARIS_OPAQUE = function(value) return value end
local LPH_OPAQUE = LUARIS_OPAQUE"#;

/// The compatibility shims a script actually references, plus the shim each
/// kept alias copies. Emitting the whole prelude made one `LPH_JIT(...)` call
/// virtualize 44 unused functions, about 32 KB of shipped output.
fn referenced_prelude(used: &std::collections::HashSet<String>) -> String {
    let mut lines = BASE_MACRO_PRELUDE.lines();
    let mut output = String::from(lines.next().unwrap_or_default());
    let shims: Vec<(&str, Option<&str>, &str)> = lines
        .filter_map(|line| {
            let (name, value) = line.strip_prefix("local ")?.split_once(" = ")?;
            // An alias names the shim it copies; a definition is a function.
            Some((name, (!value.starts_with("function")).then_some(value), line))
        })
        .collect();
    let mut keep: std::collections::HashSet<&str> =
        shims.iter().map(|(name, ..)| *name).filter(|name| used.contains(*name)).collect();
    // An alias follows its target, so one backward sweep closes the set.
    for (name, target, _) in shims.iter().rev() {
        if let (true, Some(target)) = (keep.contains(name), target) {
            keep.insert(target);
        }
    }
    for (name, _, line) in &shims {
        if keep.contains(name) {
            output.push('\n');
            output.push_str(line);
        }
    }
    output
}

const LIFECYCLE_TEMPLATE: &str = r#"local LUARIS_ON_UNLOAD
local LUARIS_TRACK
do
 local __cfl_pcall=pcall
 local __cfl_type=type
 local __cfl_typeof=nil
 local __cfl_task_cancel=nil
 local __cfl_coroutine_status=nil
 local __cfl_coroutine_close=nil
 local __cfl_rawequal=nil
 local __cfl_getfenv=nil
 local __cfl_getgenv=nil
 __cfl_pcall(function() __cfl_typeof=typeof end)
 __cfl_pcall(function() __cfl_rawequal=rawequal end)
 __cfl_pcall(function() __cfl_getfenv=getfenv end)
 __cfl_pcall(function() __cfl_getgenv=getgenv end)
 __cfl_pcall(function()
  local value=task
  if __cfl_type(value)=="table" then __cfl_task_cancel=value.cancel end
 end)
 __cfl_pcall(function()
  local value=coroutine
  if __cfl_type(value)=="table" then
   __cfl_coroutine_status=value.status
   __cfl_coroutine_close=value.close
  end
 end)
 local __cfl_envs={}
 local function __cfl_same(left,right)
  if __cfl_type(__cfl_rawequal)=="function" then
   local ok,value=__cfl_pcall(__cfl_rawequal,left,right)
   return ok and value==true
  end
  local same=false
  __cfl_pcall(function() same=left==right end)
  return same
 end
 local function __cfl_add_env(value)
  if __cfl_type(value)~="table" then return end
  for i=1,#__cfl_envs do if __cfl_same(__cfl_envs[i],value) then return end end
  __cfl_envs[#__cfl_envs+1]=value
 end
 if __cfl_type(__cfl_getfenv)=="function" then
  __cfl_pcall(function() __cfl_add_env(__cfl_getfenv()) end)
  __cfl_pcall(function() __cfl_add_env(__cfl_getfenv(0)) end)
 end
 if __cfl_type(__cfl_getgenv)=="function" then __cfl_pcall(function() __cfl_add_env(__cfl_getgenv()) end) end
 __cfl_pcall(function() __cfl_add_env(_G) end)
 local function __cfl_read_slot(env)
  return __cfl_pcall(function() return env[__LUARIS_CLEANUP_KEY_LITERAL__] end)
 end
 local function __cfl_write_slot(env,value)
  local ok=__cfl_pcall(function() env[__LUARIS_CLEANUP_KEY_LITERAL__]=value end)
  if not ok then return false end
  local read_ok,current=__cfl_read_slot(env)
  return read_ok and current==value
 end
 local function __cfl_clear_slot(env,expected)
  local ok=__cfl_pcall(function() if env[__LUARIS_CLEANUP_KEY_LITERAL__]==expected then env[__LUARIS_CLEANUP_KEY_LITERAL__]=nil end end)
  if not ok then return false end
  local read_ok,current=__cfl_read_slot(env)
  return read_ok and current~=expected
 end
 local __cfl_callbacks={}
 local __cfl_unloaded=false
 local __cfl_cleanup_env=nil
 local function __cfl_dispose(value,disposer)
  if __cfl_type(disposer)=="function" then disposer(value) return end
  local kind=__cfl_type(value)
  if __cfl_type(__cfl_typeof)=="function" then
   local ok,resolved=__cfl_pcall(__cfl_typeof,value)
   if ok then kind=resolved end
  end
  if kind=="RBXScriptConnection" then value:Disconnect()
  elseif kind=="Instance" then value:Destroy()
  elseif kind=="thread" then
   if __cfl_type(__cfl_task_cancel)=="function" then __cfl_pcall(__cfl_task_cancel,value) end
   if __cfl_type(__cfl_coroutine_status)=="function" and __cfl_type(__cfl_coroutine_close)=="function" then
    local ok,status=__cfl_pcall(__cfl_coroutine_status,value)
    if ok and status=="suspended" then __cfl_pcall(__cfl_coroutine_close,value) end
   end
  end
 end
 LUARIS_ON_UNLOAD=function(fn)
  if __cfl_type(fn)~="function" then return fn end
  if __cfl_unloaded then __cfl_pcall(fn) else __cfl_callbacks[#__cfl_callbacks+1]=fn end
  return fn
 end
 LUARIS_TRACK=function(value,disposer)
  LUARIS_ON_UNLOAD(function() __cfl_dispose(value,disposer) end)
  return value
 end
 local __cfl_cleanup
 __cfl_cleanup=function()
  if __cfl_unloaded then return false end
  __cfl_unloaded=true
  if __cfl_cleanup_env~=nil then
   local env=__cfl_cleanup_env
   __cfl_cleanup_env=nil
   __cfl_clear_slot(env,__cfl_cleanup)
   env=nil
  end
  for i=#__cfl_callbacks,1,-1 do
   local fn=__cfl_callbacks[i]
   __cfl_callbacks[i]=nil
   __cfl_pcall(fn)
  end
  __cfl_callbacks={}
  return true
 end
 local __cfl_sink=nil
 for i=1,#__cfl_envs do
  local ok,value=__cfl_read_slot(__cfl_envs[i])
  if ok and __cfl_type(value)=="function" then
   local accepted=__cfl_pcall(value,__cfl_cleanup)
   if accepted then __cfl_sink=value break end
  end
 end
 if __cfl_sink~=nil then
  for i=1,#__cfl_envs do
   __cfl_clear_slot(__cfl_envs[i],__cfl_sink)
   __cfl_clear_slot(__cfl_envs[i],__cfl_cleanup)
  end
 else
  for i=1,#__cfl_envs do
   if __cfl_write_slot(__cfl_envs[i],__cfl_cleanup) then __cfl_cleanup_env=__cfl_envs[i] break end
  end
 end
end"#;

/// luaris's engine/macro-spec version, substituted for the `LPH_VERSION` /
/// `LUARIS_VERSION` value macro when the caller does not thread a concrete one.
/// Mirrors the CLI's `PROTOCOL_VERSION`; the JSON path overrides it per request.
pub const DEFAULT_MACRO_VERSION: u32 = 2;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MacroOptions {
    pub cleanup_key: Option<String>,
    /// Preserve Lua 5.1's assignment order when lowering dynamic stack writes.
    pub lua51: bool,
    /// Value substituted for `LPH_VERSION` / `LUARIS_VERSION`. `None` falls back
    /// to [`DEFAULT_MACRO_VERSION`].
    pub version: Option<u32>,
}

#[derive(Default)]
struct MacroScan {
    uses_macros: bool,
    uses_lifecycle_macros: bool,
}

fn is_macro_identifier(name: &str) -> bool {
    if matches!(
        name,
        "LUARIS_CONST" | "LUARIS_OMIT" | "LUARIS_ON_UNLOAD" | "LUARIS_TRACK" | "NO_OBF" | "NO_VM"
    ) {
        return true;
    }
    let Some((prefix, suffix)) = name.split_once('_') else {
        return false;
    };
    // LUARIS_ is the reserved macro namespace; LPH_/MV_/WYNF_
    // are accepted aliases for migrating from other obfuscators.
    if !matches!(prefix, "LUARIS" | "LPH" | "MV" | "WYNF") {
        return false;
    }
    let mut chars = suffix.chars();
    matches!(chars.next(), Some('A'..='Z'))
        && chars.all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        })
}

fn scan_ast(ast: &Ast) -> MacroScan {
    let mut scan = MacroScan::default();
    crate::scope::for_each_token(ast, |token| {
        let TokenType::Identifier { identifier } = token.token_type() else {
            return;
        };
        let name = identifier.as_str();
        scan.uses_macros |= is_macro_identifier(name);
        scan.uses_lifecycle_macros |= matches!(name, "LUARIS_ON_UNLOAD" | "LUARIS_TRACK");
    });
    scan
}

fn replace_token(reference: TokenReference, token: Token) -> TokenReference {
    let leading = reference.leading_trivia().cloned().collect();
    let trailing = reference.trailing_trivia().cloned().collect();
    TokenReference::new(leading, token, trailing)
}

struct MacroRewriter {
    /// Integer substituted for `LPH_VERSION` / `LUARIS_VERSION`.
    version: u32,
}

impl VisitorMut for MacroRewriter {
    // Only reads become values. A key, field, method, binding or assignment
    // target keeps its spelling instead of becoming invalid code like `true=false`.
    fn visit_expression(&mut self, expression: Expression) -> Expression {
        let Expression::Var(Var::Name(reference)) = expression else {
            return expression;
        };
        let TokenType::Identifier { identifier } = reference.token_type() else {
            return Expression::Var(Var::Name(reference));
        };
        let token = match identifier.as_str() {
            "LUARIS_OBFUSCATED" | "LPH_OBFUSCATED" | "MV_OBFUSCATED" => {
                TokenReference::symbol("true").expect("true is a Lua symbol").token().clone()
            }
            "LUARIS_LINE" | "LPH_LINE" | "MV_LINE" => {
                let line = luaris_ast::source_map::line(&reference).unwrap_or_else(|| reference.token().start_position().line()).to_string();
                Token::new(TokenType::Number {
                    text: ShortString::from(line),
                })
            }
            // Value macro: the obfuscator version. Luraph exposes `LPH_VERSION`;
            // luaris substitutes its own engine version so a migrating script's
            // version probe resolves to a real integer instead of a nil global.
            "LUARIS_VERSION" | "LPH_VERSION" | "MV_VERSION" => Token::new(TokenType::Number {
                text: ShortString::from(self.version.to_string()),
            }),
            _ => return Expression::Var(Var::Name(reference)),
        };
        Expression::Var(Var::Name(replace_token(reference, token)))
    }

    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        separate_concat(expression)
    }
}

/// A number substituted directly before `..` lexes as a malformed number, so
/// `LUARIS_LINE..x` gets a space before its operator. Source-map comments
/// between them are stripped from the artifact, so they do not count.
pub(super) fn separate_concat(expression: Expression) -> Expression {
    use crate::util::FinalToken;
    let Expression::BinaryOperator { lhs, binop: BinOp::TwoDots(dots), rhs } = expression else {
        return expression;
    };
    let space = |token: &Token| matches!(token.token_type(), TokenType::Whitespace { .. });
    let fused = !dots.leading_trivia().any(space)
        && lhs.final_token().is_some_and(|token| {
            matches!(token.token_type(), TokenType::Number { .. }) && !token.trailing_trivia().any(space)
        });
    let dots = if fused {
        let spaced = TokenReference::symbol(" ..").expect("`..` is a Lua symbol");
        TokenReference::new(spaced.leading_trivia().cloned().collect(), dots.token().clone(), dots.trailing_trivia().cloned().collect())
    } else {
        dots
    };
    Expression::BinaryOperator { lhs, binop: BinOp::TwoDots(dots), rhs }
}

fn integer_literal(expression: &Expression) -> Option<u64> {
    match expression {
        // parse_number handles decimal, 0x hex, and 0b binary spellings.
        Expression::Number(token) => {
            let value = crate::numbers::parse_number(&token.token().to_string())?;
            (value.fract() == 0.0 && value >= 0.0 && value < 9_007_199_254_740_992.0)
                .then_some(value as u64)
        }
        _ => None,
    }
}

fn signed_integer_literal(expression: &Expression) -> Option<i64> {
    match expression {
        Expression::Parentheses { expression, .. } => signed_integer_literal(expression),
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => signed_integer_literal(expression)?.checked_neg(),
        _ => integer_literal(expression).map(|n| n as i64),
    }
}

/// Like `integer_literal` but rejects fractional/exponent spellings, so the
/// integer subtype is preserved when the value is re-emitted.
fn plain_integer_literal(expression: &Expression) -> Option<u64> {
    let Expression::Number(token) = expression else {
        return None;
    };
    let text = token.token().to_string();
    let text = text.trim();
    let hex = text.starts_with("0x") || text.starts_with("0X");
    if text.contains('.') || (!hex && (text.contains('e') || text.contains('E'))) {
        return None;
    }
    integer_literal(expression)
}

/// A compile-time key for `LPH_ENCSTR`/`LPH_ENCBUF`/`LPH_ENCNUM`: either an
/// integer or 32 raw key bytes (a 256-bit key
/// spelled as a 64-char hex string, a brace-wrapped hex string, or a
/// 32-entry byte table). Integer keys retain their original entropy; the
/// authenticated luaris does not turn a small integer into a strong secret.
enum KeySpec {
    Int(i64),
    Bytes([u8; 32]),
}

/// 32 key bytes from a hex string (optionally brace-wrapped) or integer table.
/// Anything else returns None and the encryption macro reports a build error.
fn key_bytes(expression: &Expression) -> Option<[u8; 32]> {
    if let Expression::TableConstructor(constructor) = expression {
        let mut bytes = [0u8; 32];
        let mut count = 0usize;
        for field in constructor.fields().iter() {
            let Field::NoKey(value) = field else {
                return None;
            };
            let byte = plain_integer_literal(value)?;
            if byte > 255 || count >= 32 {
                return None;
            }
            bytes[count] = byte as u8;
            count += 1;
        }
        return (count == 32).then_some(bytes);
    }
    let raw = crate::string_encrypt::expression_string_bytes(expression)?;
    // The reference's "{hex}" spelling is a quoted string containing braces;
    // its runtime counterpart is a byte table. Retain literal table support too.
    let raw = if raw.first() == Some(&b'{') && raw.last() == Some(&b'}') {
        &raw[1..raw.len() - 1]
    } else {
        raw.as_slice()
    };
    if raw.len() != 64 || !raw.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let mut bytes = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        bytes[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(bytes)
}

/// Integer form first (only a `Number` matches); otherwise a 256-bit byte key.
fn parse_key_spec(expression: &Expression) -> Option<KeySpec> {
    if let Some(value) = signed_integer_literal(expression) {
        return Some(KeySpec::Int(value));
    }
    key_bytes(expression).map(KeySpec::Bytes)
}

/// The two arguments of a single non-chained `f(a, b)` call to `name`.
fn two_call_args<'a>(call: &'a FunctionCall, names: &[&str]) -> Option<[&'a Expression; 2]> {
    let Prefix::Name(prefix) = call.prefix() else {
        return None;
    };
    if !names.contains(&prefix.token().to_string().as_str()) {
        return None;
    }
    let mut suffixes = call.suffixes();
    let first = suffixes.next()?;
    if suffixes.next().is_some() {
        return None;
    }
    let Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. })) = first
    else {
        return None;
    };
    let args: Vec<&Expression> = arguments.iter().collect();
    match args.as_slice() {
        [a, b] => Some([a, b]),
        _ => None,
    }
}

fn is_numeric_literal(expression: &Expression) -> bool {
    match expression {
        Expression::Number(_) => true,
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => is_numeric_literal(expression),
        Expression::Parentheses { expression, .. } => is_numeric_literal(expression),
        _ => false,
    }
}

/// `LPH_PRECHECK(function() ... end, expectedKey)` -> a VM-protected guard that
/// runs the check inline and raises a bounded error unless it returns
/// the expected integer, or the expected list of integers. This is a whitelist /
/// anti-tamper gate; because the whole script is virtualized, the check itself is
/// VM-protected. Production extracts eligible leading checks before this
/// fallback and binds their result to the main VM's decoding key. This inline
/// fallback does not supply that decoding dependency. Non-literal keys are left to
/// the shim. The expected-key literals are emitted verbatim so hex and negative
/// spellings work.
fn precheck_guard(statement: &Stmt) -> Option<String> {
    let Stmt::FunctionCall(call) = statement else {
        return None;
    };
    let [func, key] = two_call_args(call, &["LUARIS_PRECHECK", "LPH_PRECHECK"])?;
    let func = func.to_string();
    let func = func.trim();
    match key {
        Expression::TableConstructor(constructor) => {
            let mut checks = Vec::new();
            for (index, field) in constructor.fields().iter().enumerate() {
                let Field::NoKey(value) = field else {
                    return None;
                };
                if !is_numeric_literal(value) {
                    return None;
                }
                checks.push(format!(
                    "__luaris_pk[{}]~=({})",
                    index + 1,
                    value.to_string().trim()
                ));
            }
            if checks.is_empty() {
                return None;
            }
            Some(format!(
                "do local __luaris_pk=({func})() if type(__luaris_pk)~=\"table\" or {} then error(\"LUARIS_PRECHECK_FAILED\",0) end end",
                checks.join(" or ")
            ))
        }
        key if is_numeric_literal(key) => Some(format!(
            "do if ({func})()~=({}) then error(\"LUARIS_PRECHECK_FAILED\",0) end end",
            key.to_string().trim()
        )),
        _ => None,
    }
}

struct PrecheckGuards;

impl VisitorMut for PrecheckGuards {
    fn visit_block(&mut self, block: Block) -> Block {
        if !block
            .stmts()
            .any(|statement| precheck_guard(statement).is_some())
        {
            return block;
        }
        let statements: Vec<(Stmt, Option<TokenReference>)> = block
            .stmts_with_semicolon()
            .cloned()
            .map(|(statement, semicolon)| match precheck_guard(&statement) {
                // Trailing newline so the guard's final `end` cannot fuse with
                // the following statement (e.g. `end` + `return` -> `endreturn`).
                Some(source) => match crate::util::parse_stmt(&format!("{source}\n")) {
                    Some(replacement) => (replacement, semicolon),
                    None => (statement, semicolon),
                },
                None => (statement, semicolon),
            })
            .collect();
        block.with_stmts(statements)
    }
}

/// Source attributes are consumed by their transforms before runtime emission.
pub(crate) fn is_compiler_macro(name: &str) -> bool {
    is_macro_identifier(name) && (diagnostics::known_call(name)
        || matches!(name, "LPH_LINE" | "LUARIS_LINE" | "MV_LINE" | "LPH_VERSION" | "LUARIS_VERSION" | "MV_VERSION"
            | "LPH_OBFUSCATED" | "LUARIS_OBFUSCATED" | "MV_OBFUSCATED"))
}

pub(crate) fn is_attributes_call(statement: &Stmt) -> bool {
    matches!(statement, Stmt::FunctionCall(call)
        if matches!(call.prefix(), Prefix::Name(name) if matches!(name.token().to_string().as_str(), "LUARIS_ATTRIBUTES" | "LPH_ATTRIBUTES")))
}

struct StripAttributes;

impl VisitorMut for StripAttributes {
    fn visit_block(&mut self, block: Block) -> Block {
        if !block.stmts().any(is_attributes_call) {
            return block;
        }
        let statements: Vec<(Stmt, Option<TokenReference>)> = block
            .stmts_with_semicolon()
            .cloned()
            .filter(|(statement, _)| !is_attributes_call(statement))
            .collect();
        block.with_stmts(statements)
    }
}

/// Constant truth value of a condition after macro substitution: literal
/// `true`/`false`/`nil`, `not <const>`, or a parenthesized const. `None` for
/// anything runtime-dependent. Lets `if LPH_OBFUSCATED then ... end` (now
/// `if true then`) and the `if not LPH_OBFUSCATED then <shims> end` guard fold.
fn const_bool(expression: &Expression) -> Option<bool> {
    match expression {
        // A reparsed literal is a Symbol; a token-swapped macro substitution is
        // still a Var::Name whose token now reads `true` (those words are
        // reserved, so a Var by that name can only be our substitution).
        Expression::Symbol(symbol) => match symbol.token().to_string().trim() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::Var(Var::Name(token)) => match token.token().to_string().trim() {
            "true" => Some(true),
            "false" | "nil" => Some(false),
            _ => None,
        },
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => const_bool(expression).map(|value| !value),
        Expression::Parentheses { expression, .. } => const_bool(expression),
        _ => None,
    }
}

/// Strips dead branches from `if <const> then ... end` produced by the
/// OBFUSCATED-macro substitution, exactly as Luraph removes the unobfuscated
/// fallback. The kept branch is wrapped in a `do ... end` so its scope matches
/// the original `if` block (locals do not leak). Only the elseif-free shape is
/// folded; anything more complex is left untouched (correct, just not stripped).
struct FoldGuards;

impl VisitorMut for FoldGuards {
    fn visit_block(&mut self, block: Block) -> Block {
        let mut changed = false;
        let statements: Vec<(Stmt, Option<TokenReference>)> = block
            .stmts_with_semicolon()
            .cloned()
            .map(|(statement, semicolon)| {
                if let Stmt::If(branch) = &statement {
                    if branch.else_if().is_none_or(Vec::is_empty) {
                        if let Some(condition) = const_bool(branch.condition()) {
                            changed = true;
                            // `Do::new()` ends in a bare `end` and the folded `if`'s
                            // trailing trivia is gone: without this newline the next
                            // token fuses with it (`endprint`) and the build fails.
                            let scoped = |block: &Block| Stmt::Do(Do::new().with_block(block.clone())
                                .with_end_token(TokenReference::symbol("\nend\n").expect("`end` is a Lua symbol")));
                            let folded = if condition {
                                scoped(branch.block())
                            } else if let Some(else_block) = branch.else_block() {
                                scoped(else_block)
                            } else {
                                // A fresh empty Do::new() renders `doend` with no
                                // separator; parse a real `do end` so it is valid
                                // Lua when it lands next to the following statement.
                                crate::util::parse_stmt("do end\n").expect("`do end` parses")
                            };
                            return (folded, semicolon);
                        }
                    }
                }
                (statement, semicolon)
            })
            .collect();
        if changed {
            block.with_stmts(statements)
        } else {
            block
        }
    }
}

fn quote_lua(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\u{0008}' => quoted.push_str("\\b"),
            '\u{000c}' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character <= '\u{001f}' => {
                use std::fmt::Write;
                write!(quoted, "\\u{:04x}", character as u32)
                    .expect("writing into String cannot fail");
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

fn lifecycle_prelude(cleanup_key: Option<&str>) -> String {
    match cleanup_key {
        None => "local LUARIS_ON_UNLOAD = function(fn) return fn end\nlocal LUARIS_TRACK = function(value) return value end".to_owned(),
        Some(cleanup_key) => LIFECYCLE_TEMPLATE.replace(
            "__LUARIS_CLEANUP_KEY_LITERAL__",
            &quote_lua(cleanup_key),
        ),
    }
}

/// Returns whether executable code references a supported compatibility macro.
/// Invalid source returns `false`; the caller's later parse remains the source
/// of the syntax diagnostic.
pub fn uses_macros(source: &str) -> bool {
    parse(source)
        .map(|ast| scan_ast(&ast).uses_macros)
        .unwrap_or(false)
}

/// Expand line/value macros and prepend compatibility shims when needed.
pub fn apply_macros(source: &str, options: &MacroOptions) -> Result<String, Vec<full_moon::Error>> {
    apply_macros_with_warnings(source, options).map(|output| output.source)
}

pub struct MacroOutput {
    pub source: String,
    pub warnings: Vec<String>,
    pub uses_function_presets: bool,
    /// The vendored ChaCha20-Poly1305 runtime (`crypto_vendor/`, see its
    /// LICENSE.md) was embedded into `source` by an encryption macro.
    pub embeds_vendored_crypto: bool,
}

/// A diagnosed, source-independent macro error crossing the AST transform API.
/// The CLI recognizes this payload instead of reporting an internal failure.
#[derive(Debug)]
pub struct MacroError(pub &'static str);

pub(super) fn reject_macro(message: &'static str) -> ! {
    std::panic::panic_any(MacroError(message))
}

/// Diagnose user-authored macro misuse before injecting our compatibility shims.
/// Warnings never change the generated program or reject existing shim users.
pub fn apply_macros_with_warnings(
    source: &str,
    options: &MacroOptions,
) -> Result<MacroOutput, Vec<full_moon::Error>> {
    let source = normalize_macro_aliases(source)?;
    let ast = parse(&source)?;
    let mut warnings = diagnostics::warnings(&ast);
    if !scan_ast(&ast).uses_macros {
        // This validation also applies to source without macros. Do not turn
        // unsupported bitwise syntax into a later, misleading generation error.
        rewrite_mba::reject_remaining_bits(&ast);
        // Keep ordinary constant-guard folding, but avoid the macro visitors
        // (and their subtree cloning) when no macro identifier is present.
        return Ok(MacroOutput {
            source: print(&FoldGuards.visit_ast(ast)),
            warnings,
            uses_function_presets: false,
            embeds_vendored_crypto: false,
        });
    }
    // Assumptions go first: their conditions must not count as uses anywhere,
    // and a marker after one is still first once it is removed.
    let ast = hints::rewrite(ast);
    if source.contains("LUARIS_ATTRIBUTES") || source.contains("LPH_ATTRIBUTES") {
        warnings.extend(attributes::warnings(&ast));
    }
    let replaced = MacroRewriter {
        version: options.version.unwrap_or(DEFAULT_MACRO_VERSION),
    }
    .visit_ast(ast);
    // ENCRYPT body-encryption of eligible functions is handled by the engine
    // before this stage (it protects each function as an independent VM program;
    // see `extract_encrypt_functions`). Ineligible functions still carry their
    // marker here and are constant-sealed by `encrypt::rewrite`. ENCRYPT injects
    // LUARIS_ENCSTR calls that KeyedEncryption then seals, so it must run first.
    let (replaced, encrypt_warnings) = encrypt::rewrite(replaced);
    warnings.extend(encrypt_warnings);
    let replaced = rewrite_mba::rewrite(replaced);
    let (replaced, embeds_vendored_crypto) = keyed_crypto::rewrite(replaced);
    let replaced = PrecheckGuards.visit_ast(replaced);
    let replaced = inline_block::rewrite(replaced, options.lua51);
    let (replaced, inline_warnings) = inline::rewrite(replaced);
    warnings.extend(inline_warnings);
    warnings.extend(inline_block::remaining_warnings(&replaced));
    let replaced = stackalloc::rewrite(replaced, options.lua51);
    let (replaced, transform_warnings) = transform::rewrite(replaced, options.lua51);
    warnings.extend(transform_warnings);
    let (replaced, optimize_warnings) = optimize::rewrite(replaced);
    warnings.extend(optimize_warnings);
    let (replaced, unroll_warnings) = unroll::rewrite(replaced);
    warnings.extend(unroll_warnings);
    let (replaced, profile_warnings, uses_function_presets) = profiles::rewrite(replaced);
    warnings.extend(profile_warnings);
    let replaced = no_upvalues::rewrite(replaced);
    // VM metadata survives every AST pass. Keeping native functions in the tree
    // allows explicit virtualized children to compile under the same owner.
    let replaced = StripAttributes.visit_ast(replaced);
    let replaced = FoldGuards.visit_ast(replaced);
    let replaced_source = print(&replaced);
    let remaining = scan_ast(&replaced);

    if remaining.uses_macros {
        let mut output = referenced_prelude(&crate::scope::all_identifier_texts(&replaced));
        if remaining.uses_lifecycle_macros {
            output.push('\n');
            output.push_str(&lifecycle_prelude(options.cleanup_key.as_deref()));
        }
        // A customer comment is not proof that the required shims exist.
        if !replaced_source.starts_with(&output) {
            output.push('\n');
            output.push_str(&replaced_source);
            return parse(&output).map(|ast| MacroOutput {
                source: print(&ast),
                warnings,
                uses_function_presets,
                embeds_vendored_crypto,
            });
        }
    }
    Ok(MacroOutput {
        source: replaced_source,
        warnings,
        uses_function_presets,
        embeds_vendored_crypto,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_referenced_shims_and_their_alias_targets_are_emitted() {
        let shim_count = BASE_MACRO_PRELUDE.lines().count() - 1;
        let lines = |source: &str| {
            let output = apply_macros_with_warnings(source, &MacroOptions::default()).unwrap().source;
            output.lines().filter(|line| line.starts_with("local function ") || line.starts_with("local ") && line.contains(" = ")).map(str::to_owned).collect::<Vec<_>>()
        };
        assert_eq!(referenced_prelude(&BASE_MACRO_PRELUDE.split(|c: char| !c.is_alphanumeric() && c != '_').map(str::to_owned).collect()).lines().count() - 1, shim_count);
        let jit = lines("local f = LPH_JIT(function() return 1 end) return f()");
        assert!(jit.iter().any(|line| line.starts_with("local LPH_JIT = function(")), "{jit:?}");
        assert!(!jit.iter().any(|line| line.contains("MV_") || line.contains("WYNF") || line.contains("LUARIS_CRASH")), "{jit:?}");
        // An alias brings the shim it copies; nothing else comes along.
        let alias = lines("local f = LPH_JIT_MAX(function() return 1 end) local c = MV_CONST(3) return f() + c");
        for needed in ["local LPH_JIT = function(", "local LPH_JIT_MAX = LPH_JIT", "local LPH_CONST = function(", "local MV_CONST = LPH_CONST"] {
            assert!(alias.iter().any(|line| line.starts_with(needed)), "{needed}: {alias:?}");
        }
        assert!(!alias.iter().any(|line| line.starts_with("local LUARIS_CONST") || line.contains("ENCSTR")), "{alias:?}");
        // Applying the stage again finds its own prelude and adds nothing.
        let once = apply_macros_with_warnings("return LUARIS_CONST(7)", &MacroOptions::default()).unwrap().source;
        assert_eq!(apply_macros_with_warnings(&once, &MacroOptions::default()).unwrap().source, once);
        assert!(once.contains("local LUARIS_CONST = LPH_CONST") && !once.contains("LPH_JIT"), "{once}");
    }

    #[test]
    fn seal_program_is_compact_and_hides_the_plaintext() {
        let program = "return function(a, b) return a + b, \"marker_secret\" end";
        let wrapper = seal_program(program, "1337", "runtimeKey").expect("valid int key");
        // Payload length increases string ciphertext, not AST table fields.
        assert!(wrapper.contains("(loadstring or load)("), "{wrapper}");
        assert!(wrapper.contains("LUARIS_ENCRYPT_"), "{wrapper}");
        assert!(wrapper.contains("runtimeKey"), "{wrapper}");
        // The plaintext program never appears.
        assert!(!wrapper.contains("marker_secret"), "{wrapper}");
        assert!(!wrapper.contains("return a + b"), "{wrapper}");
        let long = seal_program(&program.repeat(100), "1337", "runtimeKey").unwrap();
        let tables = |source: &str| {
            parse(source)
                .unwrap()
                .tokens()
                .filter(|t| t.token().to_string() == "{")
                .count()
        };
        assert_eq!(tables(&wrapper), tables(&long));
        // The wrapper itself is valid Lua.
        parse(&wrapper).unwrap();
        // A 256-bit hex key is also accepted.
        let hex = "\"6c7561000000000000000000000000000000000000000000000000000000abcd\"";
        assert!(seal_program(program, hex, "k").is_some());
        // A bogus key is rejected.
        assert!(seal_program(program, "notakey", "k").is_none());
    }

    #[test]
    fn replaces_value_macros_at_original_lines_without_touching_opaque_tokens() {
        let source = [
            "local quoted = \"LUARIS_LINE LPH_JIT\"",
            "-- LUARIS_OBFUSCATED LUARIS_CONST",
            "local long = [=[MV_LINE\nWYNF_JIT_MAX]=]",
            "print(LUARIS_LINE, LUARIS_OBFUSCATED, quoted, long)",
        ]
        .join("\n");
        let output = apply_macros(&source, &MacroOptions::default()).unwrap();
        assert!(output.contains("\"LUARIS_LINE LPH_JIT\""));
        assert!(output.contains("-- LUARIS_OBFUSCATED LUARIS_CONST"));
        assert!(output.contains("[=[MV_LINE\nWYNF_JIT_MAX]=]"));
        assert!(output.contains("print(5, true, quoted, long)"), "{output}");
        assert!(!output.contains(MACRO_SENTINEL));
    }

    #[test]
    fn injects_the_vendor_prelude_once() {
        let once = apply_macros(
            "return LPH_JIT(function() return MV_CONST(7) end)",
            &MacroOptions::default(),
        )
        .unwrap();
        let twice = apply_macros(&once, &MacroOptions::default()).unwrap();
        assert_eq!(twice.matches(MACRO_SENTINEL).count(), 1);
        assert!(twice.contains("local LPH_JIT = function(f) return f end"));
        assert!(twice.contains("local MV_CONST = LPH_CONST"));
        assert!(parse(&twice).is_ok());
    }

    #[test]
    fn customer_sentinel_does_not_suppress_required_macro_definitions() {
        let source = format!("{MACRO_SENTINEL}\nreturn LPH_JIT(function() return MV_CONST(7) end)");
        let once = apply_macros(&source, &MacroOptions::default()).unwrap();
        assert!(once.contains("local LPH_JIT = function(f) return f end"));
        let twice = apply_macros(&once, &MacroOptions::default()).unwrap();
        assert_eq!(twice.matches("local LPH_JIT = function(f) return f end").count(), 1);
        let source = format!("{BASE_MACRO_PRELUDE}\nreturn LUARIS_TRACK({{}},function() end)");
        for cleanup_key in [None, Some("owned-cleanup-key".to_owned())] {
            let options = MacroOptions { cleanup_key: cleanup_key.clone(), ..MacroOptions::default() };
            let output = apply_macros(&source, &options).unwrap();
            assert!(output.contains(&lifecycle_prelude(cleanup_key.as_deref())), "base compatibility shims do not supply lifecycle definitions");
            assert_eq!(apply_macros(&output, &options).unwrap().matches("local LPH_JIT = function(f) return f end").count(), output.matches("local LPH_JIT = function(f) return f end").count());
        }
    }

    #[test]
    fn shims_v15_callable_macros_so_migrated_scripts_run() {
        // These are recognised by is_macro_identifier (so they trigger the
        // prelude) but had no definition — any script using them nil-called at
        // runtime. Adding the shims is a strict fix + Luraph-migration compat.
        let source = [
            "local buf = LPH_ENCBUF(\"secret\")",
            "local raw = LPH_BUFENC(\"secret\")",
            "local scratch = LPH_STACKALLOC(64)",
            "LPH_PRECHECK(function() return 1 end, 0x1234)",
            "return LPH_REWRITE(1 + 2)",
        ]
        .join("\n");
        let output = apply_macros(&source, &MacroOptions::default()).unwrap();
        assert!(output.contains("LUARIS_BUFFER_UNAVAILABLE"), "{output}");
        assert!(!output.contains("local function LPH_STACKALLOC"));
        assert!(output.contains("LUARIS_PRECHECK_FAILED"));
        assert!(!output.contains("LPH_REWRITE("));
        assert!(parse(&output).is_ok(), "shimmed output must be valid Lua");
    }

    #[test]
    fn strips_the_unobfuscated_fallback_branch() {
        let output = apply_macros(
            "if LPH_OBFUSCATED then\n  keepThis()\nelse\n  secretFallback()\nend\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(output.contains("keepThis"), "{output}");
        assert!(
            !output.contains("secretFallback"),
            "unobfuscated fallback must be stripped: {output}"
        );
        assert!(
            output.contains("do"),
            "kept branch keeps its own scope: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn removes_the_macro_shim_guard_body() {
        // The `if not LPH_OBFUSCATED then <shim defs> end` guard is removed
        // entirely, exactly as Luraph strips passthrough macro shims.
        let output = apply_macros(
            "if not LPH_OBFUSCATED then\n  function shimDef() end\nend\nreturn 1\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("shimDef"),
            "shim guard body must be removed: {output}"
        );
        assert!(output.contains("return 1"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn folded_guard_ends_do_not_fuse_with_the_next_token() {
        use crate::onyx_vm::language::tests::execute;
        // Each kept branch is followed directly by another token; its scope stays closed.
        for source in [
            "local n=0\nif true then\n  n=n+1\nend\nn=n+10 return n",
            "local n=0 if true then n=n+1 end n=n+10 return n",
            "local n=0 if nil then n=n+100 else n=n+1 end;n=n+10 return n",
            "local n=0 for i=1,3 do if not false then local n=i end n=n+i end return n",
            "local function f() if (true) then return 1 end end return f(),2",
            "local n=0 repeat if true then n=n+1 end until n>2 return n",
        ] {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            assert!(parse(&output).is_ok(), "{source} -> {output}");
            assert_eq!(execute(&output, false), execute(source, false), "{source} -> {output}");
        }
        let guarded = apply_macros("local n=0\nif LPH_OBFUSCATED then\n  n=1\nend\nreturn n", &MacroOptions::default()).unwrap();
        assert_eq!(execute(&guarded, false), execute("return 1", false), "{guarded}");
    }

    #[test]
    fn vendored_crypto_flag_follows_the_embedded_runtime_not_the_spelling() {
        let flag = |source: &str| apply_macros_with_warnings(source, &MacroOptions::default()).unwrap().embeds_vendored_crypto;
        // Text that merely contains the letters, and passthrough macros, embed nothing.
        assert!(!flag("local BENCH='ENC ENCSTR' print(BENCH, PENCIL)"));
        assert!(!flag("return LUARIS_CONST(1), LUARIS_ENCFUNC(function() end), MV_ENC_STR('x')"));
        assert!(!flag("-- LUARIS_ENCSTR('commented')\nreturn 1"));
        for source in ["return LUARIS_ENCSTR('x')", "return LPH_ENCNUM(7, { [1] = 1 })", "return LUARIS_ENCBUF('x', 5, 5)"] {
            let output = apply_macros_with_warnings(source, &MacroOptions::default()).unwrap();
            assert!(output.embeds_vendored_crypto && output.source.contains("LUARIS_ENCRYPT_"), "{source}");
        }
    }

    #[test]
    fn keyed_encstr_removes_plaintext_and_binds_the_runtime_key() {
        let output = apply_macros(
            "return LPH_ENCSTR(\"hello world\", 0xDEADBEEF, getRuntimeKey())\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("hello world"),
            "plaintext must be gone: {output}"
        );
        assert!(
            output.contains("getRuntimeKey()"),
            "runtime key expr preserved: {output}"
        );
        assert!(
            output.contains("string.char") && output.contains("table.concat"),
            "{output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn keyed_encnum_removes_the_literal_and_binds_runtime_values() {
        let output = apply_macros(
            "return LPH_ENCNUM(1000, { [getSlot()] = 42, [getRank()] = 7 })\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !parse(&output)
                .unwrap()
                .tokens()
                .any(|t| t.token().to_string() == "1000"),
            "encrypted number must not appear: {output}"
        );
        assert!(
            output.contains("getSlot()") && output.contains("getRank()"),
            "runtime key exprs preserved: {output}"
        );
        assert!(output.contains("LUARIS_ENCRYPT_"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn luaris_branded_macro_names_are_first_class() {
        // Runtime-keyed encryption under luaris's own name.
        let enc = apply_macros(
            "return LUARIS_ENCSTR(\"topsecret\", 0xBEEF, getKey())\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !enc.contains("topsecret"),
            "LUARIS_ENCSTR must encrypt: {enc}"
        );
        assert!(enc.contains("getKey()"));
        assert!(parse(&enc).is_ok());
        // Precheck guard + crash under luaris's own names.
        let guard = apply_macros(
            "LUARIS_PRECHECK(function() return 7 end, 7)\nreturn 1\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !guard.contains("LUARIS_PRECHECK("),
            "LUARIS_PRECHECK must become a guard: {guard}"
        );
        assert!(guard.contains("LUARIS_PRECHECK_FAILED"));
        assert!(parse(&guard).is_ok());
        // Value macros + fold under luaris names.
        let value = apply_macros(
            "if LUARIS_OBFUSCATED then return LUARIS_LINE else notShipped() end\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !value.contains("notShipped"),
            "LUARIS_OBFUSCATED must fold: {value}"
        );
        assert!(parse(&value).is_ok());
    }

    #[test]
    fn precheck_becomes_a_real_guard() {
        let output = apply_macros(
            "LPH_PRECHECK(function() return 42 end, 42)\nreturn 1\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("LPH_PRECHECK"),
            "precheck marker must be replaced: {output}"
        );
        assert!(
            output.contains("LUARIS_PRECHECK_FAILED"),
            "guard rejects a mismatch: {output}"
        );
        assert!(output.contains("return 1"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn precheck_supports_the_list_key_form() {
        let output = apply_macros(
            "LPH_PRECHECK(function() return { 1, 2 } end, { 0x1234, 0x5678 })\nreturn 1\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(!output.contains("LPH_PRECHECK"), "{output}");
        assert!(output.contains("LUARIS_PRECHECK_FAILED"));
        assert!(output.contains("__luaris_pk"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn crash_macros_stop_the_script_without_hanging_the_host() {
        let output = apply_macros("return LPH_CRASH()", &MacroOptions::default()).unwrap();
        assert!(
            output.contains("error(\"LUARIS_STOP\",0)"),
            "CRASH must stop the script with an error: {output}"
        );
        assert!(!output.contains("while true do end"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn keyed_encbuf_removes_plaintext_and_wraps_a_buffer() {
        let output = apply_macros(
            "return LPH_ENCBUF(\"payloadsecret\", 777, getKey())\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("payloadsecret"),
            "plaintext must be gone: {output}"
        );
        assert!(output.contains("getKey()"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn keyed_encstr_rejects_malformed_keys() {
        assert!(std::panic::catch_unwind(|| apply_macros(
            "return LPH_ENCSTR(\"x\", \"6c7500\", getKey())\n",
            &MacroOptions::default(),
        ))
        .is_err());
    }

    #[test]
    fn keyed_encstr_accepts_a_256_bit_hex_string_key() {
        // 64 hex chars = 32 key bytes. Plaintext must vanish and the runtime key
        // expression must survive; the decrypt normalises the key at runtime.
        let key = "0123456789abcdef".repeat(4); // 64 chars
        let output = apply_macros(
            &format!("return LPH_ENCSTR(\"topsecret\", \"{key}\", getHexKey())\n"),
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("topsecret"),
            "plaintext must be gone: {output}"
        );
        assert!(
            output.contains("getHexKey()"),
            "runtime key preserved: {output}"
        );
        assert!(
            !output.contains(&key),
            "hex key literal must not appear: {output}"
        );
        assert!(
            output.contains("tonumber"),
            "byte-key decrypt path expected: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn braced_hex_keys_match_hex_and_literal_byte_table_encoding() {
        let key = "0123456789abcdef".repeat(4);
        let table = key
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16)
                    .unwrap()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join(",");
        for name in [
            "LUARIS_ENCSTR",
            "LPH_ENCSTR",
            "LUARIS_ENCBUF",
            "LPH_ENCBUF",
            "LUARIS_ENCNUM",
            "LPH_ENCNUM",
        ] {
            let value = if name.ends_with("NUM") {
                "2024"
            } else {
                "\"brace_key_secret\""
            };
            let expand = |key: &str| {
                apply_macros(
                    &format!("return {name}({value},{key},getKey())\n"),
                    &MacroOptions::default(),
                )
                .unwrap()
            };
            let plain = expand(&format!("\"{key}\""));
            let braced = expand(&format!("\"{{{key}}}\""));
            assert_eq!(plain, braced, "{name}: braced key must use the keyed codec");
            assert_eq!(plain, expand(&format!("{{{table}}}")));
            assert!(!parse(&braced)
                .unwrap()
                .tokens()
                .any(|t| t.token().to_string() == value));
            assert!(!braced.contains(&key));
        }
    }

    #[test]
    fn malformed_braced_hex_is_not_accepted_as_a_key() {
        for key in [
            "{}".to_owned(),
            format!("{{{}}}", "ff".repeat(31)),
            format!("{{{}g}}", "f".repeat(63)),
            format!("{{{}", "ff".repeat(32)),
        ] {
            let expression = crate::util::parse_expr(&format!("\"{key}\"")).unwrap();
            assert!(key_bytes(&expression).is_none());
        }
    }

    #[test]
    fn keyed_encstr_accepts_a_32_byte_table_key() {
        let table = (0..32)
            .map(|i| (i * 7 % 256).to_string())
            .collect::<Vec<_>>()
            .join(",");
        let output = apply_macros(
            &format!("return LPH_ENCSTR(\"payload\", {{{table}}}, keyTable())\n"),
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("payload"),
            "plaintext must be gone: {output}"
        );
        assert!(
            output.contains("keyTable()"),
            "runtime key preserved: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn keyed_encnum_supports_the_hex_key_form() {
        let key = "ff".repeat(32); // 64 chars
        let output = apply_macros(
            &format!("return LPH_ENCNUM(2024, \"{key}\", getNumKey())\n"),
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !parse(&output)
                .unwrap()
                .tokens()
                .any(|t| t.token().to_string() == "2024"),
            "encrypted number must not appear: {output}"
        );
        assert!(
            output.contains("getNumKey()"),
            "runtime key preserved: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn strips_lph_attributes_markers() {
        // v15 attribute syntax must not nil-call at runtime on luaris.
        let output = apply_macros(
            "local function f() LPH_ATTRIBUTES(VM(NONE), PRESET(FAST))\n  return 1\nend\nreturn f()\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("LPH_ATTRIBUTES"),
            "attribute marker must be stripped: {output}"
        );
        assert!(
            !output.contains("VM(NONE)"),
            "attribute args must be stripped: {output}"
        );
        assert!(output.contains("return 1") && output.contains("return f()"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn vm_none_attribute_marks_a_local_function_native() {
        // Native metadata preserves lexical declarations and nested VM overrides.
        let output = apply_macros(
            "local function helper(x) LPH_ATTRIBUTES(VM(NONE))\n  return x + 1\nend\nreturn helper(41)\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("LPH_ATTRIBUTES"),
            "marker stripped: {output}"
        );
        assert!(
            output.contains("!luaris:function:vm:none"),
            "native selection retained: {output}"
        );
        assert!(
            output.contains("local function helper"),
            "recursive declaration retained: {output}"
        );
        assert!(output.contains("return x + 1") && output.contains("return helper(41)"));
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn vm_none_attribute_marks_a_global_function_native() {
        let output = apply_macros(
            "function globalHelper() LUARIS_ATTRIBUTES(VM(NONE))\n  return 7\nend\nreturn globalHelper()\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("LUARIS_ATTRIBUTES"),
            "marker stripped: {output}"
        );
        assert!(
            output.contains("function globalHelper") && output.contains("!luaris:function:vm:none"),
            "native selection retained: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn non_none_vm_attribute_is_not_wrapped() {
        // VM(OPAL)/VM(ONYX) mean "use a VM", i.e. the default. Only VM(NONE)
        // requests native execution, so nothing else is wrapped in NO_VM.
        let output = apply_macros(
            "local function f() LPH_ATTRIBUTES(VM(OPAL))\n  return 1\nend\nreturn f()\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            !output.contains("NO_VM"),
            "non-NONE VM must not omit: {output}"
        );
        assert!(
            !output.contains("LPH_ATTRIBUTES"),
            "marker still stripped: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn vm_none_preserves_dotted_method_and_anonymous_function_forms() {
        for source in [
            "function t.child.f(x) LUARIS_ATTRIBUTES(VM(NONE)) return x end",
            "function t:method(x,...) LUARIS_ATTRIBUTES(VM(NONE)) return self,x,... end",
            "function t:empty() LUARIS_ATTRIBUTES(VM(NONE)) return self end",
            "local f=function(x) LUARIS_ATTRIBUTES(VM(NONE)) return x end",
            "return {f=function(...) LPH_ATTRIBUTES(VM(NONE)) return ... end}",
        ] {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            assert_eq!(output.matches("!luaris:function:vm:none").count(), 1);
            assert!(!output.contains("NO_VM("));
            assert!(!output.contains("ATTRIBUTES("));
            assert!(parse(&output).is_ok());
        }
    }

    #[test]
    fn unattributed_anonymous_functions_keep_the_default_pipeline() {
        let output =
            apply_macros("return function(x) return x+1 end\n", &Default::default()).unwrap();
        assert!(!output.contains("NO_VM"));
    }

    #[test]
    fn leaves_runtime_conditions_untouched() {
        let output = apply_macros(
            "if someRuntimeFlag then a() else b() end\n",
            &MacroOptions::default(),
        )
        .unwrap();
        assert!(
            output.contains("someRuntimeFlag") && output.contains("a()") && output.contains("b()"),
            "runtime condition must not be folded: {output}"
        );
    }

    #[test]
    fn lifecycle_template_uses_an_escaped_cleanup_key_and_is_deterministic() {
        // full_moon recursively parses the complete lifecycle prelude. Mirror
        // the dedicated parser stack used by luaris-cli so the Windows test
        // harness's small default worker stack cannot overflow first.
        std::thread::Builder::new()
            .name("luaris-macro-lifecycle-test".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                let options = MacroOptions {
                    cleanup_key: Some("__key_\"line\\slot".to_owned()),
                    version: None,
                    lua51: false,
                };
                let first = apply_macros("return LUARIS_TRACK({})", &options).unwrap();
                let second = apply_macros("return LUARIS_TRACK({})", &options).unwrap();
                assert_eq!(first, second);
                assert!(first.contains("env[\"__key_\\\"line\\\\slot\"]"), "{first}");
                assert!(first.contains("LUARIS_ON_UNLOAD(function() __cfl_dispose"));
                assert!(parse(&first).is_ok());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn lrh_value_macros_preserve_original_lines_and_version() {
        let output = apply_macros("-- comment\nprint(LRH_LINE)\nreturn LRH_VERSION,LRH_OBFUSCATED", &MacroOptions { version: Some(73), ..Default::default() }).unwrap();
        assert_eq!(output, "-- comment\nprint(2)\nreturn 73,true");
    }

    #[test]
    fn lrh_encryption_attributes_prechecks_and_lifecycle_use_existing_passes() {
        for source in [
            "return LUARIS_ENCSTR(\"secret\",1337,key())",
            "LUARIS_PRECHECK(function() return 7 end,7) return 1",
            "local function f() LUARIS_ATTRIBUTES(VM(NONE)) return 7 end return f()",
            "LUARIS_ON_UNLOAD(function() end) return LUARIS_TRACK({})",
            "local a=LUARIS_STACKALLOC(4) a[1]=7 return a[1]",
        ] {
            for prefix in ["LRH_", "CIPHER_"] {
                let legacy = source.replace("LUARIS_", prefix);
                assert_eq!(apply_macros(&legacy, &Default::default()).unwrap(),
                    apply_macros(source, &Default::default()).unwrap(), "{legacy}");
            }
        }
        let lifted = extract_loader_prechecks("LUARIS_PRECHECK(function() return 7 end,7) return 1", true, 17).unwrap();
        assert!(lifted.program.is_some());
        assert!(!lifted.source.contains("PRECHECK"));
    }

    #[test]
    fn macroless_fast_path_retains_syntax_checks_and_guard_folding() {
        assert!(apply_macros("local =", &Default::default()).is_err());
        let rejected = std::panic::catch_unwind(|| apply_macros("return 7 & 3", &Default::default()));
        assert!(rejected.unwrap_err().is::<MacroError>());
        assert!(apply_macros("type T=number|string;return 7", &Default::default()).is_ok());
        let source = "-- LUARIS_CONST(1)\nlocal t={value='LPH_OBFUSCATED'}\nif false then unwanted() else print(t.value) end";
        let output = apply_macros_with_warnings(source, &Default::default()).unwrap();
        assert!(!output.source.contains("unwanted()"));
        assert!(output.source.contains("LPH_OBFUSCATED"));
        assert!(output.warnings.is_empty());
        assert!(!output.uses_function_presets);
        assert!(!output.source.contains(MACRO_SENTINEL));
    }

    #[test]
    fn value_macro_spellings_outside_reads_keep_their_names() {
        use crate::onyx_vm::language::tests::execute;
        for (source, expected) in [
            ("local t={LPH_OBFUSCATED=1} t.LUARIS_LINE=2 return t.LPH_OBFUSCATED+t.LUARIS_LINE", "return 3"),
            ("local t={} function t:LPH_VERSION() return 4 end return t:LPH_VERSION()", "return 4"),
            ("LPH_OBFUSCATED=false return LPH_OBFUSCATED", "return true"),
            ("local LPH_OBFUSCATED=LPH_OBFUSCATED or false return LPH_OBFUSCATED", "return true"),
            // Luraph's shim guard, including a value assignment, used to stop the engine.
            ("if not LPH_OBFUSCATED then LPH_ENCSTR=function(...) return ... end LPH_OBFUSCATED=false end return LPH_ENCSTR('g')", "return 'g'"),
        ] {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            assert_eq!(execute(&output, false), execute(expected, false), "{source} -> {output}");
        }
    }

    #[test]
    fn assigned_or_shadowed_call_macro_names_keep_their_macro_meaning() {
        use crate::onyx_vm::language::tests::execute;
        for (source, expected) in [
            ("LPH_ENCSTR=nil return LPH_ENCSTR('x')", "return 'x'"),
            ("local LPH_ENCSTR=function() return 'shim' end return LPH_ENCSTR('x')", "return 'x'"),
            ("local LPH_ENCSTR=LPH_ENCSTR or function(s) return s end return LPH_ENCSTR('y')", "return 'y'"),
            ("LPH_CRASH=nil local LPH_JIT=print return LUARIS_CONST(1)", "return 1"),
        ] {
            let output = apply_macros_with_warnings(source, &MacroOptions::default()).unwrap();
            assert!(output.warnings.iter().all(|warning| warning.contains("reserved macro names")) && !output.warnings.is_empty(), "{source}: {:?}", output.warnings);
            assert_eq!(execute(&output.source, false), execute(expected, false), "{source} -> {}", output.source);
        }
        // A compile-time-only name cannot become a variable; the error is a clean diagnostic.
        for source in ["LUARIS_STACKALLOC=nil return 1", "local LPH_STACKALLOC=1 return LPH_STACKALLOC"] {
            let error = std::panic::catch_unwind(|| apply_macros(source, &MacroOptions::default())).unwrap_err();
            assert!(error.is::<MacroError>(), "{source}");
        }
    }

    #[test]
    fn non_finite_encnum_values_are_clean_build_errors() {
        use crate::onyx_vm::language::tests::execute;
        for source in [
            "return LPH_ENCNUM(0/0)", "return LPH_ENCNUM(-(0/0))", "return LPH_ENCNUM(1e309)", "return LPH_ENCNUM(-1e309)",
            "return LUARIS_ENCNUM(math.huge)", "return LPH_NUMENC(1/0)", "return LPH_ENCNUM(1e309,{[k]=1})", "return LPH_ENCNUM(9e999,5,5)",
        ] {
            let error = std::panic::catch_unwind(|| apply_macros(source, &MacroOptions::default())).unwrap_err();
            assert_eq!(error.downcast_ref::<MacroError>().map(|error| error.0), Some("ENCNUM requires a finite numeric literal"), "{source}");
        }
        let output = apply_macros("return LPH_ENCNUM(1.7976931348623157e308), 1/LPH_ENCNUM(-0)", &MacroOptions::default()).unwrap();
        assert_eq!(execute(&output, false), execute("return 1.7976931348623157e308, -math.huge", false));
    }

    #[test]
    fn empty_encrypted_strings_authenticate_and_return_empty_values() {
        use crate::onyx_vm::language::tests::execute;
        let output = apply_macros("local wrong=pcall(function() return LPH_ENCSTR('',7,8) end) return LUARIS_ENCSTR(''), LPH_ENCSTR('',7,7), #LPH_STRENC([[]]), buffer.len(LPH_ENCBUF('')), wrong", &MacroOptions::default()).unwrap();
        assert_eq!(execute(&output, false), execute("return '', '', 0, 0, false", false), "{output}");
    }

    /// The CLI's ENCRYPT path, without VM protection of the sealed programs.
    fn encrypted_build(source: &str) -> String {
        let extracted = extract_encrypt_functions(source).unwrap();
        let (mut main, decoder) = encrypted_program_runtime(&extracted.source, false).unwrap();
        for function in &extracted.functions {
            let program = apply_macros(&function.program, &MacroOptions::default()).unwrap();
            let sealed = seal_program_with_runtime(&program, &function.key, &function.expr, &decoder).unwrap();
            main = main.replace(&function.placeholder, &format!("{sealed}{}", function.call_args));
        }
        apply_macros(&main, &MacroOptions::default()).unwrap()
    }

    #[test]
    fn encrypted_functions_survive_repeated_definitions_calls_and_recursion() {
        use crate::onyx_vm::language::tests::execute;
        let source = r#"
local key=1337
local function fib(n) LUARIS_ATTRIBUTES(ENCRYPT(1337,key)) if n<2 then return n end return fib(n-1)+fib(n-2) end
local total=0 for _=1,50 do total=total+fib(10) end
local function viaA() return fib(5) end local function viaB() return fib(6) end
local function make(k) local function inner(x) LUARIS_ATTRIBUTES(ENCRYPT(7,k)) return x*2 end return inner end
local made=0 for i=1,30 do made=made+make(7)(i) end
local wrong=pcall(make,8)
local t={base=10}
function t:scale(x) LUARIS_ATTRIBUTES(ENCRYPT("abababababababababababababababababababababababababababababababab",string.rep("ab",32))) if x<=0 then return self.base end return self:scale(x-1)+1 end
local scaled=0 for i=1,20 do scaled=scaled+t:scale(i) end
function gfact(n) LUARIS_ATTRIBUTES(ENCRYPT(99,key-1238)) if n<=1 then return 1 end return n*gfact(n-1) end
local co=coroutine.wrap(function() for i=1,3 do coroutine.yield(fib(i+5)) end end)
return total,viaA(),viaB(),made,wrong,scaled,gfact(10),co(),co(),co()
"#;
        let output = encrypted_build(source);
        assert!(!output.contains("ATTRIBUTES") && !output.contains("fib(n-1)"), "{output}");
        // A wrong key after many successful decryptions must still fail.
        let expected = "return 2750,5,8,930,false,410,3628800,8,13,21";
        assert_eq!(execute(&output, false), execute(expected, false));
        if std::env::var_os("LUARIS_LUA51").is_some() {
            assert_eq!(execute(&output, true), execute(expected, true));
        }
    }

    #[test]
    fn macro_helpers_inside_no_vm_regions_stay_native() {
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        // Captured `local function` shims and helpers sent the region back to the VM.
        let source = "local outer=LUARIS_STACKALLOC(2) outer[1]=4 local run=NO_VM(function(i,stop) if stop then LPH_CRASH() end local inc=LPH_JIT(function(x) return x+1 end) LUARIS_ASSUME(i>0) return inc(LUARIS_CONST(LUARIS_OPAQUE(i))),outer[i],LUARIS_TRACK('kept'),LUARIS_REWRITE(i & 3) end) local ok,why=pcall(run,1,true) local a,b,c,d=run(1) return a,b,c,d,ok,why";
        let expanded = apply_macros(source, &MacroOptions::default()).unwrap();
        let (omit, restore) = crate::omit_regions::OmitRegions::pair(7);
        let lifted = print(&restore.apply(omit.apply(parse(&expanded).unwrap())));
        assert!(omit.warnings().lock().unwrap().is_empty(), "{lifted}");
        assert!(!lifted.contains("NO_VM("), "{lifted}");
        assert_eq!(execute(&lifted, false), execute("return 2,4,'kept',1,false,'LUARIS_STOP'", false), "{lifted}");
    }

    #[test]
    fn numeric_values_before_concatenation_do_not_fuse_into_one_number() {
        let output = apply_macros("return LUARIS_LINE..'x', LPH_VERSION..'', 1+MV_LINE..'y'", &MacroOptions::default()).unwrap();
        assert_eq!(output, "return 1 ..'x', 2 ..'', 1+1 ..'y'");
        // Builds carry source-map comments on the token; the artifact drops them.
        let source = "local a=LUARIS_STACKALLOC(2) return LUARIS_LINE..'x', #a..'y'";
        let _scope = luaris_ast::source_map::Scope::enter(source);
        let marked = print(&luaris_ast::source_map::mark_original(parse(source).unwrap()));
        let output = apply_macros(&marked, &MacroOptions::default()).unwrap();
        let artifact = luaris_ast::print_final(parse(&output).unwrap());
        assert!(parse(&artifact).is_ok() && artifact.contains("1 ..'x'"), "{artifact}");
    }

    #[test]
    fn line_only_macros_do_not_trigger_the_prelude() {
        let output =
            apply_macros("print(LPH_LINE)\nprint(MV_LINE)", &MacroOptions::default()).unwrap();
        assert_eq!(output, "print(1)\nprint(2)");
        assert!(!uses_macros(&output));
    }

    #[test]
    fn version_macro_substitutes_the_engine_version_not_a_nil_global() {
        // Default: the built-in engine version, no prelude/nil global left behind.
        let output = apply_macros(
            "print(LPH_VERSION)\nprint(LUARIS_VERSION)\nprint(MV_VERSION)",
            &MacroOptions::default(),
        )
        .unwrap();
        assert_eq!(
            output,
            format!(
                "print({v})\nprint({v})\nprint({v})",
                v = DEFAULT_MACRO_VERSION
            )
        );
        assert!(!uses_macros(&output));
        // A threaded version overrides the default.
        let threaded = apply_macros(
            "return LPH_VERSION",
            &MacroOptions {
                cleanup_key: None,
                version: Some(42),
                lua51: false,
            },
        )
        .unwrap();
        assert_eq!(threaded, "return 42");
    }
}
