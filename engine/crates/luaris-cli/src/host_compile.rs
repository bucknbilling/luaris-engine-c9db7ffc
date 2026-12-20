//! Compile-only host validation. Bytecode is immediately discarded; no Lua
//! libraries, globals, callbacks, or customer code are invoked. The isolated
//! CLI's normal timeout and admission limits also cover the Luau compiler.
use std::ffi::{c_char, c_int, c_void};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Locals,
    Upvalues,
    Registers,
    Memory,
    Syntax,
}

impl Rejection {
    pub fn description(self) -> &'static str {
        match self {
            Self::Locals => "native local-variable limit",
            Self::Upvalues => "native closure upvalue limit",
            Self::Registers => "native register or expression-complexity limit",
            Self::Memory => "host compiler memory limit",
            Self::Syntax => "target syntax or compiler restriction",
        }
    }
}

fn classify(message: &[u8]) -> Rejection {
    // Compiler diagnostics can quote customer code. Expose only our fixed
    // categories, never the raw message or generated (non-original) line.
    let message = String::from_utf8_lossy(message).to_ascii_lowercase();
    if message.contains("upvalue") {
        Rejection::Upvalues
    } else if message.contains("local")
        && (message.contains("limit") || message.contains("more than"))
    {
        Rejection::Locals
    } else if message.contains("register") || message.contains("too complex") {
        Rejection::Registers
    } else if message.contains("memory") {
        Rejection::Memory
    } else {
        Rejection::Syntax
    }
}

type LuaAlloc = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize) -> *mut c_void;
extern "C" {
    fn lua_newstate(allocator: LuaAlloc, context: *mut c_void) -> *mut c_void;
    fn luaL_loadbuffer(
        state: *mut c_void,
        source: *const c_char,
        size: usize,
        name: *const c_char,
    ) -> c_int;
    fn lua_tolstring(state: *mut c_void, index: c_int, len: *mut usize) -> *const c_char;
    fn lua_close(state: *mut c_void);
    fn luau_compile(
        source: *const c_char,
        size: usize,
        options: *mut c_void,
        outsize: *mut usize,
    ) -> *mut c_char;
}

const LUA51_MEMORY_LIMIT: usize = 512 * 1024 * 1024;

unsafe extern "C" fn allocate(
    context: *mut c_void,
    pointer: *mut c_void,
    old_size: usize,
    new_size: usize,
) -> *mut c_void {
    let used = &mut *context.cast::<usize>();
    let old_size = if pointer.is_null() { 0 } else { old_size };
    if new_size == 0 {
        libc::free(pointer);
        *used -= old_size;
        return std::ptr::null_mut();
    }
    let next = used.saturating_sub(old_size).saturating_add(new_size);
    if next > LUA51_MEMORY_LIMIT {
        return std::ptr::null_mut();
    }
    let result = libc::realloc(pointer, new_size);
    if !result.is_null() {
        *used = next;
    }
    result
}

pub fn validate(source: &str, lua51: bool) -> Result<(), Rejection> {
    // luaL_loadbuffer also accepts binary chunks; this boundary is source-only.
    if source.starts_with('\u{1b}') {
        return Err(Rejection::Syntax);
    }
    unsafe {
        if lua51 {
            let mut used = 0usize;
            let state = lua_newstate(allocate, (&mut used as *mut usize).cast());
            if state.is_null() {
                return Err(Rejection::Memory);
            }
            let status = luaL_loadbuffer(
                state,
                source.as_ptr().cast(),
                source.len(),
                c"luaris-generated".as_ptr(),
            );
            let result = if status == 0 {
                Ok(())
            } else if status == 4 {
                Err(Rejection::Memory)
            } else {
                let mut length = 0;
                let message = lua_tolstring(state, -1, &mut length);
                if message.is_null() {
                    Err(Rejection::Syntax)
                } else {
                    Err(classify(std::slice::from_raw_parts(
                        message.cast::<u8>(),
                        length,
                    )))
                }
            };
            // No standard libraries or userdata exist, so close has no
            // user finalizers to run. `used` remains alive through this call.
            lua_close(state);
            result
        } else {
            let mut length = 0;
            // A null options pointer selects upstream baseline defaults and
            // avoids depending on the layout of its evolving option struct.
            let bytecode = luau_compile(
                source.as_ptr().cast(),
                source.len(),
                std::ptr::null_mut(),
                &mut length,
            );
            if bytecode.is_null() {
                return Err(Rejection::Memory);
            }
            let bytes = std::slice::from_raw_parts(bytecode.cast::<u8>(), length);
            // Luau encodes compile errors as a zero byte followed by text.
            let result = match bytes.first() {
                Some(0) => Err(classify(&bytes[1..])),
                Some(_) => Ok(()),
                None => Err(Rejection::Syntax),
            };
            libc::free(bytecode.cast());
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_target_syntax_without_executing_source() {
        for lua51 in [true, false] {
            assert_eq!(
                validate("error('must never execute') while true do end", lua51),
                Ok(())
            );
            assert_eq!(
                validate("local = private_customer_secret", lua51),
                Err(Rejection::Syntax)
            );
            assert_eq!(validate("\u{1b}Lua", lua51), Err(Rejection::Syntax));
        }
        assert!(validate("local x=1; x += 1", false).is_ok());
        assert_eq!(validate("local x=1; x += 1", true), Err(Rejection::Syntax));
    }

    #[test]
    fn checks_closure_and_temporary_register_limits() {
        let names = (0..61)
            .map(|i| format!("v{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let captured = format!("local {names}; return function() return {names} end");
        assert_eq!(validate(&captured, true), Err(Rejection::Upvalues));
        assert_eq!(validate(&captured, false), Ok(()));
        // 200 locals are legal, but retaining them while calling with another
        // 100 arguments exceeds native registers. Globals prevent folding.
        let names = (0..199)
            .map(|i| format!("v{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let arguments = (0..100)
            .map(|i| format!("g{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let initial = (0..199)
            .map(|i| format!("g{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!("local {names}={initial}; f({arguments}); return {names}");
        for lua51 in [true, false] {
            assert_eq!(
                validate(&source, lua51),
                Err(Rejection::Registers),
                "Lua51={lua51}"
            );
        }
    }
}
