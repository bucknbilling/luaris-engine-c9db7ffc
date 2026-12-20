//! Functions that create closures compile through Quartz: captured locals live
//! in cells shared by the frame and every closure, fresh per declaration.
use super::tests::run_lua51;
use super::*;
use crate::bytecode_vm::tests::{run_luau, transform};

fn differential(source: &str, dialects: &[bool]) {
    differential_on(VmImplementation::Quartz, source, dialects);
}

fn differential_on(implementation: VmImplementation, source: &str, dialects: &[bool]) {
    for &lua51 in dialects {
        let run = if lua51 { run_lua51 } else { run_luau };
        let expected = run(source);
        for seed in [991, 334462, 4242] {
            let config = BytecodeVmConfig {
                implementation,
                lua51,
                intense_structure: seed == 991,
                instruction_integrity: true,
                ..Default::default()
            };
            let output = transform(source, BytecodeVm::with_config(seed, config));
            if implementation == VmImplementation::Quartz { assert!(output.contains("QUARTZ_CONTINUATION_BANK")); }
            // No function falls back to the statement VM's native cases.
            assert!(!output.contains("LUARIS_VM_CASE"), "native fallback remains, seed={seed} lua51={lua51}");
            assert_eq!(run(&output), expected, "seed={seed} lua51={lua51}\n{output}");
        }
    }
}

const PORTABLE: &str = r##"
local function counter(start)
  local count = start
  local function inc(by) count = count + (by or 1) return count end
  local function get() return count end
  count = count * 10
  return inc, get
end
local inc, get = counter(2)
print(get(), inc(), inc(5), get())
local inc2, get2 = counter(0)
print(inc2(), get(), get2())

local function loops()
  local out = {}
  for i = 1, 3 do out[#out + 1] = function() i = i + 100 return i end end
  for _, v in ipairs({ "a", "b" }) do out[#out + 1] = function() return v end end
  local n = 0
  while n < 2 do
    n = n + 1
    local snapshot = n * 2
    out[#out + 1] = function() snapshot = snapshot + 1 return snapshot end
  end
  repeat
    local last = n
    out[#out + 1] = function() return last end
    n = n + 1
  until last >= 3
  local shared = 0
  for i = 1, 2 do out[#out + 1] = function() shared = shared + i return shared end end
  local results = {}
  for index, f in ipairs(out) do results[index] = tostring(f()) end
  results[#results + 1] = tostring(out[1]())
  results[#results + 1] = tostring(out[6]())
  return table.concat(results, ",")
end
print(loops())

local function nest(a)
  local b = a * 2
  return function(c)
    local d = b + c
    return function(e)
      a = a + 1
      b = b + e
      return a, b, c, d, e
    end
  end
end
local layer = nest(1)(3)
print(layer(10))
print(layer(20))

local function recursion(n)
  local function fib(k) if k < 2 then return k end return fib(k - 1) + fib(k - 2) end
  local even, odd
  function even(k) if k == 0 then return true end return odd(k - 1) end
  function odd(k) if k == 0 then return false end return even(k - 1) end
  return fib(n), even(n), odd(n)
end
print(recursion(10))

local function objects()
  local M = { sub = {} }
  local state = "s"
  function M.sub.join(x) return state .. x end
  function M:method(x) self.last = x return state .. x .. tostring(self == M) end
  state = "t"
  local r1, r2 = M.sub.join(1), M:method(2)
  return r1, r2, M.last
end
print(objects())

local function varargs(...)
  local n = select("#", ...)
  local first = ...
  return function(...)
    return n, first, select("#", ...), ...
  end
end
print(varargs(1, nil, 3)(nil, "x", nil))
print(select("#", varargs()()))

local function params(x, y)
  local get = function() return x, y end
  x = x + 1
  local set = function(v) y = v end
  set("changed")
  return get()
end
print(params(1, "y"))

local function shadow()
  local value = "outer"
  local first = function() return value end
  do
    local value = "inner"
    local second = function() return value end
    value = "inner2"
    return first(), second(), value
  end
end
print(shadow())

local function finder(list, wanted)
  for index, item in ipairs(list) do
    if item == wanted then
      return function() return index, item end
    end
  end
  return function() return "none" end
end
print(finder({ "x", "y", "z" }, "y")())
print(finder({}, "y")())

local upper = 5
local function two_levels()
  local middle = 7
  return function()
    upper = upper + 1
    middle = middle + 1
    return upper, middle
  end
end
local f = two_levels()
f()
print(f(), upper)

local function callbacks()
  local log = {}
  local function emit(tag) log[#log + 1] = tag end
  local handlers = {}
  for _, name in ipairs({ "a", "b" }) do
    handlers[name] = function(x) emit(name .. x) end
  end
  handlers.a(1)
  handlers.b(2)
  local ok, err = pcall(function() error({ tag = #log }) end)
  return table.concat(log, ","), ok, err.tag
end
print(callbacks())

local function yields()
  local total = 0
  local co = coroutine.wrap(function(step)
    for i = 1, 3 do total = total + coroutine.yield(i * step) end
    return "done"
  end)
  local seen = { co(10), co(1), co(2), co(3) }
  return table.concat(seen, ","), total
end
print(yields())
"##;

const LUAU_ONLY: &str = r#"
local function skipping()
  local out = {}
  for i = 1, 5 do
    if i % 2 == 0 then continue end
    out[#out + 1] = function() return i end
  end
  local values = {}
  for _, f in out do values[#values + 1] = f() end
  return table.concat(values, ",")
end
print(skipping())
local function compound()
  local n = 1
  local add = function(x) n += x return n end
  n *= 3
  return add(2), n
end
print(compound())
"#;

#[test]
fn closures_share_cells_and_compile_without_native_fallback() {
    differential(PORTABLE, &[false, true]);
}

#[test]
fn closures_keep_luau_continue_and_compound_semantics() {
    differential(LUAU_ONLY, &[false]);
}

#[test]
fn only_names_a_nested_function_leaves_free_are_boxed() {
    // A hot loop variable stays a plain register when the nested function only
    // binds its own `i` or touches a field spelled `i`.
    let source = "local s,x,v=0,1,{} for i=1,3 do s=s+i end local g=function(i) return i+x end local h=function() return v.i end";
    let names = crate::bytecode_vm::closure_names(parse(source).unwrap().nodes(), false);
    let mut names = names.into_iter().collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["v", "x"]);
}

#[test]
fn large_functions_with_closures_move_to_opal_without_native_fallback() {
    let body = (0..400).map(|i| format!("t[{i}]=t[{i}] or {i} ")).collect::<String>();
    let source = format!("local function big() local t,n={{}},0 {body} local f=function() n=n+1 return n end f() return f(), #t end print(big())");
    let config = BytecodeVmConfig { implementation: VmImplementation::Quartz, ..Default::default() };
    let output = transform(&source, BytecodeVm::with_config(4242, config));
    assert!(!output.contains("LUARIS_VM_CASE"), "over-budget closure function fell back to native cases");
    assert_eq!(run_luau(&output), run_luau(&source));
}

#[test]
fn opal_closures_share_cells_without_native_fallback() {
    // Opal generic `for` is covered in iteration_tests.
    differential_on(VmImplementation::Opal, OPAL_PORTABLE, &[false, true]);
}

const OPAL_PORTABLE: &str = r##"
local function counter(start)
  local count = start
  local function inc(by) count = count + (by or 1) return count end
  local function get() return count end
  count = count * 10
  return inc, get
end
local inc, get = counter(2)
print(get(), inc(), inc(5), get())
local function nest(a)
  local b = a * 2
  return function(c)
    local d = b + c
    return function(e) a = a + 1 b = b + e return a, b, c, d, e end
  end
end
local layer = nest(1)(3)
print(layer(10))
print(layer(20))
local function recursion(n)
  local function fib(k) if k < 2 then return k end return fib(k - 1) + fib(k - 2) end
  local even, odd
  function even(k) if k == 0 then return true end return odd(k - 1) end
  function odd(k) if k == 0 then return false end return even(k - 1) end
  return fib(n), even(n), odd(n)
end
print(recursion(10))
local function loops()
  local out, n = {}, 0
  for i = 1, 3 do out[#out + 1] = function() i = i + 100 return i end end
  while n < 2 do n = n + 1 local s = n * 2 out[#out + 1] = function() s = s + 1 return s end end
  local r = {}
  for i = 1, #out do r[i] = tostring(out[i]()) end
  return table.concat(r, ","), out[1]()
end
print(loops())
local function varargs(...)
  local n = select("#", ...)
  return function(...) return n, select("#", ...), ... end
end
print(varargs(1, nil, 3)(nil, "x", nil))
local function objects()
  local M = { sub = {} }
  local state = "s"
  function M.sub.join(x) return state .. x end
  function M:method(x) self.last = x return state .. x .. tostring(self == M) end
  state = "t"
  return M.sub.join(1), M:method(2), M.last
end
print(objects())
local function yields()
  local total = 0
  local co = coroutine.wrap(function(step)
    for i = 1, 3 do total = total + coroutine.yield(i * step) end
    return "done"
  end)
  local seen = { co(10), co(1), co(2), co(3) }
  return table.concat(seen, ","), total
end
print(yields())
"##;

#[test]
fn native_children_embed_verbatim_so_the_parent_stays_virtualized() {
    // A `vm:none` child stays native but still shares its parent's cells.
    let source = r##"
local function make(start)
  local total = start
  local add = function(--[[!luaris:function:vm:none]]by, ...) total = total + by + select("#", ...) return total end
  local function get() return total end
  total = total * 2
  return add, get
end
local add, get = make(3)
print(add(1), add(2, "x", "y"), get())
"##;
    differential_on(VmImplementation::Quartz, source, &[false, true]);
    differential_on(VmImplementation::Opal, source, &[false, true]);
}

#[test]
fn luau_const_type_statements_and_interpolation_stay_virtualized() {
    let source = r##"
type Point = {x: number}
export type Id = number
local function f(n: number, ...): string
  const base = 10
  const function twice(v) return v * 2 end
  type Local = string
  local t = setmetatable({}, {__tostring = function() return "T" end})
  return `n={n} base={base} twice={twice(n)} pct=100% {t} \{x} {select("#", ...)}{nil}`
end
print(f(3, 1, 2))
"##;
    differential_on(VmImplementation::Quartz, source, &[false]);
    differential_on(VmImplementation::Opal, source, &[false]);
}
