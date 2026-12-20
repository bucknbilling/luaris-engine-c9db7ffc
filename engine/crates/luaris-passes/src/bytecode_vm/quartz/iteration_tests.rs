//! Generic `for` runs the real native loop and re-enters the bytecode body, so
//! iterator protocols, metatables, threads and yields stay exactly native.
use super::tests::run_lua51;
use super::*;
use crate::bytecode_vm::tests::{opcode_test_compiler, run_luau, transform};

fn quartz(lua51: bool, seed: u64) -> BytecodeVmConfig {
    BytecodeVmConfig {
        implementation: VmImplementation::Quartz,
        lua51,
        intense_structure: seed == 991,
        instruction_integrity: true,
        ..Default::default()
    }
}

fn differential(source: &str, dialects: &[bool]) {
    differential_on(VmImplementation::Quartz, source, dialects);
}

fn differential_on(implementation: VmImplementation, source: &str, dialects: &[bool]) {
    for &lua51 in dialects {
        let run = if lua51 { run_lua51 } else { run_luau };
        let expected = run(source);
        for seed in [991, 334462, 4242] {
            let config = BytecodeVmConfig { implementation, ..quartz(lua51, seed) };
            let output = transform(source, BytecodeVm::with_config(seed, config));
            if implementation == VmImplementation::Quartz { assert!(output.contains("QUARTZ_CONTINUATION_BANK")); }
            assert!(!output.contains("LUARIS_VM_CASE"), "native fallback remains, seed={seed} lua51={lua51}");
            assert_eq!(run(&output), expected, "seed={seed} lua51={lua51}\n{output}");
        }
    }
}

const PORTABLE: &str = r#"
local function sorted_pairs(t)
  local keys, out = {}, {}
  for k in pairs(t) do keys[#keys + 1] = k end
  table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
  for _, k in ipairs(keys) do out[#out + 1] = tostring(k) .. "=" .. tostring(t[k]) end
  return table.concat(out, ",")
end
local function step(limit, i)
  i = i + 1
  if i <= limit then return i, i * i, -i end
end
local function scan(t, stop)
  local total, last = 0, nil
  for index, value in ipairs(t) do
    if value == stop then break end
    total = total + value
    last = index
  end
  return total, last
end
local function find(rows, wanted)
  for r, row in ipairs(rows) do
    for c, cell in ipairs(row) do
      if cell == wanted then return r, c end
      if cell < 0 then break end
    end
  end
  return nil, "missing"
end
local function triple()
  local a, b, c = 0, 0, 0
  for i, sq, neg in step, 4, 0 do a = a + i b = b + sq c = c + neg end
  for i in step, 0, 0 do a = a + 1000 end
  return a, b, c
end
local function explicit_next(t)
  local n = 0
  for k, v in next, t do n = n + v end
  for k, v in next, t, nil do n = n + v end
  return n
end
local function control_copy(t)
  local seen = {}
  for k, v in ipairs(t) do k = k * 10 v = nil seen[#seen + 1] = k end
  return table.concat(seen, " ")
end
local function failing()
  local function bad(_, i) if i == 2 then error("iterator failed", 0) end return (i or 0) + 1 end
  local count = 0
  local ok, message = pcall(function() for i in bad, nil, 0 do count = count + i end end)
  return ok, message, count
end
local function body_error()
  local ok, message = pcall(function()
    for i, v in ipairs({ 1, 2, 3 }) do if v == 2 then error({ code = i }) end end
  end)
  return ok, type(message) == "table" and message.code
end
local function yielding()
  local co = coroutine.wrap(function(t)
    local total = 0
    for i, v in ipairs(t) do total = total + coroutine.yield(v) end
    return "done", total
  end)
  local trace = { co({ 5, 6, 7 }) }
  trace[#trace + 1] = co(100)
  trace[#trace + 1] = co(200)
  local a, b = co(300)
  trace[#trace + 1] = a trace[#trace + 1] = b
  return table.concat(trace, ",")
end
local function yield_in_iterator()
  local function slow(limit, i)
    i = i + 1
    if i <= limit then coroutine.yield("tick" .. i) return i end
  end
  local co = coroutine.wrap(function()
    local sum = 0
    for i in slow, 3, 0 do sum = sum + i end
    return "sum" .. sum
  end)
  return table.concat({ co(), co(), co(), co() }, ",")
end
local function callable_iterator()
  local calls = 0
  local iterator = setmetatable({}, { __call = function(self, state, i)
    calls = calls + 1
    i = i + 1
    if i <= state then return i end
  end })
  local sum = 0
  for i in iterator, 3, 0 do sum = sum + i end
  return sum, calls
end
local function outer_return(t)
  for _, v in ipairs(t) do
    for _, w in ipairs(t) do
      if v * w == 6 then return v, w, "early" end
    end
  end
  return "none"
end
local function nested_counts()
  local out = {}
  for i, row in ipairs({ { 1, 2 }, {}, { 3 } }) do
    local n = 0
    for _ in ipairs(row) do n = n + 1 end
    for _ in pairs(row) do n = n + 10 end
    out[#out + 1] = i .. ":" .. n
  end
  return table.concat(out, " ")
end
print(sorted_pairs({ a = 1, b = 2, [3] = "c", [true] = false }))
print(scan({ 1, 2, 3, 4 }, 3))
print(scan({ 1, 2 }, 9))
print(find({ { 1, 2 }, { 3, -1, 4 }, { 5, 6 } }, 6))
print(find({ { 1, -1, 6 } }, 6))
print(triple())
print(explicit_next({ 1, 2, 3 }))
print(control_copy({ 4, 5, 6 }))
print(failing())
print(body_error())
print(yielding())
print(yield_in_iterator())
print(callable_iterator())
print(outer_return({ 1, 2, 3 }))
print(outer_return({ 5 }))
print(nested_counts())
"#;

const LUAU_ONLY: &str = r#"
local function generalized(t)
  local n = 0
  for k, v in t do n = n + v end
  return n
end
local function skip_odd(t)
  local out = {}
  for _, v in ipairs(t) do
    if v % 2 == 1 then continue end
    out[#out + 1] = v
  end
  return table.concat(out, ",")
end
local function locked_iter()
  local t = setmetatable({}, { __metatable = false, __iter = function() return next, { 7, 8, 9 }, nil end })
  local s = 0
  for k, v in t do
    if k == 2 then continue end
    s += v
    if k == 3 then break end
  end
  return s
end
local function thread_iter()
  local thread = coroutine.running()
  local s = 0
  local t = setmetatable({}, { __iter = function()
    assert(coroutine.running() == thread)
    return function(_, k)
      assert(coroutine.running() == thread)
      k = (k or 0) + 1
      if k <= 3 then return k, k * 2 end
    end
  end })
  for k, v in t do s += v end
  return s
end
local function userdata_error()
  local ok, message = pcall(function() for _ in newproxy(false) do end end)
  return ok, string.find(message, "iterate over", 1, true) ~= nil
end
print(generalized({ 1, 2, 3, x = 4 }))
print(skip_odd({ 1, 2, 3, 4, 6 }))
print(locked_iter())
print(thread_iter())
print(userdata_error())
"#;

#[test]
fn generic_for_compiles_to_quartz_bytecode_without_native_fallback() {
    for source in [
        "local total=0 for k,v in pairs(t) do total=total+v end return total",
        "for i,v in ipairs(t) do if v==x then return i end end return nil",
        "for k in next,t do n=n+1 end",
        "for a,b,c in f,s,0 do if a then break end end",
        "for _,row in ipairs(rows) do for _,cell in ipairs(row) do sum=sum+cell end end",
        "for _,v in t do if v then continue end end",
    ] {
        let mut compiler = opcode_test_compiler(73, &quartz(false, 73));
        compiler.has_vararg = true;
        assert!(compiler.block(parse(source).unwrap().nodes()).is_some(), "must compile: {source}");
        assert!(!compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(HOSTCASE))));
        assert!(compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(ITERATE))));
    }
}

#[test]
fn generic_for_matches_native_iteration_in_both_dialects() {
    differential(PORTABLE, &[false, true]);
}

#[test]
fn generic_for_keeps_luau_generalized_iteration_locked_iter_and_thread_identity() {
    differential(LUAU_ONLY, &[false]);
}

#[test]
fn opal_generic_for_matches_native_iteration_in_both_dialects() {
    differential_on(VmImplementation::Opal, PORTABLE, &[false, true]);
}

#[test]
fn opal_generic_for_keeps_luau_generalized_iteration_locked_iter_and_thread_identity() {
    differential_on(VmImplementation::Opal, LUAU_ONLY, &[false]);
}

#[test]
fn opal_generic_for_forwards_enclosing_varargs_to_the_body() {
    differential_on(VmImplementation::Opal, r##"
local function relay(sink, ...)
  local out = {}
  for i, v in ipairs({ 10, 20 }) do
    out[#out + 1] = sink(i, v, ...)
    if select("#", ...) > 2 and v == 20 then return out[1], out[2], ... end
  end
  return table.concat(out, ","), select("#", ...)
end
local function join(...) return select("#", ...) .. tostring((select(3, ...))) end
print(relay(join, "a", nil and 1, "c"))
print(relay(join, "x"))
print(relay(join))
"##, &[false, true]);
}
