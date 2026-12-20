//! Owned differential fixtures for behaviour every VM family must share with
//! standalone Luau. Each case was a measured divergence before its fix.
use luaris_ast::{parse, print, Transform};
use luaris_passes::bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation};
use std::{process::Command, sync::atomic::{AtomicU64, Ordering}};

const FAMILIES: [VmImplementation; 9] = [
    VmImplementation::Opal, VmImplementation::Onyx, VmImplementation::Quartz,
    VmImplementation::Mica, VmImplementation::Garnet, VmImplementation::Spinel,
    VmImplementation::Iolite, VmImplementation::Beryl, VmImplementation::Mixed,
];

fn run(source: &str) -> String {
    static ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!("luaris-vm-fidelity-{}-{}.luau", std::process::id(), ID.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, source).unwrap();
    let output = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".into())).arg(&path).output().expect("Luau required");
    let _ = std::fs::remove_file(path);
    assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn protect(source: &str, implementation: VmImplementation, seed: u64) -> String {
    let source = source.to_owned();
    // full_moon's recursive walks need more than a default test-thread stack.
    std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(move || {
        print(&BytecodeVm::with_config(seed, BytecodeVmConfig {
            implementation, instruction_integrity: true, anti_emulation: true, error_handling: false, ..Default::default()
        }).apply(parse(&source).unwrap()))
    }).unwrap().join().unwrap()
}

fn compare(source: &str) {
    let expected = run(source);
    for implementation in FAMILIES {
        for seed in [19, 31337] {
            assert_eq!(run(&protect(source, implementation, seed)), expected, "{implementation:?}, seed {seed}");
        }
    }
}

#[test]
fn customer_globals_never_capture_shared_runtime_helpers() {
    let template = "HELPER = 5
local function f(a) return a + 1 end
print(HELPER, f(1))
HELPER = HELPER + 1
print(HELPER, type(HELPER), f(2))
";
    for implementation in FAMILIES {
        for seed in [19, 31337] {
            // The runtime prologue binds `<codec>T` to `type` beside native-case customer code.
            let probe = protect(&template.replace("HELPER", "probe_global"), implementation, seed);
            let helper = probe.lines().find_map(|line| line.trim().strip_prefix("local ")?.strip_suffix("=type")).expect("shared type helper").to_owned();
            let source = template.replace("HELPER", &helper);
            assert_eq!(run(&protect(&source, implementation, seed)), run(&source), "{implementation:?}, seed {seed}, global {helper}");
        }
    }
}

#[test]
fn constructors_keep_luau_array_sizes_across_nil_holes() {
    compare(r##"
local function count(...) return select("#", ...) end
local function va(...) local t = {...} return #t, count(table.unpack(t)) end
local function lead(...) local t = {0, ...} return #t end
local function keyed(...) local t = {n = select("#", ...), ...} return #t, t.n end
local function forward(...) return table.unpack({...}) end
local function three() return 1, nil, 3 end
local function literal(a, b, c) local t = {a, b, c} return #t, count(table.unpack(t)) end
local function mixed() local t = {n = 1, 1, nil, 3} return #t end
local function calls() return #{three()}, #{three(), three()}, #{0, three()}, #{(three())}, #{three(), 4} end
local function grown(...) local t = {...} t[#t + 1] = "x" t.k = 1 return #t end
local function nested(...) local t = {{...}, {..., 1}, {1, ...}} return #t[1], #t[2], #t[3] end
print(va(1, nil, 3)) print(va(nil, nil, 3)) print(va(1, nil)) print(va(nil)) print(va()) print(va(nil, nil, nil, nil, 5))
print(lead(1, nil, 3), lead(nil, nil), lead(), keyed(1, nil, 3)) print(count(forward(nil, nil, 3)), count(forward(1, nil)), forward(1, nil, 3))
print(literal(1, nil, 3)) print(literal(nil, nil, 3)) print(literal(1, 2, nil)) print(literal(nil, nil, nil)) print(mixed(), calls())
print(grown(1, nil, 3), grown(nil, nil), nested(1, nil, 3)) print(nested(nil)) print(#{1, nil, 3}, #{nil, nil, 3}, #{three()})
local co = coroutine.wrap(function(...) local t = {...} coroutine.yield(#t) t = {coroutine.yield()} return #t end)
print(co(1, nil, 3)) co() print(co(nil, nil, 3))
"##);
}

#[test]
fn constructors_keep_luau_iteration_order() {
    compare(r##"
local function keys(t) local r = {} for k in pairs(t) do r[#r + 1] = tostring(k) end return table.concat(r, ",") end
local function seven() return {one = 1, two = 2, three = 3, four = 4, five = 5, six = 6, seven = 7} end
local function mixedKeys() return {[1.5] = 1, [-1] = 2, [0] = 3, ["1"] = 4, [true] = 5} end
local function config() return {Health = 100, MaxHealth = 100, WalkSpeed = 16, JumpPower = 50, Name = "Player", Team = "Red", Kills = 0, Deaths = 0, Level = 1, XP = 0, Coins = 0, Inventory = {}, Position = {0, 0, 0}} end
local function bracketed() return {["Walk Speed"] = 16, ["Jump Power"] = 50, ["Team"] = "Red", ["Kills"] = 0, ["Deaths"] = 0, ["Level"] = 1, ["XP"] = 0} end
local function computed(a, b) return {[a] = 1, [b] = 2, x = 3, [a .. b] = 4, y = 5, z = 6, w = 7} end
local function hybrid() local t = {1, 2, 3, a = 1, b = 2, 4, c = 3, 5} t.d = 4 t[6] = 6 return #t, keys(t) end
local function indexed() return {[1] = "a", [2] = "b", [3] = "c", name = "n"} end
local function sparse() return {[3] = "c", [1] = "a", [2] = "b", [5] = "e"} end
local function extended() local t = {a = 1, b = 2, c = 3} t.d = 4 t.e = 5 t.f = 6 t.g = 7 t.h = 8 t.i = 9 return t end
print(keys(seven())) print(keys(mixedKeys())) print(keys(config())) print(keys(bracketed())) print(keys(computed("p", "q")))
print(hybrid()) print(keys(indexed())) print(keys(sparse())) print(keys(extended())) print((next(seven())), (next(config())))
"##);
}

#[test]
fn tables_filled_after_an_empty_constructor_keep_luau_predicted_shapes() {
    compare(r##"
local function keys(t) local r = {} for k in pairs(t) do r[#r + 1] = tostring(k) end return table.concat(r, ",") end
local function assigned() local t = {} t.one = 1 t.two = 2 t.three = 3 t.four = 4 t.five = 5 t.six = 6 t.seven = 7 return t end
local Class = {} Class.__index = Class
function Class.new() local self = setmetatable({}, Class) self.a = 1 self.b = 2 self.c = 3 self.d = 4 self.e = 5 self.f = 6 self.g = 7 return self end
local function module() local M = {} function M.alpha() end function M.beta() end function M:gamma() end M.delta = 1 M.epsilon = 2 M.zeta = 3 M.eta = 4 return M end
local function sequence() local t = {} t[1] = "a" t[2] = "b" t[3] = "c" t[5] = "e" return #t, keys(t) end
local function looped() local t = {} for i = 1, 8 do t[i] = i end t[4] = nil t[8] = nil return #t end
local function conditional(flag) local t = {} if flag then t.x = 1 t.y = 2 else t.z = 3 end t.w = 4 t.v = 5 t.u = 6 return keys(t) end
local function shadowed() local t = {} t.a = 1 do local t = {} t.b = 2 t.c = 3 t.d = 4 t.e = 5 t.f = 6 t.g = 7 t.h = 8 end t.i = 9 t.j = 10 t.k = 11 t.l = 12 return keys(t) end
local function closure() local t = {} local function fill() t.p = 1 t.q = 2 t.r = 3 t.s = 4 t.u = 5 end fill() t.v = 6 t.w = 7 return keys(t) end
local function holes() local t = {} t[1] = 1 t[2] = nil t[3] = 3 return #t end
local function reassigned() local t = {} t.a = 1 t = {} t.b = 2 t.c = 3 t.d = 4 t.e = 5 t.f = 6 return keys(t) end
local function compound() local t = {} t.n = 0 t.n += 1 t.m = 2 t.k = 3 t.j = 4 t.i = 5 return keys(t) end
local function nested() local t = {} t.inner = {} t.inner.x = 1 t.a = 1 t.b = 2 t.c = 3 t.d = 4 return keys(t), keys(t.inner) end
print(keys(assigned())) print(keys(Class.new())) print(keys(module())) print(sequence()) print(looped())
print(conditional(true)) print(conditional(false)) print(shadowed()) print(closure()) print(holes()) print(reassigned()) print(compound()) print(nested())
local arr = {} for i = 1, 16 do arr[i] = i end arr[16] = nil arr[9] = nil print(#arr)
"##);
}

#[test]
fn floor_division_honors_idiv_metamethods() {
    compare(r##"
local V = {} V.__index = V
local function vec(x) return setmetatable({x = x}, V) end
V.__idiv = function(a, b) return vec((type(a) == "number" and a or a.x) // (type(b) == "number" and b or b.x)) end
V.__div = function() error("__div must not run for //", 0) end
local function quotient(a, b) return a // b end
local function constant(a) return a // 2 end
local function compound(a, b) a //= b return a end
local function stored(a, b) local q = a // b return q end
print(quotient(vec(9), 2).x, quotient(9, vec(2)).x, quotient(vec(9), vec(4)).x, constant(vec(7)).x, compound(vec(9), 4).x, stored(vec(8), 3).x)
print(quotient(7, 2), quotient(-7, 2), quotient(7.5, 2), quotient(1, 0), quotient(-1, 0), quotient("9", 2), constant(9), compound(17, 5), stored(2 ^ 53, 3))
print((tostring(select(2, pcall(quotient, 1, {}))):gsub("^.-:%d+: ", "")))
"##);
}

#[test]
fn invalid_numeric_for_bounds_raise_catchable_luau_errors() {
    compare(r##"
local function run(first, limit, step)
    local out = {}
    local ok, err = pcall(function() for i = first, limit, step do out[#out + 1] = i if #out >= 4 then break end end end)
    return ok, table.concat(out, ","), ok and "" or (tostring(err):gsub("^.-:%d+: ", ""))
end
print(run("a", 2, 1)) print(run(1, "b", 1)) print(run(1, 2, "c")) print(run({}, 4, 1)) print(run(1, nil, 1)) print(run(nil, 1, 1))
print(run("2", "5", "1")) print(run(1, 3, 1)) print(run(1, 3, 0)) print(run(3, 1, 0)) print(run(1, 3, 0 / 0))
print("after")
"##);
}
