use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

const PROTOCOL_VERSION: u32 = 2;

fn goto_features(lua:&str,lua51:bool) {
    let source=r#"
        local total=0 local cells={}
        ::next::
        local value=total total=total+1 cells[total]=function() return value end
        if total<3 then goto next end
        assert(cells[1]()==0 and cells[2]()==1 and cells[3]()==2)
        local function sum(x,...)
            LUARIS_ATTRIBUTES(INLINE())
            local n=0
            ::again:: n=n+x x=x-1 if x>0 then goto again end
            goto result ::result:: return n,...
        end
        local a,b,c,d=sum(3,nil,9,nil) assert(a==6 and b==nil and c==9 and d==nil)
        local function other(x)
            LUARIS_ATTRIBUTES(VM(ONYX))
            ::again:: x=x-1 if x>1 then goto again end return x
        end
        local function native(x)
            LUARIS_ATTRIBUTES(VM(NONE))
            for i=1,5 do if i==3 then goto done end x=x+i end
            ::done:: return x
        end
        assert(other(4)==1 and native(4)==7)
        local n=0 repeat n=n+1 local done=n==3 if not done then continue end until done
        assert(n==3)
        print('goto-ok')
    "#;
    for implementation in ["native","opal","onyx","mixed"] {
        let with_precheck = format!("local function startup() local n=0 ::step:: n=n+1 if n<7 then goto step end return n end\nLUARIS_PRECHECK(startup,7)\n{source}");
        let mut input=request(if implementation == "native" {source} else {&with_precheck});
        input["config"]["target"]=json!(if lua51 {"Lua51"} else {"LuaU"});
        input["build"]["outputMode"]=json!("core");
        if implementation!="native" {input["config"]["steps"]=json!([{"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);}
        let built=invoke(&input);
        assert!(built.status.success(),"{implementation}: {}",String::from_utf8_lossy(&built.stdout));
        let value=response(&built);
        let path=std::env::temp_dir().join(format!("luaris-goto-integration-{lua51}-{implementation}-{}.lua",std::process::id()));
        std::fs::write(&path,value["output"].as_str().unwrap()).unwrap();
        let run=Command::new(lua).arg(&path).output().unwrap();
        assert!(run.status.success(),"{implementation}: {} ({})",String::from_utf8_lossy(&run.stderr),path.display());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(),"goto-ok");
        std::fs::remove_file(path).unwrap();
    }
    let output=invoke(&request("goto inside local x=1 ::inside:: return x"));
    assert_eq!(response(&output)["error"]["code"],"invalid_goto");
}
#[test]
fn goto_features_execute_in_luau() {goto_features("luau.exe",false);}
#[test]
#[ignore="requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn goto_features_execute_in_real_lua51() {
    let lua=std::env::var("LUARIS_LUA51").unwrap();
    let version=Command::new(&lua).args(["-e","print(_VERSION)"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&version.stdout).trim(),"Lua 5.1");
    goto_features(&lua,true);
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn expanded_features_execute_in_real_lua51() {
    let lua = std::env::var("LUARIS_LUA51").expect("set LUARIS_LUA51; Lua 5.4 is not a substitute");
    let version = Command::new(&lua)
        .args(["-e", "print(_VERSION)"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&version.stdout).trim(), "Lua 5.1");
    expanded_features(&lua, true);
    native_allocation_budget(&lua, true);
}

#[test]
fn expanded_features_execute_in_luau() {
    expanded_features("luau.exe", false);
}

fn expanded_features(lua: &str, lua51: bool) {
    let source = r#"
        local a=LUARIS_STACKALLOC(4,0)
        a[0],a[0]=8,9
        assert(a[0]==8)
        local alias=a
        local function read(i) return alias[i] end
        assert(read(0)==8)
        local log=''
        local function literal(value) LUARIS_ATTRIBUTES(INLINE()) return value,nil,5 end
        local aa,bb,cc=literal 'text' assert(aa=='text' and bb==nil and cc==5)
        aa,bb,cc=literal {answer=42} assert(aa.answer==42 and bb==nil and cc==5)
        aa,bb,cc=((literal))('parentheses') assert(aa=='parentheses' and bb==nil and cc==5)
        assert(select('#',((literal))('many'))==3)
        assert(select('#',(((literal))('one')))==1)
        local alias=literal local chained=(alias)
        aa,bb,cc=chained('alias') assert(aa=='alias' and bb==nil and cc==5)
        aa,bb,cc=(function(...) LUARIS_ATTRIBUTES(INLINE()) return ... end)(7,nil,9)
        assert(aa==7 and bb==nil and cc==9)
        local function parent(x) LUARIS_ATTRIBUTES(INLINE()) return literal(x) end
        aa,bb,cc=parent('nested') assert(aa=='nested' and bb==nil and cc==5)
        local function f(x) LUARIS_ATTRIBUTES(INLINE(),VM(ONYX),PRESET(FAST),ERROR_HANDLING(false),OPTIMIZE(3),STATIC_ENVIRONMENT,NO_UPVALUES,TRANSFORM(CONTROL_FLOW,EXTRACT)) log=log..x return 7,nil,9 end
        local t=setmetatable({},{__index=function(_,k) log=log..'lookup' return function(self,x) return x end end})
        local x=t:m(f('arg'))
        assert(x==7 and log=='lookuparg',log)
        log=''
        local function arg() log=log..'arg' return 8 end
        x=t:m(arg())
        assert(x==8 and log=='lookuparg',log)
        local rebound
        rebound=setmetatable({},{__index=function(object)
            rebound={}
            return function(self) return self==object end
        end})
        assert(rebound:m())
        assert(LUARIS_ENCSTR('secret',-17,-17)=='secret')
        assert(LUARIS_ENCNUM(-1234.5,{[42]=42,[7]=7})==-1234.5)
        local goto=7
        assert(LUARIS_REWRITE((goto & 3) | (1 << 4))==19)
        assert(LUARIS_REWRITE(~goto)==4294967288)
        assert(LUARIS_REWRITE((-1 >> 1) ~ 2147483647)==0)
        local i=1 local target={} target[i],target[i]=10,11 assert(target[1]==10)
        local functions={}
        for index,value in ipairs({3,4,5}) do functions[index]=function() return index,value end end
        for index,fn in ipairs(functions) do local a,b=fn() assert(a==index and b==index+2) end
        local keyCalls=0
        local function encryptionKey() keyCalls=keyCalls+1 return 19 end
        local function secret(v) LUARIS_ATTRIBUTES(ENCRYPT(19,encryptionKey()),VM(ONYX),PRESET(FAST),ERROR_HANDLING(false),OPTIMIZE(3)) return v+3,nil,7 end
        assert(keyCalls==1)
        local captured=10
        local receiver={count=0}
        function receiver:run(delta,string,getfenv)
            LUARIS_ATTRIBUTES(VM(NONE),TRANSFORM(EXTRACT,REWRITE_NAMECALLS,CONTROL_FLOW))
            captured=captured+delta
            self.count=self.count+1
            local function secure(x) LUARIS_ATTRIBUTES(VM(ONYX)) return x+captured+self.count end
            local function balanced(x) LUARIS_ATTRIBUTES(VM(OPAL)) return x+delta end
            local total=0
            for i=1,2 do LUARIS_ATTRIBUTES(UNROLL()) total=total+i end
            return secure(2),balanced(3),'native',type(string),type(getfenv),total
        end
        local a,b,c,d,e,f=receiver:run(5,nil,nil)
        assert(a==18 and b==8 and c=='native' and d=='nil' and e=='nil' and f==3)
        a,b=receiver:run(2,nil,nil) assert(a==21 and b==5 and captured==17)
        local math,string,table,tonumber,load,loadstring=nil,nil,nil,nil,nil,nil
        local a,b,c=secret(2) assert(a==5 and b==nil and c==7)
        print('expanded-ok')
    "#;
    let source = if lua51 {
        source.to_owned()
    } else {
        source
            .replace("a[0]==8", "a[0]==9")
            .replace("read(0)==8", "read(0)==9")
            .replace("log=='lookuparg'", "log=='arglookup'")
            .replace("target[1]==10", "target[1]==11")
            + "\nlocal function identity<T>(value:T):T return value end assert(LUARIS_REWRITE(identity<<number>>(7) & 3)==3)\n"
    };
    for implementation in ["native", "opal", "onyx"] {
        for method_proxy in [false, true] {
            let mut input = request(&source);
            input["config"]["target"] = json!(if lua51 { "Lua51" } else { "LuaU" });
            input["build"]["outputMode"] = json!("core");
            let mut steps = Vec::new();
            if method_proxy {
                steps.push(json!({"name":"method_proxy","settings":{}}));
            }
            if implementation != "native" {
                steps.push(json!({"name":"bytecode_vm","settings":{
                "implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,
                "dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""
            }}));
            }
            input["config"]["steps"] = json!(steps);
            let output = invoke(&input);
            assert!(
                output.status.success(),
                "{implementation}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let result = response(&output);
            let path = std::env::temp_dir().join(format!(
                "luaris-expanded-{lua51}-{method_proxy}-{implementation}-{}.lua",
                std::process::id()
            ));
            std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
            let executed = Command::new(&lua).arg(&path).output().unwrap();
            if executed.status.success() {
                let _ = std::fs::remove_file(&path);
            }
            assert!(
                executed.status.success(),
                "{implementation}: {} (artifact {})",
                String::from_utf8_lossy(&executed.stderr),
                path.display()
            );
            assert_eq!(
                String::from_utf8_lossy(&executed.stdout).trim(),
                "expanded-ok"
            );
        }
    }
    let mut large = request("local a=LUARIS_STACKALLOC(128) for i=1,128 do a[i]=i*2 end local function ends() return a[1],a[128] end local x,y=ends() assert(x==2 and y==256) a:clear(2,127) local t=a:pack() assert(t.n==128 and t[2]==nil and t[128]==256) assert(select('#',a:unpack())==128) print('large-stack-ok')");
    large["config"]["target"] = json!(if lua51 { "Lua51" } else { "LuaU" });
    large["build"]["outputMode"] = json!("core");
    let built = invoke(&large);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stdout)
    );
    let result = response(&built);
    let path = std::env::temp_dir().join(format!(
        "luaris-stack128-{lua51}-{}.lua",
        std::process::id()
    ));
    std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
    let executed = Command::new(lua).arg(&path).output().unwrap();
    if executed.status.success() {
        let _ = std::fs::remove_file(&path);
    }
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&executed.stdout).trim(),
        "large-stack-ok"
    );
}

#[test]
fn source_errors_preserve_original_lines_and_error_values() {
    source_errors("luau.exe", false);
    native_case_source_errors("luau.exe", false);
}

#[test]
fn roblox_modules_with_automatic_packing_disabled_run_without_loadstring() {
    let mut input = request(&format!("local value='{}' return #value", "abc".repeat(24000)));
    input["build"]["staticModule"] = json!(true);
    let result = response(&invoke(&input));
    assert_eq!(result["ok"], true, "{}", result["error"]);
    assert_eq!(result["metrics"]["payloadPackCount"], 0);
    let output = result["output"].as_str().unwrap();
    let path = std::env::temp_dir().join(format!("luaris-static-module-{}.luau", std::process::id()));
    let module = format!("local loadstring,load=nil,nil\nlocal function run(...)\n{output}\nend\nassert(run()==72000)");
    std::fs::write(&path, module).unwrap();
    let ran = Command::new("luau.exe").arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));

    input["build"]["vmCompression"] = json!(true);
    let compressed = response(&invoke(&input));
    assert_eq!(compressed["ok"], true, "{}", compressed["error"]);
    assert!(compressed["metrics"]["payloadPackCount"].as_u64().unwrap() > 0);
}

#[test]
fn oversized_post_optimizer_reports_the_skip_instead_of_completion() {
    let mut input = request(&format!("return [=[{}]=]", "x".repeat(2 * 1024 * 1024)));
    input["build"]["outputMode"] = json!("core");
    input["config"]["steps"] = json!([
        {"name":"peephole_optimize","settings":{"phase":"post","optimizationLevel":2}},
        {"name":"minify","settings":{}}
    ]);
    let result = response(&invoke(&input));
    assert_eq!(result["ok"], true, "{}", result["error"]);
    let metrics = &result["metrics"];
    assert_eq!(metrics["completedCorePasses"], json!(["minify"]));
    assert_eq!(metrics["skippedCorePasses"], json!(["post peephole optimization exceeded its 2 MiB input budget"]));
}

#[test]
fn output_controls_survive_the_native_pipeline_for_all_vm_families() {
    let source = r#"
local function run(value)
    LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
    return #value
end
assert(run({10, 20}) == 2)
local ok, reason = pcall(run, nil)
assert(not ok and not string.find(reason, 'Luaris source line ', 1, true))
print('output-controls-ok')
"#;
    for implementation in ["opal", "onyx", "quartz", "mica", "garnet", "spinel", "iolite", "beryl", "mixed"] {
        let mut input = request(source);
        input["build"]["disableLineInformation"] = json!(true);
        input["build"]["hardcodeGlobals"] = json!(true);
        input["build"]["vmCompression"] = json!(true);
        input["config"]["steps"] = json!([
            {"name":"bytecode_vm","settings":{"implementation":implementation,"intenseStructure":true,"errorHandling":false,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}
        ]);
        let built = invoke(&input);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        let result = response(&built);
        let metrics = &result["metrics"];
        assert_eq!(metrics["completedCorePasses"], json!(["bytecode_vm"]));
        let families = metrics["startupVmFamilies"].as_array().unwrap();
        if implementation == "mixed" {
            let mut names = families.iter().map(|name| name.as_str().unwrap()).collect::<Vec<_>>();
            names.sort_unstable();
            assert_eq!(names, ["beryl", "garnet", "iolite", "mica", "onyx", "opal", "quartz", "spinel"]);
        } else {
            assert!(families.iter().all(|name| name == implementation));
        }
        assert_eq!(metrics["loaderLayers"], 0);
        let path = std::env::temp_dir().join(format!("luaris-output-options-{}-{implementation}.luau", std::process::id()));
        std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
        let executed = Command::new("luau.exe").arg(&path).output().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(executed.status.success(), "{implementation}: {}", String::from_utf8_lossy(&executed.stderr));
        assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(), "output-controls-ok");
    }
}

fn gc_request(source: &str) -> Value {
    let mut input = request(source);
    input["config"]["target"] = json!("Lua51");
    input["build"]["gcFixes"] = json!(true);
    input["config"]["steps"] = json!([
        {"name":"omit_regions","settings":{}},
        {"name":"peephole_optimize","settings":{"phase":"pre"}},
        {"name":"bytecode_vm","settings":{"implementation":"mixed","decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}},
        {"name":"peephole_optimize","settings":{"phase":"post"}},
        {"name":"minify","settings":{}}
    ]);
    input
}

#[test]
fn gc_fixes_only_requires_native_restoration_for_actual_finalizers() {
    let source = "local function callback() return 7 end
        local fallback=NO_VM--[[!luaris:finalizer:0]](callback)
        local mt={__gc=function() end}
        return fallback(),mt";
    let parsed = invoke(&gc_request(source));
    assert!(parsed.status.success(), "{}", String::from_utf8_lossy(&parsed.stdout));
    let result = response(&parsed);
    let warnings = result["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w|w.as_str().unwrap().contains("1 finalizer")));
    assert!(warnings.iter().any(|w|w.as_str().unwrap().contains("exclusion could not be applied")));
    assert!(!result["output"].as_str().unwrap().contains("!luaris:finalizer:"));

    let nested = invoke(&gc_request("return {__gc=function() local nested=NO_VM(function()end);nested() end}"));
    assert_eq!(response(&nested)["error"]["code"], "unsupported_finalizer");
}

#[test]
#[ignore = "requires LUARIS_LUA54 pointing to a standard Lua 5.4 interpreter"]
fn output_controls_preserve_lua_finalizers_and_report_missing_debug_library() {
    let lua = std::env::var("LUARIS_LUA54").expect("set LUARIS_LUA54");
    let source = r#"
local seen = 0
local function make(value)
    return setmetatable({}, {__gc = function() seen = seen + value end})
end
local target = make(42)
target = nil
collectgarbage('collect')
assert(seen == 42)
print('finalizer-ok')
"#;
    let mut input = gc_request(source);
    input["build"]["useDebugLibrary"] = json!(true);
    let built = invoke(&input);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stdout));
    let result = response(&built);
    assert!(result["warnings"].as_array().unwrap().iter().any(|warning| warning.as_str().unwrap().contains("1 finalizer")));
    let path = std::env::temp_dir().join(format!("luaris-debug-gc-options-{}.lua", std::process::id()));
    std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
    let clean = Command::new(&lua).arg(&path).output().unwrap();
    let missing = Command::new(&lua).args(["-e", "debug=nil"]).arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));
    assert_eq!(String::from_utf8_lossy(&clean.stdout).trim(), "finalizer-ok");
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("LUARIS_DEBUG_LIBRARY_UNAVAILABLE"));
    assert!(missing.stdout.is_empty());
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn source_errors_execute_in_real_lua51() {
    let lua = std::env::var("LUARIS_LUA51").expect("set LUARIS_LUA51");
    let version = Command::new(&lua).args(["-e", "print(_VERSION)"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&version.stdout).trim(), "Lua 5.1");
    source_errors(&lua, true);
    dialect_source_errors(&lua, true);
    native_case_source_errors(&lua, true);
}

fn native_case_source_errors(lua: &str, lua51: bool) {
    let fixture = r#"LUARIS_ATTRIBUTES(ERROR_HANDLING(false))
local function native(value,mode,...)
 LUARIS_ATTRIBUTES(VM(OPAL),ERROR_HANDLING(true))
 local total=0
 for _,n in ipairs({1,2}) do
  local capture=function() return n end
  total=total+capture()
  if mode==1 then
   total=total+#value -- FAIL_BODY
  end
 end
 if mode==2 then
  repeat
   total=total-1
  until value.test -- FAIL_REPEAT
 end
 if mode==3 then
  while value.test do -- FAIL_WHILE
   total=total+1
  end
 end
 if mode==4 then error(value,0) end
 if mode==5 then
  assert(coroutine.running()==value)
  coroutine.yield(7,nil,9)
 end
 return total,nil,false,...
end
local function hidden(value)
 LUARIS_ATTRIBUTES(VM(OPAL),ERROR_HANDLING(false))
 for _,n in ipairs({1}) do return #value+n end
end
for i,line in ipairs({LINE_BODY,LINE_REPEAT,LINE_WHILE}) do
 local ok,message=pcall(native,nil,i)
 assert(not ok and string.find(message,'Luaris source line '..line..':',1,true),tostring(message))
 local _,count=string.gsub(message,'Luaris source line ','') assert(count==1)
end
local object={} local ok,reason=pcall(native,object,4) assert(not ok and reason==object)
ok,reason=pcall(hidden,nil) assert(not ok and not string.find(reason,'Luaris source line ',1,true),tostring(reason))
local a,b,c,d,e=native({},0,8,nil) assert(a==3 and b==nil and c==false and d==8 and e==nil)
assert(select('#',native({},0,8,nil))==5)
YIELD_CASE
print('native-errors-ok')
"#;
    let line = |marker: &str| (fixture.lines().position(|line| line.contains(marker)).unwrap()+1).to_string();
    let source = fixture.replace("LINE_BODY", &line("-- FAIL_BODY")).replace("LINE_REPEAT", &line("-- FAIL_REPEAT")).replace("LINE_WHILE", &line("-- FAIL_WHILE")).replace("YIELD_CASE", if lua51 { "" } else { "local co=coroutine.create(native) local ok,a,b,c=coroutine.resume(co,co,5) assert(ok and a==7 and b==nil and c==9,tostring(a)) ok,a,b,c=coroutine.resume(co) assert(ok and a==3 and b==nil and c==false,tostring(a))" });
    for implementation in ["opal", "onyx", "mixed"] {
        for native_vm in ["OPAL", "NONE"] {
        let source = source.replace("VM(OPAL)", &format!("VM({native_vm})"));
        let mut input=request(&source);
        input["config"]["target"]=json!(if lua51 { "Lua51" } else { "LuaU" });
        input["build"]["outputMode"]=json!("core");
        input["build"]["sourceOptimization"]=json!("standard");
        input["config"]["steps"]=json!([
            {"name":"rename","settings":{"nameGenerator":"MangledShuffled"}},
            {"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}},
            {"name":"minify","settings":{}}
        ]);
        let built=invoke(&input);
        assert!(built.status.success(),"native {implementation}: {}",String::from_utf8_lossy(&built.stdout));
        let result=response(&built);
        let output=result["output"].as_str().unwrap();
        assert!(!output.contains("luaris:origin:"));
        let path=std::env::temp_dir().join(format!("luaris-native-errors-{implementation}-{native_vm}-{lua51}-{}.lua",std::process::id()));
        std::fs::write(&path,output).unwrap();
        let executed=Command::new(lua).arg(&path).output().unwrap();
        assert!(executed.status.success(),"native {implementation}: {} (artifact {})",String::from_utf8_lossy(&executed.stderr),path.display());
        let _=std::fs::remove_file(path);
        assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(),"native-errors-ok");
        }
        let mut input=request("LUARIS_ATTRIBUTES(VM(NONE),ERROR_HANDLING(true))\nlocal value=nil\nreturn #value");
        input["config"]["target"]=json!(if lua51 {"Lua51"} else {"LuaU"});
        input["build"]["outputMode"]=json!("core");
        input["config"]["steps"]=json!([{"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);
        let built=invoke(&input);
        assert!(built.status.success(),"{}",String::from_utf8_lossy(&built.stdout));
        let result=response(&built);
        let path=std::env::temp_dir().join(format!("luaris-native-root-errors-{implementation}-{lua51}-{}.lua",std::process::id()));
        std::fs::write(&path,format!("local function root(...)\n{}\nend local ok,reason=pcall(root) assert(not ok and string.find(reason,'Luaris source line 3:',1,true),tostring(reason)) print('native-root-errors-ok')",result["output"].as_str().unwrap())).unwrap();
        let executed=Command::new(lua).arg(&path).output().unwrap();
        assert!(executed.status.success(),"{} ({})",String::from_utf8_lossy(&executed.stderr),path.display());
        std::fs::remove_file(path).unwrap();
        assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(),"native-root-errors-ok");
    }
}

#[test]
fn normalized_dialects_preserve_original_locations_and_utf8() {
    dialect_source_errors("luau.exe", false);
}

#[test]
fn long_string_newlines_match_the_selected_runtime() {
    let source = "local a=[=[\rπ\r\nb\n\rc\r]=]\nprint(#a,string.byte(a,1,#a))";
    let mut targets = vec![("LuaU", "luau.exe".to_owned())];
    if let Ok(lua) = std::env::var("LUARIS_LUA51") {
        targets.push(("Lua51", lua));
    }
    for (target, lua) in targets {
        let mut input = request(source);
        input["config"]["target"] = json!(target);
        input["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{
            "implementation":"opal","decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,
            "dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""
        }}]);
        input["build"]["outputMode"] = json!("core");
        input["build"]["sourceOptimization"] = json!("standard");
        let built = invoke(&input);
        assert!(built.status.success(), "{target}: {}", String::from_utf8_lossy(&built.stdout));
        let result = response(&built);
        let path = std::env::temp_dir().join(format!("luaris-long-newlines-{target}-{}.lua", std::process::id()));
        let execute = |source: &str| {
            std::fs::write(&path, source).unwrap();
            Command::new(&lua).arg(&path).output().unwrap()
        };
        let baseline = execute(source);
        let protected = execute(result["output"].as_str().unwrap());
        let _ = std::fs::remove_file(path);
        assert!(baseline.status.success(), "{target}: {}", String::from_utf8_lossy(&baseline.stderr));
        assert!(protected.status.success(), "{target}: {}", String::from_utf8_lossy(&protected.stderr));
        assert_eq!(protected.stdout, baseline.stdout, "{target}");
    }
}

fn dialect_source_errors(lua: &str, lua51: bool) {
    let glua = r#"/* ]=] ]] café
🧩 */
local text = 'こんにちは🔥'
assert(text == 'こんにちは🔥')
assert(!false && (1 != 2) || false)
local function broken(value)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 return value.missing
end
local ok,message=pcall(broken,nil)
assert(not ok and string.find(message,'Luaris source line ERROR_LINE:',1,true),tostring(message))
print('dialect-ok')
"#;
    let cfx = r#"local text='こんにちは🔥'
assert(text=='こんにちは🔥')
local absent=false
local missing
local receiver={["]"]={result={value=19}}}
assert(absent?.result.value==false and missing?.result.value==nil)
assert(receiver["]"]?.result.value==19)
local function guarded(target,...)
 return target?[...]
end
assert(guarded({a=23},"a")==23)
local thunk={call=function(...) return 11,nil,22 end}
assert(select('#',thunk?.call("argument"))==1)
assert((missing?.call(error("arguments must be lazy")))==nil)
local calls=0
local function next_value()
 calls=calls+1
 return 6,7
end
local function set(target,...)
 local other=0
 target?.slot?[...], other = next_value() -- preserve following statements
 return other
end
local write_target={slot={}}
assert(set(false,'key')==0 and set({slot=nil},'key')==0 and calls==0)
assert(set(write_target,'key')==7 and write_target.slot.key==6 and calls==1)
local second={}
write_target?.slot.key, second[(missing?.result or 'otherwise')] = next_value()
assert(write_target.slot.key==6 and second.otherwise==7 and calls==2)
local function before() calls=calls+1 end
before()
missing?()
assert(calls==3)
local arithmetic=0
local function key()
 arithmetic=arithmetic+1
 return 'key'
end
local function amount()
 arithmetic=arithmetic+10
 return 3
end
missing?[key()] += amount()
assert(arithmetic==0)
write_target?.slot?[key()] += amount()
assert(arithmetic==11 and write_target.slot.key==9)
local selected={}
local function from()
 arithmetic=arithmetic+100
 return {key=31,[2]=33}
end
missing?.key in from()
assert(arithmetic==11)
write_target?.slot.key, selected[2] in from()
assert(arithmetic==111 and write_target.slot.key==31 and selected[2]==33)
local key in from()
assert(key==31 and arithmetic==211)
local sum=0
for name,value in pairs({only=3}) do sum=sum+value end
assert(sum==3)
local function hash_value(value) return value end
local hash_receiver={method=function(self,value) return value end}
local hash_probe=-430658624
assert(hash_value?`some-name`==hash_probe and hash_receiver?:method`some-name`==hash_probe)
assert(`some-name`^2==hash_probe^2)
local function mapped()
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 local hash=`first
second`
 local spot in
 {spot=LUARIS_LINE}
 assert(spot==UNPACK_LINE)
 return ({[KEY_LINE]=true})?[
 LUARIS_LINE
 ]
end
assert(mapped())
local function broken(value)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 return value.missing
end
local ok,message=pcall(broken,nil)
assert(not ok and string.find(message,'Luaris source line ERROR_LINE:',1,true),tostring(message))
print('dialect-ok')
"#;
    for (dialect, fixture) in [("glua", glua), ("cfx", cfx)] {
        let line = |text: &str| fixture.lines().position(|line| line.trim() == text).unwrap() + 1;
        let mut source = fixture.replace("ERROR_LINE", &line("return value.missing").to_string());
        if dialect == "cfx" {
            source = format!("\u{feff}{}", source.replace("UNPACK_LINE", &line("{spot=LUARIS_LINE}").to_string())
                .replace("KEY_LINE", &line("LUARIS_LINE").to_string()));
        }
        for implementation in ["opal", "onyx", "mixed"] {
            let mut input = request(&source);
            input["config"]["target"] = json!(if lua51 { "Lua51" } else { "LuaU" });
            input["build"]["outputMode"] = json!("core");
            input["build"]["sourceOptimization"] = json!("standard");
            input["build"]["dialect"] = json!(dialect);
            input["config"]["steps"] = json!([
                {"name":"rename","settings":{"nameGenerator":"MangledShuffled"}},
                {"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}},
                {"name":"minify","settings":{}}
            ]);
            let built = invoke(&input);
            assert!(built.status.success(), "{dialect}/{implementation}: {}", String::from_utf8_lossy(&built.stdout));
            let result = response(&built);
            assert!(!result["warnings"].to_string().contains("locations are unavailable"));
            let output = result["output"].as_str().unwrap();
            assert!(!output.contains("luaris:origin:"));
            let path = std::env::temp_dir().join(format!("luaris-dialect-{dialect}-{lua51}-{implementation}-{}.lua", std::process::id()));
            std::fs::write(&path, output).unwrap();
            let mut command = Command::new(lua);
            if dialect == "cfx" && lua51 {
                command.args(["-e", "local function alloc(n,hash) assert(hash==0);return {} end;table.new=alloc;table.create=alloc"]);
            }
            let executed = command.arg(&path).output().unwrap();
            assert!(executed.status.success(), "{dialect}/{implementation}: {} (artifact {})", String::from_utf8_lossy(&executed.stderr), path.display());
            let _ = std::fs::remove_file(path);
            assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(), "dialect-ok");
        }
    }
}

fn source_errors(lua: &str, lua51: bool) {
    let source = r#"LUARIS_ATTRIBUTES(ERROR_HANDLING(false))

-- Extra layout must not affect source locations after optimization.
local function visible(x)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 return x.missing
end
local function hidden(x)
 return x.missing
end
local function literal_error(value)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 error(value,0)
end
local function results() LUARIS_ATTRIBUTES(ERROR_HANDLING(true)) return 1,nil,false,4 end
local ok,message=pcall(visible,nil)
assert(not ok and string.find(message,'Luaris source line 6:',1,true),tostring(message))
ok,message=pcall(hidden,nil)
assert(not ok and not string.find(message,'Luaris source line ',1,true),tostring(message))
local object={} ok,message=pcall(literal_error,object) assert(not ok and message==object)
local a,b,c,d=results() assert(a==1 and b==nil and c==false and d==4)
local ok2,message2=pcall(visible,nil)
assert(not ok2 and string.find(message2,'Luaris source line 6:',1,true),tostring(message2))
local function outer(x) LUARIS_ATTRIBUTES(ERROR_HANDLING(true)) return visible(x) end
ok,message=pcall(outer,nil)
assert(not ok and string.find(message,'Luaris source line 6:',1,true),tostring(message))
local _,count=string.gsub(message,'Luaris source line ','') assert(count==1,message)
local function inlineBool(x) LUARIS_ATTRIBUTES(INLINE()) return x and 9 or 8 end
assert(inlineBool(false)==8 and inlineBool(true)==9)
local total=0
for i=1+1,6,2 do LUARIS_ATTRIBUTES(UNROLL()) total=total+i end
assert(total==12)
local function packet_probe(x,y)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 local n=0
 for i=1,3 do
  n=#x -- first failing packet operation
  n=#y -- second failing packet operation
  n=n+1
 end
 return n
end
for i=1,4 do
 ok,message=pcall(packet_probe,nil,{1})
 assert(not ok and string.find(message,'Luaris source line FIRST_LINE:',1,true),tostring(message))
 ok,message=pcall(packet_probe,{1},nil)
 assert(not ok and string.find(message,'Luaris source line SECOND_LINE:',1,true),tostring(message))
 assert(packet_probe({1},{1})==2)
end
local line_probe=LUARIS_LINE assert(line_probe==EXPECTED_LINE)
local expectedThread
local function suspend(value)
 LUARIS_ATTRIBUTES(ERROR_HANDLING(true))
 assert(coroutine.running()==expectedThread)
 coroutine.yield(value,nil,3)
 return value,nil,false,4
end
local thread=coroutine.create(suspend) expectedThread=thread
local resumed,v,n,z=coroutine.resume(thread,9) assert(resumed and v==9 and n==nil and z==3)
resumed,a,b,c,d=coroutine.resume(thread) assert(resumed and a==9 and b==nil and c==false and d==4)
print('source-errors-ok')
"#;
    let original_line = source.lines().position(|line| line.starts_with("local line_probe=")).unwrap() + 1;
    let first_line=source.lines().position(|line| line.contains("-- first failing packet operation")).unwrap()+1;
    let second_line=source.lines().position(|line| line.contains("-- second failing packet operation")).unwrap()+1;
    let source = source.replace("EXPECTED_LINE", &original_line.to_string())
        .replace("FIRST_LINE", &first_line.to_string()).replace("SECOND_LINE", &second_line.to_string());
    let source = if lua51 {
        format!("{}print('source-errors-ok')\n", source.split("local expectedThread").next().unwrap())
    } else { source.to_owned() };
    for implementation in ["opal", "onyx", "mixed"] {
        let mut input = request(&source);
        input["config"]["target"] = json!(if lua51 { "Lua51" } else { "LuaU" });
        input["build"]["outputMode"] = json!("core");
        input["build"]["sourceOptimization"] = json!("standard");
        input["config"]["steps"] = json!([
            {"name":"rename","settings":{"nameGenerator":"MangledShuffled"}},
            {"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":3,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":4,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}},
            {"name":"minify","settings":{}}
        ]);
        let built = invoke(&input);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        let output = response(&built);
        let output = output["output"].as_str().unwrap();
        assert!(!output.contains("luaris:origin:"));
        let path=std::env::temp_dir().join(format!("luaris-source-errors-{implementation}-{}.lua",std::process::id()));
        std::fs::write(&path,output).unwrap();
        let executed=Command::new(lua).arg(&path).output().unwrap();
        assert!(executed.status.success(), "{implementation}: {} (artifact {})",String::from_utf8_lossy(&executed.stderr),path.display());
        let _=std::fs::remove_file(path);
        assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(),"source-errors-ok");
    }
}

#[test]
fn native_allocation_budget_rejects_aggregate_overflow_but_reuses_scopes() {
    native_allocation_budget("luau.exe", false);
}

#[test]
fn native_compiler_rejects_upvalue_and_register_overflow_before_packing() {
    let captured_names = (0..61).map(|i| format!("v{i}")).collect::<Vec<_>>().join(",");
    let registers = (0..199).map(|i| format!("v{i}")).collect::<Vec<_>>().join(",");
    let globals = (0..199).map(|i| format!("g{i}")).collect::<Vec<_>>().join(",");
    let arguments = (0..100).map(|i| format!("g{i}")).collect::<Vec<_>>().join(",");
    for (target, source, category) in [
        ("Lua51", format!("local {captured_names}; return function() return {captured_names} end"), "upvalue"),
        ("Lua51", format!("local {registers}={globals}; f({arguments}); return {registers}"), "register"),
        ("LuaU", format!("local {registers}={globals}; f({arguments}); return {registers}"), "register"),
    ] {
        for output_mode in ["core", "full"] {
            let mut input = request(&source);
            input["config"]["target"] = json!(target);
            input["build"]["outputMode"] = json!(output_mode);
            input["build"]["loaderLayers"] = json!(2);
            let output = invoke(&input);
            let result = response(&output);
            assert!(!output.status.success(), "{target} {output_mode}");
            assert_eq!(result["error"]["code"], "input_error", "{result}");
            assert_eq!(result["error"]["path"], "source");
            assert!(result["error"]["message"].as_str().unwrap().contains(category), "{result}");
            assert!(result.get("output").is_none());
        }
    }
}

fn native_allocation_budget(lua: &str, only_lua51: bool) {
    let oversized = "local a=LUARIS_STACKALLOC(128) local b=LUARIS_STACKALLOC(128) for i=1,128 do a[i]=i b[i]=i*2 end return a[17]+b[17]";
    let separated = "local total=0 do local a=LUARIS_STACKALLOC(128) for i=1,128 do a[i]=i end total=total+a[17] end do local b=LUARIS_STACKALLOC(128) for i=1,128 do b[i]=i*2 end total=total+b[17] end assert(total==51) print('budget-ok')";
    let mut functions = String::from("local a=LUARIS_STACKALLOC(128) a[17]=51\n");
    for i in 0..90 {
        functions.push_str(&format!("local function f{i}(n) if n==0 then return a[17],nil,9 end return f{i}(n-1) end\n"));
    }
    functions.push_str("local x,y,z=f0(3) assert(x==51 and y==nil and z==9) a[17]=63 f0=f1 assert(f0(2)==63) assert(select('#',f89(0))==3) print('budget-ok')");
    for target in ["LuaU", "Lua51"] {
        if only_lua51 && target != "Lua51" { continue; }
        let mut input=request(oversized);
        input["build"]["outputMode"]=json!("core");
        input["config"]["target"]=json!(target);
        let output=invoke(&input);
        assert!(!output.status.success());
        let result=response(&output);
        assert_eq!(result["error"]["code"],"input_error", "{result}");
        assert!(result["error"]["message"].as_str().unwrap().contains("simultaneously active"),"{target}: {result}");
        for source in [separated, functions.as_str()] {
        input["source"]=json!(source);
        let output=invoke(&input);
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stdout));
        let result=response(&output);
        let path=std::env::temp_dir().join(format!("luaris-budget-{target}-{}.lua",std::process::id()));
        std::fs::write(&path,result["output"].as_str().unwrap()).unwrap();
        let executed=Command::new(lua).arg(&path).output().unwrap();
        assert!(executed.status.success(),"{}",String::from_utf8_lossy(&executed.stderr));
        let _=std::fs::remove_file(path);
        assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(),"budget-ok");
        }
    }
}

fn request(source: &str) -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "source": source,
        "config": {
            "target": "LuaU",
            "seed": "31337",
            "steps": []
        },
        "build": {
            "outputMode": "full",
            "sourceOptimization": "off",
            "autoJitMacros": false,
            "autoInlineSmallHelpers": false,
            "keyId": "integration-key",
            "buildId": "integration-build",
            "enableChecksum": true,
            "hardcodeGlobals": false,
            "fragmentLongStrings": false,
            "swizzleLookups": false,
            "silentLaunch": true,
            "branding": false,
            "externalCompatibility": true,
            "guardEnvironment": false,
            "antiExecutorStrength": "medium",
            "cleanupKey": null,
            "needsBit32": false,
            "bloat": false,
            "bloatDensity": "high",
            "bloatProfile": "mixed",
            "decoyFacade": false,
            "loaderLayers": 0,
            "allowLuauUnderscores": false
        }
    })
}

fn invoke(value: &Value) -> Output {
    invoke_bytes(&serde_json::to_vec(value).unwrap())
}

fn invoke_bytes(bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_luaris"))
        .arg("--json-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("luaris process must start");
    child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
    child.stdin.take().unwrap().flush().unwrap();
    child.wait_with_output().unwrap()
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn legacy_literal_escapes_execute_in_real_lua51() {
    let lua = std::env::var("LUARIS_LUA51").unwrap();
    let source = r#"
local sample = '\x41|\z xx|\u{C4}|\e|\000|\255|\\x41'
assert(sample == 'x41|z xx|u{C4}|e|' .. string.char(0) .. '|' .. string.char(255) .. '|\\x41')
local literal = [=[\x41]=]
assert(literal == '\\x41')
print("literal-ok")
"#;
    let mut input = request(source);
    input["config"]["target"] = json!("Lua51");
    input["build"]["lua51Source"] = json!(true);
    input["config"]["steps"] = json!([{"name":"string_encrypt","settings":{}},{"name":"minify","settings":{}}]);
    let built = invoke(&input);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stdout));
    let path = std::env::temp_dir().join(format!("luaris-legacy-escapes-{}.lua", std::process::id()));
    std::fs::write(&path, response(&built)["output"].as_str().unwrap()).unwrap();
    let result = Command::new(lua).arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "literal-ok");

    for invalid in ["return '\\z\nnext'", "if false then return '\\256' end"] {
        input["source"] = json!(invalid);
        let rejected = invoke(&input);
        assert_eq!(response(&rejected)["error"]["code"], "parse_error");
    }
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn legacy_wrappers_preserve_arg_and_chunk_varargs_in_real_lua51() {
    let lua = std::env::var("LUARIS_LUA51").unwrap();
    let source = "local prior=arg;arg=arg+1;return prior,arg,select('#',...),...";
    for (wrapper, large, layers) in [
        (None, false, 0),
        (Some("method"), false, 0),
        (Some("callable"), false, 0),
        (Some("callable-locked"), true, 0),
        (Some("callable-locked"), true, 2),
    ] {
        let padded = if large {
            format!("local text='{}';assert(#text==72000);{source}", "abc".repeat(24000))
        } else {
            source.to_owned()
        };
        let mut input = request(&padded);
        input["build"]["loaderLayers"] = json!(layers);
        input["config"]["target"] = json!("Lua51");
        input["build"]["lua51Source"] = json!(true);
        if let Some(wrapper) = wrapper {
            input["build"]["entryWrapper"] = json!(wrapper);
        } else {
            input["build"]["outputMode"] = json!("core");
            input["config"]["steps"] = json!([{"name":"wrap_in_function","settings":{}}]);
        }
        let built = invoke(&input);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stdout));
        let result = response(&built);
        if large && layers == 0 {
            assert!(result["metrics"]["payloadPackCount"].as_u64().unwrap() > 0);
        }
        if layers > 0 {
            assert_eq!(result["metrics"]["loaderLayers"], layers);
        }
        let path = std::env::temp_dir().join(format!("luaris-legacy-wrapper-{}.lua", std::process::id()));
        std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
        let result = Command::new(&lua).args([
            "-e",
            "local function alloc(n,hash) assert(hash==0);return {} end;table.new=alloc;table.create=alloc;local p=os.getenv('LUARIS_TEST_WRAPPER');local fn=assert(loadfile(p));local env=setmetatable({arg=7},{__index=_G});setfenv(fn,env);local function check(...)assert(select('#',...)==7);local a,b,n,p,q,r,s=...;assert(a==7 and b==8 and n==4 and p=='x' and q==nil and r=='z' and s==nil)end;check(fn('x',nil,'z',nil));assert(env.arg==8);print('wrapper-ok')",
        ]).env("LUARIS_TEST_WRAPPER", &path).output().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(result.status.success(), "{wrapper:?}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "wrapper-ok");
    }
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn legacy_wrapper_field_named_arg_needs_no_standard_library() {
    let lua = std::env::var("LUARIS_LUA51").unwrap();
    let mut input = request("local t={arg=17};local function id(arg) return arg end;return id(t.arg),...");
    input["config"]["target"] = json!("Lua51");
    input["build"]["lua51Source"] = json!(true);
    input["build"]["outputMode"] = json!("core");
    input["config"]["steps"] = json!([{"name":"wrap_in_function","settings":{}}]);
    let built = invoke(&input);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stdout));
    let path = std::env::temp_dir().join(format!("luaris-stripped-env-{}.lua", std::process::id()));
    std::fs::write(&path, response(&built)["output"].as_str().unwrap()).unwrap();
    let result = Command::new(lua).args([
        "-e",
        "local fn=assert(loadfile(os.getenv('LUARIS_TEST_WRAPPER')));setfenv(fn,{});local a,b,c=fn(nil,9);assert(a==17 and b==nil and c==9)",
    ]).env("LUARIS_TEST_WRAPPER", &path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
}

#[test]
#[ignore = "requires LUARIS_LUA51 pointing to an actual Lua 5.1 interpreter"]
fn legacy_implicit_arg_survives_optimization_and_virtualization() {
    let lua = std::env::var("LUARIS_LUA51").unwrap();
    let source = r#"
arg = 'chunk'
local function dead(...)
    if false then return ... end
    return arg
end
local function capture(arg,...)
    local function read() return arg end
    do local arg='shadow';assert(arg=='shadow') end
    return read
end
local function outer(...)
    local function inner(...) return arg.n, arg[1] end
    return arg.n,inner('other',nil)
end
assert(dead(1,nil)==nil and arg=='chunk')
local read=capture('formal',3,nil,false,nil)
local args=read()
assert(args.n==4 and args[1]==3 and args[2]==nil and args[3]==false and args[4]==nil)
local a,b,c=outer(1,nil,3)
assert(a==3 and b==2 and c=='other')
print('legacy-arg-ok')
"#;
    let path = std::env::temp_dir().join(format!("luaris-implicit-arg-{}.lua", std::process::id()));
    for implementation in ["native","opal","onyx","quartz","mixed","mica","garnet","iolite","spinel","beryl"] {
        let mut input = request(source);
        input["config"]["target"] = json!("Lua51");
        input["build"]["lua51Source"] = json!(true);
        input["build"]["sourceOptimization"] = json!("standard");
        let mut steps = vec![
            json!({"name":"global_proxy","settings":{}}),
            json!({"name":"rename","settings":{"nameGenerator":"MangledShuffled"}}),
            json!({"name":"minify","settings":{}}),
        ];
        if implementation != "native" {
            steps.push(json!({"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}));
        }
        input["config"]["steps"] = json!(steps);
        let built = invoke(&input);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        let result = response(&built);
        let output = result["output"].as_str().unwrap();
        assert!(!output.contains("!luaris:kernel:"));
        std::fs::write(&path, output).unwrap();
        let result = Command::new(&lua).arg(&path).output().unwrap();
        assert!(result.status.success(), "{implementation}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "legacy-arg-ok", "{implementation}");
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires LUARIS_LUA53, LUARIS_LUA54 and LUARIS_LUA55 for native parity"]
fn modern_numeric_loops_match_native_across_vm_families() {
    let source = r#"
local function example(first,limit,step,cap)
    local values={}
    local ok=pcall(function()
        for index=first,limit,step do
            values[#values+1]=math.type(index)..':'..(index==index and tostring(index) or 'nan')
            if #values==cap then break end
        end
    end)
    print(ok,table.concat(values,','))
end
local lo,hi=math.mininteger,math.maxinteger
example(hi-1,hi,1,5)
example(lo+1,lo,-1,5)
example(0,hi,hi,5)
example(0,lo,lo,5)
example(1,3,1.0,5)
example(3,0.5,-1,5)
example('2','5','1',5)
example(2,1,0,4)
example(1,3,0.0,4)
example({},4,1,4)
example(1,3,0/0,4)
example(2,0/0,-1,4)
example(1.0,0/0,1.0,4)
example(-0.0,3.0,1.0,4)
local wide=9007199254740993
local signed=0xffffffffffffffff
local encrypted=LUARIS_ENCNUM(9007199254740993)
local negated=LUARIS_ENCNUM(-9223372036854775808)
print(math.type(wide),wide,signed,0x7fffffffffffffff+1,math.type(encrypted),encrypted,math.type(negated),negated)
"#;
    let runtimes = ["LUARIS_LUA53", "LUARIS_LUA54", "LUARIS_LUA55"]
        .map(|name| std::env::var(name).expect(name));
    let folder = std::env::temp_dir();
    let path = folder.join(format!("luaris-modern-loop-candidate-{}.lua", std::process::id()));
    let oracle = folder.join(format!("luaris-modern-loop-oracle-{}.lua", std::process::id()));
    std::fs::write(&oracle, source).unwrap();
    let expected = runtimes.each_ref().map(|lua| {
        let result = Command::new(lua).args(["-e","LUARIS_ENCNUM=function(value)return value end"]).arg(&oracle).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        result.stdout
    });
    for implementation in ["opal","quartz","onyx","mixed","mica","garnet","iolite","spinel","beryl"] {
        let mut request = request(source);
        request["config"]["target"] = json!("Lua51");
        request["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);
        let built = invoke(&request);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        std::fs::write(&path, response(&built)["output"].as_str().unwrap()).unwrap();
        for (lua, expected) in runtimes.iter().zip(&expected) {
            let actual = Command::new(lua).arg(&path).output().unwrap();
            assert!(actual.status.success(), "{implementation}/{lua}: {}", String::from_utf8_lossy(&actual.stderr));
            assert_eq!(String::from_utf8_lossy(&actual.stdout), String::from_utf8_lossy(expected), "{implementation}/{lua}");
        }
    }
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(oracle).unwrap();
}

#[test]
#[ignore = "requires LUARIS_LUA54 for real lexical environment semantics"]
fn lexical_environments_preserve_scope_rebinding_and_pack() {
    let lua = std::env::var("LUARIS_LUA54").unwrap();
    let source = r#"
LUARIS_ATTRIBUTES(ERROR_HANDLING(false))
local emit, check=print,assert
local root=_ENV
local one,two={x=3,object={}},{x=9,object={}}
local function read() return x end
local inherited=read()
_ENV=one
function object:foo() return self,x end
local method=object.foo
local root_before=read()
do
    local _ENV={x=22}
    local function nested() return x end
    check(nested()==22)
end
_ENV,x=two,77
local receiver,late=method(one.object)
check(receiver==one.object and late==9)
local repetitions=0
repeat repetitions=repetitions+1; local _ENV=one until x==77 or repetitions==3
check(repetitions==1)
emit(inherited,root_before,read(),one.x,two.x,root.ambientName,MV_VERSION)
"#;
    let path = std::env::temp_dir().join(format!("luaris-lexical-env-{}.lua", std::process::id()));
    let runner = "local function legacy() error('legacy lookup ran') end; local e=setmetatable({x=20,ambientName='ambient',getfenv=legacy,getgenv=legacy,loadstring=true,LUARIS_ATTRIBUTES=function()end,ERROR_HANDLING=function()end,MV_VERSION=2},{__index=_G}); assert(loadfile(os.getenv('LUARIS_ENV_SCRIPT'),'t',e))()";
    let run = || Command::new(&lua).args(["-e",runner]).env("LUARIS_ENV_SCRIPT",&path).output().unwrap();
    std::fs::write(&path, source.replace(",MV_VERSION", ",2")).unwrap();
    let native = run();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));

    for implementation in ["native","opal","quartz","onyx","mixed","mica","garnet","iolite","spinel","beryl","packed"] {
        let fixture = if implementation == "packed" {
            source.replacen("local emit, check=print,assert",
                &format!("local filler='{}';assert(#filler==72000);local emit, check=print,assert", "abc".repeat(24000)), 1)
        } else {
            source.to_owned()
        };
        let mut input = request(&fixture);
        input["config"]["target"] = json!("Lua51");
        input["build"]["luaLexicalEnv"] = json!(true);
        input["build"]["sourceOptimization"] = json!("standard");
        let mut steps = vec![json!({"name":"global_proxy","settings":{}}),json!({"name":"minify","settings":{}})];
        if implementation == "packed" {
            input["build"]["loaderLayers"] = json!(2);
            input["build"]["vmCompression"] = json!(true);
        } else if implementation != "native" {
            steps.push(json!({"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}));
        }
        input["config"]["steps"] = json!(steps);
        let built = invoke(&input);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        let result = response(&built);
        if implementation == "packed" {
            assert!(result["metrics"]["loaderPacked"].as_bool().unwrap());
        }
        std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
        let actual = run();
        assert!(actual.status.success(), "{implementation}: {}", String::from_utf8_lossy(&actual.stderr));
        assert_eq!(actual.stdout, native.stdout, "{implementation}");
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires LUARIS_CFX pointing to the upstream CfxLua interpreter"]
fn advanced_cfx_syntax_matches_the_upstream_interpreter() {
    let lua = std::env::var("LUARIS_CFX").unwrap();
    let source = r#"
LUARIS_ATTRIBUTES(ERROR_HANDLING(false))
local calls=0
local item={v=15}
local missing
local function key() calls=calls+1; return "v" end
local function operand() calls=calls+10; return 4 end
missing?[key()] <<= operand()
assert(calls==0)
item/* navigation & comment */?[key()] <<= operand()
item?.v >>= 2
item?.v &= 55
item?.v |= 2
item?.v ^= 8
local bit_result=item.v
local direct=math.maxinteger
direct ^= 3
local from=function() return {v=17,[2]=35} end
local target={v=3}
item?.v, target[2] in from()
local v in from()
target?[ [=[long]=] ], target[ [==[deep]==] ] in ({long=34,deep=32})
local function keep(value) return value end
print(calls,bit_result,item.v,target[2],target.long,target.deep,v,direct,keep?`some-name`)
"#;
    let file = std::env::temp_dir().join(format!("luaris-cfx-advanced-{}.lua", std::process::id()));
    let execute = || Command::new(&lua)
        .args(["-e","LUARIS_ATTRIBUTES=function()end; ERROR_HANDLING=function()end"])
        .arg(&file).output().unwrap();
    std::fs::write(&file, source).unwrap();
    let upstream = execute();
    assert!(upstream.status.success(), "{}", String::from_utf8_lossy(&upstream.stderr));
    for implementation in ["native","opal","mixed"] {
        let fixture = if implementation == "native" {
            source.to_owned()
        } else {
            source.replacen("LUARIS_ATTRIBUTES(ERROR_HANDLING(false))",
                "LUARIS_ATTRIBUTES(ERROR_HANDLING(false))\nLUARIS_PRECHECK(function() local key=5;key ^= 3;return key end,6)", 1)
        };
        let mut input = request(&fixture);
        input["config"]["target"] = json!("Lua51");
        input["build"]["luaLexicalEnv"] = json!(true);
        input["build"]["dialect"] = json!("cfx");
        if implementation != "native" {
            input["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);
        }
        let built = invoke(&input);
        assert!(built.status.success(), "{implementation}: {}", String::from_utf8_lossy(&built.stdout));
        std::fs::write(&file, response(&built)["output"].as_str().unwrap()).unwrap();
        let output = execute();
        assert!(output.status.success(), "{implementation}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, upstream.stdout, "{implementation}");
    }
    std::fs::remove_file(file).unwrap();

    let mut input = request("local _ENV={answer=7}; LUARIS_PRECHECK(function() return answer end,7); return answer");
    input["config"]["target"] = json!("Lua51");
    input["build"]["luaLexicalEnv"] = json!(true);
    input["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{"implementation":"opal","decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);
    let bad_capture = invoke(&input);
    assert!(!bad_capture.status.success(), "{}", String::from_utf8_lossy(&bad_capture.stdout[..bad_capture.stdout.len().min(500)]));
}

#[test]
fn full_build_preserves_long_string_lookup_and_legacy_shifts() {
    let fixture = r#"
local t=setmetatable({x=3},{__call=function() return 9 end})
assert(t[ [=[x]=] ] == 3)
assert(CIPHER_REWRITE(3 << 4) == 48 and LRH_REWRITE(48 >> 4) == 3)
print("lookup-and-shifts-ok")
"#;
    let result = invoke(&request(fixture));
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
    let result = response(&result);
    let path = std::env::temp_dir().join(format!("luaris-lookup-and-shifts-{}.luau", std::process::id()));
    std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
    let executed = Command::new("luau.exe").arg(&path).output().unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(String::from_utf8_lossy(&executed.stdout).trim(), "lookup-and-shifts-ok");
}

#[test]
fn research_callable_entry_full_build_preserves_chunk_protocol() {
    let source=r#"
local mode=...
if mode=='error' then error(select(2,...),0) end
if mode=='yield' then return coroutine.yield(select(2,...)) end
local args=table.pack(...)
assert(args.n==4 and args[1]==nil and args[2]==false and args[3]==9 and args[4]==nil)
local n=0
local function get() return n end
local function put(v) n=v return get end
local function suspended(...)
 local value=coroutine.yield(...)
 return value,nil,false
end
return get,put,suspended,nil,false
"#;
    for mode in ["default","method","callable","callable-locked"] {
      for layers in [0,1,3] {
        let mut input=request(source);
        if mode != "default" { input["build"]["entryWrapper"]=json!(mode); }
        input["build"]["loaderLayers"]=json!(layers);
        let built=invoke(&input);
        assert!(built.status.success(),"{}",String::from_utf8_lossy(&built.stdout));
        let result=response(&built);
        let output=result["output"].as_str().unwrap();
        assert_eq!(result["warnings"].as_array().unwrap().iter().any(|v|v.as_str().unwrap().contains("Callable-table entry")),mode!="method");
        let harness=|body:&str|format!(r#"
local function entry(...)
{body}
end
local r=table.pack(entry(nil,false,9,nil))
assert(r.n==5 and r[4]==nil and r[5]==false)
local a,b=entry(nil,false,9,nil)
assert(a~=r[1] and a()==0)
assert(r[2](false)==r[1] and r[1]()==false and a()==0)
local co=coroutine.create(r[3])
local x=table.pack(coroutine.resume(co,nil,false,nil))
assert(x.n==4 and x[1] and x[2]==nil and x[3]==false and x[4]==nil)
x=table.pack(coroutine.resume(co,7))
assert(x.n==4 and x[1] and x[2]==7 and x[3]==nil and x[4]==false)
assert(coroutine.status(co)=='dead')
local sentinel=setmetatable({{}},{{__tostring=function() error('must not coerce') end}})
local ok,err=pcall(entry,'error',sentinel)
assert(not ok and err==sentinel)
co=coroutine.create(entry)
x=table.pack(coroutine.resume(co,'yield',nil,false,nil))
assert(x.n==4 and x[1] and x[2]==nil and x[3]==false and x[4]==nil)
x=table.pack(coroutine.resume(co,9,nil,false,nil))
assert(x.n==5 and x[1] and x[2]==9 and x[3]==nil and x[4]==false and x[5]==nil)
assert(coroutine.status(co)=='dead')
print('entry-ok')
"#);
        let path=std::env::temp_dir().join(format!("luaris-research-entry-{}-{mode}.luau",std::process::id()));
        for body in [source,output] {
            std::fs::write(&path,harness(body)).unwrap();
            let run=Command::new("luau.exe").arg(&path).output().unwrap();
            assert!(run.status.success(),"{mode}: {}",String::from_utf8_lossy(&run.stderr));
            assert_eq!(String::from_utf8_lossy(&run.stdout).trim(),"entry-ok");
        }
        std::fs::remove_file(path).unwrap();
      }
    }
}

#[test]
fn research_default_entry_locks_ordinary_metatable_access() {
    let built=invoke(&request("return nil,false,9,nil"));
    assert!(built.status.success());
    let result=response(&built);
    let body=result["output"].as_str().unwrap();
    let harness=format!(r#"
local native_setmetatable=setmetatable
local saw_entry=false
local function setmetatable(value,mt)
 if type(mt.__call)=='function' then
  saw_entry=true
  assert(mt.__metatable==false)
  native_setmetatable(value,mt)
  assert(getmetatable(value)==false)
  assert(not pcall(native_setmetatable,value,{{}}))
  return value
 end
 return native_setmetatable(value,mt)
end
local function entry(...)
{body}
end
local result=table.pack(entry())
assert(saw_entry)
assert(result.n==4 and result[1]==nil and result[2]==false and result[3]==9 and result[4]==nil)
print('locked-default-ok')
"#);
    let path=std::env::temp_dir().join(format!("luaris-default-entry-{}.luau",std::process::id()));
    std::fs::write(&path,harness).unwrap();
    let run=Command::new("luau.exe").arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(run.status.success(),"{}",String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(),"locked-default-ok");
}

#[test]
fn research_rejected_builds_never_report_output_or_success() {
    let mut core=request("return 1");
    core["build"]["outputMode"]=json!("core");
    core["build"]["entryWrapper"]=json!("callable");
    let mut invalid=request("return 1");
    invalid["build"]["entryWrapper"]=json!("invisible");
    let locals=format!("return function({}) return x255 end",(0..256).map(|i|format!("x{i}")).collect::<Vec<_>>().join(","));
    let mut local_limit=request(&locals);
    local_limit["build"]["outputMode"]=json!("core");
    let deeply_nested=format!("return {}1{}", "(".repeat(1100), ")".repeat(1100));
    for (index,input) in [core,invalid,local_limit,request(&deeply_nested),request("local =") ].into_iter().enumerate() {
        let output=invoke(&input);
        assert!(!output.status.success(),"case {index} unexpectedly succeeded");
        let value=response(&output);
        assert_eq!(value["ok"],false);
        assert!(value.get("output").is_none());
        assert!(value["error"]["code"].is_string() && value["error"]["message"].is_string());
    }
}

#[test]
fn research_local_spilling_preserves_cells_nil_and_invocation_isolation() {
    let declarations=(0..210).map(|i|format!("local function f{i}() return value end\n")).collect::<String>();
    let names=(0..210).map(|i|format!("f{i}")).collect::<Vec<_>>().join(",");
    let source=format!(r#"
local value=...
{declarations}
local function write(v) value=v end
return {{{names}}},write
"#);
    let mut input=request(&source);
    input["build"]["entryWrapper"]=json!("callable-locked");
    let result=invoke(&input);
    assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stdout));
    let output=response(&result);
    let body=output["output"].as_str().unwrap();
    let harness=format!(r#"
local function entry(...) {body} end
local a,b=entry(false) local c,d=entry(nil)
assert(#a==210 and #c==210 and a[1]~=a[2] and a[1]~=c[1])
for i=1,210 do assert(a[i]()==false and c[i]()==nil,'initial '..i..':'..tostring(a[i]())..':'..tostring(c[i]())) end
b(7) for i=1,210 do assert(a[i]()==7 and c[i]()==nil) end
d(false) for i=1,210 do assert(a[i]()==7 and c[i]()==false) end
b(nil) for i=1,210 do assert(a[i]()==nil and c[i]()==false) end
print('spill-ok')
"#);
    let path=std::env::temp_dir().join(format!("luaris-research-spill-{}.luau",std::process::id()));
    std::fs::write(&path,harness).unwrap();
    let run=Command::new("luau.exe").arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(run.status.success(),"{}",String::from_utf8_lossy(&run.stderr));
}

/// Explicit benchmark, not a timing assertion or a routine CI test.
/// Set LUARIS_RESEARCH_BENCH_OUT to a JSON output path; use the pinned Luau on PATH.
#[test]
#[ignore = "explicit local measurement; requires LUARIS_RESEARCH_BENCH_OUT"]
fn research_entry_benchmark() {
    use luaris_ast::Transform;
    use luaris_passes::{minify::Minify,wrap::{WrapInTable,WrapInCallableTable}};
    let destination=std::env::var("LUARIS_RESEARCH_BENCH_OUT").expect("benchmark output path");
    let source="local n=0 return function(x) n=n+1 return x+n,nil,false,'a long literal that exercises more than four encrypted words' end";
    let mut variants=vec![("original".to_owned(),source.to_owned())];
    let ast=luaris_ast::parse(source).unwrap();
    variants.push(("shell-method".into(),luaris_ast::print(&Minify.apply(WrapInTable {seed:31337}.apply(ast.clone())))));
    for locked in [false,true] {
        variants.push((format!("shell-callable{}",if locked {"-locked"} else {""}),luaris_ast::print(&Minify.apply(WrapInCallableTable {seed:31337,lock_metatable:locked}.apply(ast.clone())))));
    }
    for implementation in ["native","opal","onyx","mixed"] {
        for mode in ["method","callable","callable-locked"] {
            let mut input=request(source);
            input["build"]["entryWrapper"]=json!(mode);
            if implementation!="native" {
                input["config"]["steps"]=json!([{"name":"bytecode_vm","settings":{"implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,"dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""}}]);
            }
            let built=invoke(&input);
            assert!(built.status.success(),"{}",String::from_utf8_lossy(&built.stdout));
            variants.push((format!("full-{implementation}-{mode}"),response(&built)["output"].as_str().unwrap().to_owned()));
        }
    }
    let mut results=Vec::new();
    for (name,body) in variants {
        let mut eq="=".to_owned(); while body.contains(&format!("]{eq}]")) {eq.push('=');}
        let harness=format!(r#"
local source=[{eq}[
{body}
]{eq}]
local function median(values) table.sort(values) return values[4] end
local compile,startup,runtime={{}},{{}},{{}}
for sample=1,7 do
 local t=os.clock()
 for i=1,25 do assert(loadstring(source)) end
 compile[sample]=(os.clock()-t)/25
 local entry=assert(loadstring(source))
 t=os.clock()
 for i=1,25 do assert(type(entry())=='function') end
 startup[sample]=(os.clock()-t)/25
 local hot=entry()
 t=os.clock()
 for i=1,20000 do
  local n,hole,flag,text=hot(7)
  assert(n==i+7 and hole==nil and flag==false and text=='a long literal that exercises more than four encrypted words')
 end
 runtime[sample]=(os.clock()-t)/20000
end
print(median(compile),median(startup),median(runtime))
"#);
        let path=std::env::temp_dir().join(format!("luaris-research-benchmark-{}.luau",std::process::id()));
        std::fs::write(&path,harness).unwrap();
        let run=Command::new("luau.exe").arg(&path).output().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(run.status.success(),"{name}: {}",String::from_utf8_lossy(&run.stderr));
        let times=String::from_utf8(run.stdout).unwrap().split_whitespace().map(|v|v.parse::<f64>().unwrap()).collect::<Vec<_>>();
        assert_eq!(times.len(),3);
        results.push(json!({"variant":name,"bytes":body.len(),"compileUs":times[0]*1e6,"startupUs":times[1]*1e6,"callbackUs":times[2]*1e6}));
    }
    let report=json!({"seed":31337,"samples":7,"compileAndStartupIterations":25,"callbackIterations":20000,"statistic":"median of sample means","timing":"Luau os.clock; excludes process launch; callback includes identical assertions","source":source,"results":results});
    std::fs::write(destination,serde_json::to_string_pretty(&report).unwrap()).unwrap();
}

fn response(output: &Output) -> Value {
    assert!(
        output.stderr.is_empty(),
        "JSON mode leaked stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must be one JSON response")
}

#[test]
fn syntax_diagnostics_do_not_echo_customer_tokens() {
    for source in [
        "\nreturn 1 'CUSTOMER_PRIVATE_PARSE_TOKEN'",
        "\nlocal function f(x CUSTOMER_PRIVATE_PARSE_TOKEN) end",
        "\nlocal value = 'CUSTOMER_PRIVATE_PARSE_TOKEN",
        "\nlocal value = 0x -- CUSTOMER_PRIVATE_PARSE_TOKEN",
    ] {
        let output = invoke(&request(source));
        assert!(!output.status.success());
        let value = response(&output);
        assert_eq!(value["error"]["code"], "parse_error");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(!message.contains("CUSTOMER_PRIVATE_PARSE_TOKEN"), "source escaped into diagnostics");
        assert!(message.contains("syntax error"));
        assert!(message.contains("line 2, column "));
        assert!(value.get("output").is_none());
    }
}

#[test]
fn malformed_native_requests_fail_without_echoing_source_or_settings() {
    let original = request("error('CUSTOMER_REQUEST_CANARY') while true do end");
    let mut mutations = Vec::new();
    for key in original["build"].as_object().unwrap().keys() {
        let mut input = original.clone();
        input["build"][key] = json!({"CUSTOMER_SETTINGS_CANARY":true});
        mutations.push(input.to_string());
    }
    let mut input = original.clone();
    input["config"]["steps"] = json!([{"name":"rename","settings":{}}]);
    mutations.push(input.to_string().replace("\"settings\":{}", r#""settings":{"nameGenerator":"MangledShuffled","nameGenerator":"MangledShuffled"}"#));
    let mut input = original.clone();
    input["config"]["steps"] = json!(vec![json!({"name":"minify"});65]);
    mutations.push(input.to_string());
    for bytes in mutations {
        let output = invoke_bytes(bytes.as_bytes());
        assert!(!output.status.success());
        let value = response(&output);
        assert_eq!(value["error"]["code"], "invalid_request");
        assert!(value.get("output").is_none());
        assert!(!value.to_string().contains("CANARY"));
    }
}

#[test]
fn customer_comments_cannot_exempt_numbers_from_protection() {
    for steps in [
        json!([{"name":"numbers_to_expressions","settings":{"threshold":1.0,"internalThreshold":0.2,"hoist":false}}]),
        json!([{"name":"constant_array","settings":{"threshold":1.0,"stringsOnly":false,"shuffle":true,"rotate":true,"localWrapperThreshold":0.0,"localWrapperCount":0,"localWrapperArgCount":3,"maxWrapperOffset":1024,"encoding":"base64"}}]),
    ] {
        for marker in ["LUARIS_INTERNAL_NUMBER", "!luaris:number:0", "!luaris:number:1", "!luaris:number:01", "!luaris:number:10"] {
            let literal = format!("133713371337--[[{marker}]]");
            let mut input = request(&format!("return {literal},{literal},{literal}"));
            input["build"]["outputMode"] = json!("core");
            input["config"]["steps"] = steps.clone();
            let output = invoke(&input);
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
            let value = response(&output);
            assert!(!value["output"].as_str().unwrap().contains("133713371337"), "customer comment bypassed numeric protection: {}", steps[0]["name"]);
        }
    }
}

#[test]
fn customer_comments_cannot_exempt_locals_from_proxying() {
    let mut input = request("-- LUARIS_SKIP_PROXIFY_BEGIN\nlocal value=7\nreturn value\n-- LUARIS_SKIP_PROXIFY_END\n");
    input["build"]["outputMode"] = json!("core");
    input["config"]["steps"] = json!([{"name":"proxify_locals","settings":{"literalType":"any"}}]);
    let output = invoke(&input);
    assert!(output.status.success());
    assert!(response(&output)["output"].as_str().unwrap().contains("setmetatable"), "customer comment bypassed local protection");
}

#[test]
fn leading_prechecks_are_loader_bound_only_with_a_bytecode_vm() {
    let mut input = request(
        "LUARIS_PRECHECK(function() return 133713371337 end,133713371337)\nprint('after_key')\n",
    );
    input["build"]["outputMode"] = Value::from("core");
    let without_vm = response(&invoke(&input));
    assert_eq!(without_vm["error"]["code"], "invalid_macro");
    input["config"]["steps"] = json!([{ "name": "bytecode_vm", "settings": {
        "decoyBlockCount": 0, "poisonDecoys": false, "stateChaining": true,
        "dispatchLanes": 3, "sparseUpvalues": true, "antiEmulation": false,
        "revocationKey": "", "revocationSinkKey": ""
    } }]);
    let output = invoke(&input);
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let keyed = response(&output);
    assert!(
        keyed["warnings"].as_array().unwrap().is_empty(),
        "{}",
        keyed["warnings"]
    );
    assert!(!keyed["output"].as_str().unwrap().contains("133713371337"));
    input["source"] = Value::from("LUARIS_PRECHECK(function() local f=function() return 7 end local g=NO_VM(f) return g() end,7)\nprint('after_key')\n");
    let output = invoke(&input);
    assert!(output.status.success());
    let keyed = response(&output);
    assert!(
        keyed["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("NO_VM")),
        "precheck VM omission warning was lost"
    );
}

#[test]
fn invalid_embedded_loadstring_is_diagnosed_without_execution() {
    let mut input =
        request("local result,err=loadstring('local = 1') print(result==nil,type(err))");
    input["build"]["outputMode"] = Value::from("core");
    let output = invoke(&input);
    assert!(output.status.success());
    let json = response(&output);
    assert!(json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning
            .as_str()
            .unwrap()
            .contains("Runtime compilation can return nil")));
}

#[test]
fn stack_registers_and_named_prechecks_execute_on_both_interpreters() {
    for implementation in ["opal", "onyx", "mixed"] {
        let source = r#"LUARIS_ATTRIBUTES(PRESET(FAST))
            local function key() local n=7 return n end
            LUARIS_PRECHECK(key,7)
            LUARIS_PRECHECK(function() return {8,9} end,{8,9})
            local a=LUARIS_STACKALLOC(4,0)
            for i=0,3 do a[i]=i*2 end
            local function native(i) LUARIS_ATTRIBUTES(VM(NONE)) a[i]+=3 return a[i] end
            native(2)
            a:clear(1,1)
            local packed=a:pack()
            local x,y,z,w=a:unpack(0,3)
            assert(#a==4 and packed.n==4 and x==0 and y==nil and z==7 and w==6)
            local mask=19
            assert(LUARIS_REWRITE(z*w+3,{preset=strong,budget=small,context={mask}})==45)
            local function consume(p,i)
                LUARIS_ATTRIBUTES(INLINE())
                local captured=p
                captured[i]+=2
                local function read() return (captured)[i] end
                return read
            end
            local read=consume(a,2)
            assert(read()==9 and a[2]==9)
            local calls=''
            local function runtime(label,value) calls=calls..label return value end
            assert(LUARIS_ENCSTR('hello',77,runtime('s',77)):upper()=='HELLO')
            assert(LUARIS_ENCNUM(-42.5,{[runtime('a',5)]=5,[runtime('b',9)]=9})==-42.5)
            assert(calls=='sab')
            assert(not pcall(function() return LUARIS_ENCNUM(1000,{[45]=42,[5]=7}) end))
            local bytes=LUARIS_ENCBUF('a\000b',7,7)
            assert(buffer.tostring(bytes)=='a\000b')
            print('registers-ok')
        "#;
        let mut input = request(source);
        input["build"]["outputMode"] = json!("core");
        input["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{
            "implementation":implementation,"decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,
            "dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""
        }}]);
        let output = invoke(&input);
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let result = response(&output);
        let path = std::env::temp_dir().join(format!(
            "luaris-registers-{implementation}-{}.luau",
            std::process::id()
        ));
        std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
        let executed = Command::new("luau.exe").arg(&path).output().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            executed.status.success(),
            "{implementation}: {}",
            String::from_utf8_lossy(&executed.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&executed.stdout).trim(),
            "registers-ok"
        );
        input["source"] = json!(source.replace("local n=7", "local n=6"));
        let output = invoke(&input);
        assert!(output.status.success());
        let result = response(&output);
        std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
        let executed = Command::new("luau.exe").arg(&path).output().unwrap();
        let _ = std::fs::remove_file(path);
        assert!(
            !executed.status.success(),
            "a failed precheck must prevent delivery"
        );
        assert!(!String::from_utf8_lossy(&executed.stdout).contains("registers-ok"));
    }
}

#[test]
fn macro_contract_violations_are_reported_without_internal_errors() {
    for source in [
        "local a=LUARIS_STACKALLOC(2) return a",
        "local a=LUARIS_STACKALLOC(3,2)",
        "LUARIS_PRECHECK(function() return 7 end,7)",
        "return LUARIS_ENCSTR('x','bad',key)",
        "return LUARIS_ENCNUM(1,{})",
        "return 7 & 3",
        "return LUARIS_REWRITE(7) | 3",
        "local function f() LUARIS_ATTRIBUTES(ENCRYPT(7,7),INLINE()) return 1 end return f()",
    ] {
        let result = response(&invoke(&request(source)));
        assert_eq!(result["error"]["code"], "invalid_macro");
        assert_eq!(result["error"]["path"], "source");
    }
}

#[test]
fn onyx_global_and_nested_vm_selections_execute_through_the_protocol() {
    let source = r#"LUARIS_ATTRIBUTES(VM(NONE))
        local n=3
        local function outer(x)
            LUARIS_ATTRIBUTES(VM(ONYX),PRESET(FAST))
            local function native(y)
                LUARIS_ATTRIBUTES(VM(NONE))
                n=n+y
                local function opal(z) LUARIS_ATTRIBUTES(VM(OPAL)) n=n+z return n,nil end
                return opal
            end
            local sum=0
            for _,v in {1,2,3} do if v==2 then continue end sum+=v end
            return native(x),sum
        end
        local add,total=outer(4)
        assert(total==4 and add(5)==12)
        print(`mixed {n}%`)
    "#;
    let mut input = request(source);
    input["build"]["outputMode"] = json!("core");
    input["config"]["steps"] = json!([{"name":"bytecode_vm","settings":{
        "implementation":"onyx", "decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,
        "dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""
    }}]);
    let output = invoke(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let result = response(&output);
    assert!(
        result["warnings"].as_array().unwrap().is_empty(),
        "{}",
        result["warnings"]
    );
    let path =
        std::env::temp_dir().join(format!("luaris-mixed-protocol-{}.luau", std::process::id()));
    std::fs::write(&path, result["output"].as_str().unwrap()).unwrap();
    let executed = Command::new("luau.exe").arg(&path).output().unwrap();
    let _ = std::fs::remove_file(path);
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&executed.stdout).trim(),
        "mixed 12%"
    );
    input["source"] = json!("-- private_fixture_marker\ngoto missing");
    let rejected = response(&invoke(&input));
    assert_eq!(rejected["error"]["code"], "invalid_goto", "{rejected}");
    assert_eq!(rejected["error"]["path"], "source");
    assert!(rejected["error"]["message"].as_str().unwrap().contains("no visible label"));
    assert!(!rejected.to_string().contains("private_fixture_marker"));
}

#[test]
fn function_encryption_and_onyx_apply_with_a_vm() {
    // ENCRYPT seals the function's string and VM(ONYX) selects the security
    // profile; with a VM step enabled both apply without any "unimplemented"
    // warning, and the plaintext must not survive in the artifact.
    let mut input = request(
        "local function f() LUARIS_ATTRIBUTES(ENCRYPT(42,42),VM(ONYX)) return \"topsecret\" end\nprint(f())\n",
    );
    input["build"]["outputMode"] = Value::from("core");
    input["config"]["steps"] = json!([{ "name": "bytecode_vm", "settings": {
        "decoyBlockCount": 0, "poisonDecoys": false, "stateChaining": true,
        "dispatchLanes": 3, "sparseUpvalues": true, "antiEmulation": false,
        "revocationKey": "", "revocationSinkKey": ""
    } }]);
    let output = invoke(&input);
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = response(&output);
    assert!(
        json["warnings"].as_array().unwrap().is_empty(),
        "{}",
        json["warnings"]
    );
    assert!(
        !json["output"].as_str().unwrap().contains("topsecret"),
        "plaintext leaked"
    );
}

#[test]
fn encrypt_body_encryption_hides_the_body_and_stays_bounded() {
    // A capture-free local function with ENCRYPT + a VM step is body-encrypted:
    // its logic is sealed as an independent virtualized sub-program, so the
    // plaintext is absent, and the output stays bounded (a regression guard
    // against sealing the protected program as a per-byte table).
    let mut input = request(
        "local key = 1337\nlocal function secret(a, b) LUARIS_ATTRIBUTES(ENCRYPT(1337, key)) return a + b, \"marker_secret\" end\nreturn secret\n",
    );
    input["build"]["outputMode"] = Value::from("core");
    input["config"]["steps"] = json!([{ "name": "bytecode_vm", "settings": {
        "decoyBlockCount": 0, "poisonDecoys": false, "stateChaining": true,
        "dispatchLanes": 3, "sparseUpvalues": true, "antiEmulation": false,
        "revocationKey": "", "revocationSinkKey": ""
    } }]);
    let output = invoke(&input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = response(&output);
    let out = json["output"].as_str().unwrap();
    assert!(!out.contains("marker_secret"), "plaintext body leaked");
    assert!(!out.contains("return a + b"), "plaintext logic leaked");
    assert!(
        json["warnings"].as_array().unwrap().is_empty(),
        "{}",
        json["warnings"]
    );
    // Compare the same eight-family shell: this guards ENCRYPT's payload
    // representation rather than charging its function for every interpreter.
    let mut control=input.clone();
    control["source"]=json!(input["source"].as_str().unwrap().replace("LUARIS_ATTRIBUTES(ENCRYPT(1337, key)) ",""));
    let control_output=invoke(&control);
    assert!(control_output.status.success(),"{}",String::from_utf8_lossy(&control_output.stdout));
    let control_response=response(&control_output);
    let plain_bytes=control_response["output"].as_str().unwrap().len();
    assert!(
        out.len() < plain_bytes+120_000,
        "ENCRYPT added {} bytes above its {} byte VM shell",
        out.len().saturating_sub(plain_bytes),plain_bytes
    );
}

#[test]
fn encrypt_body_compiles_once_per_key_and_still_rejects_a_wrong_key() {
    // A body-encrypted function defined in a loop reuses its compiled program;
    // a different runtime key still authenticates and fails closed.
    let mut input = request(
        "local out = {}\nfor i = 1, 5 do\n  local key = i == 5 and 0 or 1337\n  local ok, value = pcall(function()\n    local function secret(a, b) LUARIS_ATTRIBUTES(ENCRYPT(1337, key)) return a + b end\n    return secret(i, 1)\n  end)\n  out[#out + 1] = tostring(ok) .. ':' .. tostring(value)\nend\nprint(table.concat(out, ','))\n",
    );
    input["build"]["outputMode"] = Value::from("core");
    input["config"]["steps"] = json!([{ "name": "bytecode_vm", "settings": {
        "decoyBlockCount": 0, "poisonDecoys": false, "stateChaining": true,
        "dispatchLanes": 3, "sparseUpvalues": true, "antiEmulation": false,
        "revocationKey": "", "revocationSinkKey": ""
    } }]);
    let json = response(&invoke(&input));
    assert_eq!(json["ok"], true, "{}", json["error"]);
    let output = json["output"].as_str().unwrap();
    let path = std::env::temp_dir().join(format!("luaris-encrypt-once-{}.luau", std::process::id()));
    let counted = format!("local loads=0\nlocal real=loadstring\nloadstring=function(...) loads+=1 return real(...) end\nlocal function run(...)\n{output}\nend\nrun()\nprint(loads)");
    std::fs::write(&path, counted).unwrap();
    let ran = Command::new("luau.exe").arg(&path).output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).replace("\r\n", "\n"),
        "true:2,true:3,true:4,true:5,false:LUARIS_ENCRYPT_AUTH\n1\n"
    );
}

#[test]
fn eight_family_startup_remains_bounded_without_payload_encryption() {
    let mut input=request("return 7");
    input["build"]["outputMode"]=json!("core");
    input["config"]["steps"]=json!([{"name":"bytecode_vm","settings":{
        "implementation":"mixed","decoyBlockCount":0,"poisonDecoys":false,"stateChaining":true,
        "dispatchLanes":3,"sparseUpvalues":true,"antiEmulation":false,"revocationKey":"","revocationSinkKey":""
    }}]);
    let output=invoke(&input);
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stdout));
    let result=response(&output);
    let bytes=result["output"].as_str().unwrap().len();
    assert!(bytes<300_000,"eight-family startup expanded to {bytes} bytes");
}

#[test]
fn unroll_expands_in_production_and_reports_retained_loops() {
    let mut input =
        request("for unique_index=1,3 do LUARIS_ATTRIBUTES(UNROLL()) print(unique_index) end\n");
    input["build"]["outputMode"] = Value::from("core");
    let output = invoke(&input);
    assert!(output.status.success());
    let json = response(&output);
    assert!(json["warnings"].as_array().unwrap().is_empty());
    assert!(!json["output"]
        .as_str()
        .unwrap()
        .contains("for unique_index"));
    input["source"] = Value::from(
        "for unique_index=1,unknown_limit do LUARIS_ATTRIBUTES(UNROLL(false)) print(unique_index) end\n",
    );
    let output = invoke(&input);
    assert!(output.status.success());
    let json = response(&output);
    assert!(json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap().contains("UNROLL retained")));
    assert!(json["output"]
        .as_str()
        .unwrap()
        .contains("for unique_index"));
}

#[test]
fn checked_attributes_fail_instead_of_silently_retaining_calls_or_loops() {
    for (source, attribute) in [
        ("local function f() LUARIS_ATTRIBUTES(INLINE()) return 1 end return f", "INLINE"),
        ("local function f(n) LUARIS_ATTRIBUTES(INLINE(true)) if n>0 then return f(n-1) end return 1 end return f(3)", "INLINE"),
        ("for i=1,unknown_limit do LUARIS_ATTRIBUTES(UNROLL()) print(i) end", "UNROLL"),
        ("for i=1,129 do LUARIS_ATTRIBUTES(UNROLL(true)) print(i) end", "UNROLL"),
        ("local function f() print(1) LUARIS_ATTRIBUTES(INLINE()) end f()", "INLINE"),
        ("LUARIS_ATTRIBUTES(UNROLL()) return 1", "UNROLL"),
    ] {
        let mut input = request(source);
        input["build"]["outputMode"] = json!("core");
        let output = invoke(&input);
        let result = response(&output);
        assert_eq!(result["error"]["code"], "invalid_macro", "{result}");
        assert!(result["error"]["message"].as_str().unwrap().contains(attribute));
        assert!(result.get("output").is_none());
        input["source"] = json!(source.replace(&format!("{attribute}()"), &format!("{attribute}(false)")).replace(&format!("{attribute}(true)"), &format!("{attribute}(false)")));
        let output = invoke(&input);
        let result = response(&output);
        assert!(output.status.success(), "{result}");
        assert!(!result["warnings"].as_array().unwrap().is_empty());
    }
    for attribute in ["INLINE", "UNROLL"] {
        for arguments in ["nil", "1", "'private-secret'", "true,false", "value"] {
            let marker = format!("LUARIS_ATTRIBUTES({attribute}({arguments}))");
            let source = if attribute == "INLINE" { format!("local function f() {marker} return 1 end print(f())") } else { format!("for i=1,3 do {marker} print(i) end") };
            let result = response(&invoke(&request(&source)));
            assert_eq!(result["error"]["code"], "invalid_macro", "{result}");
            assert!(!result.to_string().contains("private-secret"));
        }
    }
}

#[test]
fn function_presets_warn_when_the_build_has_no_vm() {
    let mut input =
        request("local function f() LUARIS_ATTRIBUTES(PRESET(FAST)) return 42 end\nprint(f())\n");
    input["build"]["outputMode"] = Value::from("core");
    let output = invoke(&input);
    assert!(output.status.success());
    let json = response(&output);
    assert!(json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning
            .as_str()
            .unwrap()
            .contains("require an enabled VM step")));
}

#[test]
fn reserved_macro_names_are_advisory_build_warnings() {
    let mut input =
        request("local LPH_CUSTOM = function(x) return x + 1 end\nprint(LPH_CUSTOM(41))\n");
    input["build"]["outputMode"] = Value::from("core");
    let output = invoke(&input);
    assert!(output.status.success());
    let json = response(&output);
    assert_eq!(json["ok"], true);
    let warnings = json["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0]
        .as_str()
        .unwrap()
        .contains("LPH_CUSTOM is declared as a local"));
    assert!(warnings[1]
        .as_str()
        .unwrap()
        .contains("LPH_CUSTOM is an unknown macro call"));
    assert!(json["output"].as_str().unwrap().contains("LPH_CUSTOM(41)"));
}

#[test]
fn json_protocol_is_end_to_end_deterministic_strict_and_bounded() {
    let valid = request("local value=40+2;print(value);return value");
    let first = invoke(&valid);
    let second = invoke(&valid);
    assert!(first.status.success());
    assert!(second.status.success());
    let first_json = response(&first);
    let second_json = response(&second);
    assert_eq!(first_json["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(first_json["ok"], true);
    assert_eq!(first_json["output"], second_json["output"]);
    assert_eq!(
        first_json["metrics"]["outputBytes"],
        first_json["output"].as_str().unwrap().len()
    );
    assert!(first_json["warnings"].is_array());

    let mut core = valid.clone();
    core["build"]["outputMode"] = Value::from("core");
    core["build"]["branding"] = Value::from(true);
    core["build"]["bloat"] = Value::from(true);
    core["build"]["decoyFacade"] = Value::from(true);
    core["build"]["loaderLayers"] = Value::from(3);
    let output = invoke(&core);
    assert!(output.status.success());
    let core_json = response(&output);
    assert_eq!(core_json["metrics"]["loaderLayers"], 0);
    assert_eq!(core_json["metrics"]["payloadPackCount"], 0);
    assert_eq!(core_json["metrics"]["stageMs"]["post"], 0.0);

    let mut optimize = valid.clone();
    optimize["source"] = Value::from("\u{feff}local x=1\r\nreturn x\r\n");
    optimize["build"]["outputMode"] = Value::from("optimize");
    optimize["build"]["sourceOptimization"] = Value::from("standard");
    let output = invoke(&optimize);
    assert!(output.status.success());
    let optimize_json = response(&output);
    assert_eq!(optimize_json["metrics"]["coreBytes"], 0);
    assert_eq!(optimize_json["metrics"]["stageMs"]["core"], 0.0);
    assert_eq!(optimize_json["metrics"]["stageMs"]["post"], 0.0);
    assert!(!optimize_json["output"].as_str().unwrap().contains('\r'));

    let mut wrong_protocol = valid.clone();
    wrong_protocol["protocolVersion"] = Value::from(PROTOCOL_VERSION - 1);
    let output = invoke(&wrong_protocol);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(response(&output)["error"]["code"], "protocol_mismatch");

    let mut stale_mapper = valid.clone();
    stale_mapper["build"]["typescriptLuaGenerator"] = Value::from(true);
    let output = invoke(&stale_mapper);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(response(&output)["error"]["code"], "invalid_request");

    let mut split_security_plan = valid.clone();
    split_security_plan["build"]["guardEnvironment"] = Value::from(true);
    split_security_plan["build"]["cleanupKey"] = Value::from("__macro_cleanup");
    split_security_plan["config"]["steps"] = json!([
        {
            "name": "anti_tamper",
            "settings": { "runtimeGuard": true, "useDebug": false }
        },
        {
            "name": "anti_executor",
            "settings": {
                "strength": "medium",
                "kickReason": "integrity",
                "heartbeat": false,
                "compatibilityMode": true,
                "instrumentationGuard": false,
                "httpSpyGuard": true,
                "cleanupKey": "__different_cleanup",
                "revocationKey": "",
                "revocationSinkKey": ""
            }
        }
    ]);
    let output = invoke(&split_security_plan);
    assert_eq!(output.status.code(), Some(2));
    let split_security_json = response(&output);
    assert_eq!(split_security_json["error"]["code"], "unsupported_config");
    assert_eq!(split_security_json["error"]["path"], "build.cleanupKey");

    let mut invalid_mode = valid.clone();
    invalid_mode["build"]["outputMode"] = Value::from("legacy");
    let output = invoke(&invalid_mode);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(response(&output)["error"]["code"], "invalid_request");

    let mut invalid_layers = valid;
    invalid_layers["build"]["loaderLayers"] = Value::from(4);
    let output = invoke(&invalid_layers);
    assert_eq!(output.status.code(), Some(2));
    let invalid_layers_json = response(&output);
    assert_eq!(invalid_layers_json["error"]["code"], "unsupported_config");
    assert_eq!(invalid_layers_json["error"]["path"], "build.loaderLayers");

    let over_limit_source = "a".repeat(12 * 1024 * 1024 + 1);
    let output = invoke(&request(&over_limit_source));
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(response(&output)["error"]["code"], "source_too_large");
}
