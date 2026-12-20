use super::*;
use crate::{
    constant_array::{ConstantArray, ConstantArrayConfig},
    onyx_vm::language::tests::execute,
};
use luaris_ast::Transform;

#[test]
fn constructor_scalars_are_bounded_hygienic_and_preserve_each_native_type() {
    let seed = 991;
    let collision = NameGen::new(seed ^ 0x5459_5045_5343_414c, Default::default()).fresh();
    let source = format!(
        r#"local {collision}=17
return (function()
 return function(a)
  return type(a)=="number",type({{}})=="table",type('x')=="string",type(print)=="function",{collision}
 end
end)()"#
    );
    let ast = luaris_ast::parse(&source).unwrap();
    let first = luaris_ast::print(&bind_runtime_type_literals(ast, seed));
    assert_eq!(
        first,
        luaris_ast::print(&bind_runtime_type_literals(
            luaris_ast::parse(&source).unwrap(),
            seed
        ))
    );
    assert_ne!(
        first,
        luaris_ast::print(&bind_runtime_type_literals(
            luaris_ast::parse(&source).unwrap(),
            seed + 1
        ))
    );
    for lua51 in [false, true] {
        assert_eq!(
            execute(
                &format!("local f=(function() {first} end)() return f(9)"),
                lua51
            ),
            execute("return true,true,true,true,17", lua51)
        );
    }
}

#[test]
fn sentinel_initializers_still_receive_constant_array_and_customer_strings_are_not_cached() {
    let secret = "SENTINEL_CUSTOMER_SECRET_VALUE_1234";
    let source = format!(
        r#"__sentinel_decodes=0
local a=(function() return function(v) return type(v)=="number",type({{}})=="table","{secret}" end end)()
local b=(function() return function(v) return type(v)=="number",type({{}})=="table","{secret}" end end)()
local total=0
for i=1,100 do local x,y,s=a(i) assert(x and y) total=total+#s local p,q,t=b(i) assert(p and q) total=total+#t end
return total,__sentinel_decodes"#
    );
    let config = ConstantArrayConfig {
        threshold: 1.0,
        strings_only: true,
        local_wrapper_count: 0,
        ..Default::default()
    };
    let pass = ConstantArray::with_config(73, config).unwrap();
    let baseline = luaris_ast::print(&pass.apply(luaris_ast::parse(&source).unwrap()));
    let hoisted = bind_runtime_type_literals(luaris_ast::parse(&source).unwrap(), 73);
    let output = luaris_ast::print(&pass.apply(hoisted));
    assert!(
        !output.contains(secret),
        "customer bytes must remain in the protected pool"
    );
    assert_eq!(baseline.matches("return function(_s)").count(), 1);
    assert_eq!(output.matches("return function(_s)").count(), 1);
    let count = |text: String| {
        text.replace(
            "return function(_s)",
            "return function(_s) __sentinel_decodes=__sentinel_decodes+1 ",
        )
    };
    let baseline = count(baseline);
    let output = count(output);
    for lua51 in [false, true] {
        assert_eq!(
            execute(&baseline, lua51),
            execute(&format!("return {},600", secret.len() * 200), lua51)
        );
        // Four protected compiler type initializers, plus one customer-secret
        // materialization per real call. Reader authentication/resealing still
        // runs; no customer plaintext cache is introduced by the optimization.
        assert_eq!(
            execute(&output, lua51),
            execute(&format!("return {},204", secret.len() * 200), lua51)
        );
    }
}

#[test]
fn non_type_literals_and_sibling_constructor_scopes_remain_separate() {
    let source = r#"local first=(function() return function() return 'number','DO_NOT_HOIST_CUSTOMER_LITERAL' end end)()
local second=(function() return function() return 'number','DO_NOT_HOIST_CUSTOMER_LITERAL' end end)()
return first(),second()"#;
    let output = luaris_ast::print(&bind_runtime_type_literals(
        luaris_ast::parse(source).unwrap(),
        334462,
    ));
    assert_eq!(output.matches("DO_NOT_HOIST_CUSTOMER_LITERAL").count(), 2);
    for lua51 in [false, true] {
        assert_eq!(execute(&output, lua51), execute(source, lua51));
    }
}
