//! Check aggregate native local allocation after VM lowering, before packing.
//! VM registers stored in tables do not consume native local slots. Separate
//! lexical blocks and functions have separate lifetimes; summing an entire
//! source file would reject valid, sequential stack allocations.
use std::sync::{Arc, Mutex};

use luaris_ast::Transform;
use full_moon::{
    ast::{
        luau::{ConstAssignment, ConstFunction, TypeFunction, TypeInfo},
        Ast, Block, FunctionBody, FunctionDeclaration, GenericFor, LocalAssignment, LocalFunction,
        NumericFor, Parameter,
    },
    node::Node,
    visitors::Visitor,
};

const LOCAL_LIMIT: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetError {
    pub active_locals: usize,
    pub source_line: Option<usize>,
}

/// A final core pass. Oversized native function bindings are compacted without
/// boxing scalar stack allocations. The caller must inspect the result before
/// returning or packing its output; no customer code is executed for validation.
pub struct NativeBudget {
    pub lua51: bool,
    pub result: Arc<Mutex<Option<BudgetError>>>,
}

impl Transform for NativeBudget {
    fn name(&self) -> &'static str {
        "native_allocation_budget"
    }
    fn apply(&self, ast: Ast) -> Ast {
        let (ast, error) = if check(&ast, self.lua51).is_some() {
            let packed = crate::proxify_locals::pack_native_function_bindings(ast);
            let error = check(&packed, self.lua51);
            (packed, error)
        } else {
            (ast, None)
        };
        *self.result.lock().expect("native budget result") = error;
        ast
    }
}

#[derive(Default)]
struct Frame {
    active: usize,
    blocks: Vec<usize>,
}

struct Checker {
    lua51: bool,
    frames: Vec<Frame>,
    method: bool,
    types: usize,
    error: Option<BudgetError>,
}

impl Checker {
    fn add(&mut self, count: usize, node: &impl Node) {
        let frame = self.frames.last_mut().expect("native frame");
        frame.active += count;
        if frame.active > LOCAL_LIMIT && self.types == 0 && self.error.is_none() {
            self.error = Some(BudgetError {
                active_locals: frame.active,
                source_line: luaris_ast::source_map::line(node),
            });
        }
    }
    fn remove(&mut self, count: usize) {
        self.frames.last_mut().expect("native frame").active -= count;
    }
}

impl Visitor for Checker {
    fn visit_block(&mut self, _: &Block) {
        let frame = self.frames.last_mut().unwrap();
        frame.blocks.push(frame.active);
    }
    fn visit_block_end(&mut self, _: &Block) {
        let frame = self.frames.last_mut().unwrap();
        frame.active = frame.blocks.pop().expect("native block");
    }
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        self.method = node.name().method_name().is_some();
    }
    fn visit_function_body(&mut self, node: &FunctionBody) {
        let count = node
            .parameters()
            .iter()
            .filter(|p| matches!(p, Parameter::Name(_)) || self.lua51)
            .count()
            + usize::from(std::mem::take(&mut self.method));
        self.frames.push(Frame::default());
        self.add(count, node);
    }
    fn visit_function_body_end(&mut self, _: &FunctionBody) {
        self.frames.pop().expect("native function");
    }
    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        self.add(node.names().len(), node);
    }
    fn visit_const_assignment(&mut self, node: &ConstAssignment) {
        self.add(node.names().len(), node);
    }
    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.add(1, node);
    }
    fn visit_const_function(&mut self, node: &ConstFunction) {
        self.add(1, node);
    }
    fn visit_numeric_for(&mut self, node: &NumericFor) {
        // Lua 5.1 represents the index, limit and step as hidden locals.
        // Luau reserves registers for them but counts only the named binding
        // against the local-variable limit.
        self.add(if self.lua51 { 4 } else { 1 }, node);
    }
    fn visit_numeric_for_end(&mut self, _: &NumericFor) {
        self.remove(if self.lua51 { 4 } else { 1 });
    }
    fn visit_generic_for(&mut self, node: &GenericFor) {
        self.add(node.names().len() + if self.lua51 { 3 } else { 0 }, node);
    }
    fn visit_generic_for_end(&mut self, node: &GenericFor) {
        self.remove(node.names().len() + if self.lua51 { 3 } else { 0 });
    }
    fn visit_type_info(&mut self, _: &TypeInfo) {
        self.types += 1;
    }
    fn visit_type_info_end(&mut self, _: &TypeInfo) {
        self.types -= 1;
    }
    fn visit_type_function(&mut self, _: &TypeFunction) {
        self.types += 1;
    }
    fn visit_type_function_end(&mut self, _: &TypeFunction) {
        self.types -= 1;
    }
}

pub fn check(ast: &Ast, lua51: bool) -> Option<BudgetError> {
    let mut checker = Checker {
        lua51,
        frames: vec![Frame::default()],
        method: false,
        types: 0,
        error: None,
    };
    checker.visit_ast(ast);
    checker.error
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locals(count: usize) -> String {
        format!(
            "local {}\n",
            (0..count)
                .map(|i| format!("x{i}"))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
    fn overflow(source: &str, lua51: bool) -> bool {
        check(&luaris_ast::parse(source).unwrap(), lua51).is_some()
    }

    #[test]
    fn tracks_active_scopes_instead_of_total_declarations() {
        assert!(!overflow(&locals(200), false));
        assert!(overflow(&locals(201), false));
        let block = locals(150);
        assert!(!overflow(&format!("do {block} end do {block} end"), false));
        assert!(overflow(&format!("{block} do {} end", locals(51)), false));
        assert!(!overflow(
            &format!("{} local function child() {block} end", locals(199)),
            false
        ));
    }

    #[test]
    fn counts_parameters_self_and_target_specific_hidden_locals() {
        let params = (0..200)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(!overflow(&format!("function f({params}) end"), false));
        assert!(overflow(&format!("function t:f({params}) end"), false));
        assert!(!overflow(&format!("function f({params},...) end"), false));
        assert!(overflow(&format!("function f({params},...) end"), true));
        let source = format!("{} for i=1,1 do end", locals(197));
        assert!(!overflow(&source, false));
        assert!(overflow(&source, true));
        assert!(!overflow(
            &format!(
                "{} for i=1,1 do end for k,v in pairs({{}}) do end",
                locals(195)
            ),
            true
        ));
    }

    #[test]
    fn counts_const_bindings_and_preserves_repeat_lifetimes() {
        assert!(overflow(&format!("{} const last=1", locals(200)), false));
        assert!(overflow(
            &format!("{} const function last() end", locals(200)),
            false
        ));
        assert!(overflow(
            &format!("{} repeat local last=1 until true", locals(200)),
            false
        ));
        assert!(!overflow(
            &format!("repeat {} until true {}", locals(200), locals(200)),
            false
        ));
    }

    #[test]
    fn compacts_native_function_bindings_but_keeps_scalar_slots() {
        let mut source = locals(180);
        source.push_str("x0=9\n");
        for i in 0..35 {
            source.push_str(&format!(
                "local function f{i}(x) if x==0 then return x0,nil end return f{i}(x-1) end\n"
            ));
        }
        source.push_str("x0=12 local a,b=f0(3) assert(a==12 and b==nil) f0=f1 assert(f0(2)==12) print('native-pack-ok')");
        let result = Arc::new(Mutex::new(None));
        let ast = NativeBudget {
            lua51: false,
            result: result.clone(),
        }
        .apply(luaris_ast::parse(&source).unwrap());
        assert!(result.lock().unwrap().is_none());
        assert_eq!(
            ast.nodes()
                .stmts()
                .filter_map(|s| if let full_moon::ast::Stmt::LocalAssignment(s) = s {
                    Some(s.names().len())
                } else {
                    None
                })
                .sum::<usize>(),
            183
        );
        let path =
            std::env::temp_dir().join(format!("luaris-native-pack-{}.lua", std::process::id()));
        std::fs::write(&path, ast.to_string()).unwrap();
        let output = std::process::Command::new("luau.exe")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "native-pack-ok"
        );
        std::fs::remove_file(path).unwrap();
    }
}
