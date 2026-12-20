//! Track source statements in native VM cases without wrapping individual
//! expressions (which would truncate multiple results or reorder evaluation).
use luaris_ast::{parse, source_map};
use full_moon::ast::{Block, ElseIf, Expression, FunctionBody, GenericFor, If, LastStmt, NumericFor, Repeat, Stmt, While};
use full_moon::visitors::{VisitMut, VisitorMut};

struct Mark<'a> {
    cursor: &'a str,
    set: &'a str,
    functions: usize,
    opaque_function: Option<FunctionBody>,
    loops: Vec<Option<usize>>,
    count: usize,
}
impl Mark<'_> {
    fn assignment(&mut self, line: usize) -> Stmt {
        self.count += 1;
        parse(&format!("{}[1]={line}\n", self.cursor)).expect("source cursor assignment")
            .nodes().stmts().next().unwrap().clone()
    }
    fn condition(&mut self, expression: Expression) -> Expression {
        let Some(line) = source_map::line(&expression) else { return expression; };
        self.count += 1;
        let ast = parse(&format!("return {}({line}) and (\n{}\n)", self.set, expression)).expect("source condition cursor");
        let Some(LastStmt::Return(ret)) = ast.nodes().last_stmt() else { unreachable!() };
        ret.returns().iter().next().unwrap().clone()
    }
}
impl VisitorMut for Mark<'_> {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        self.functions += 1;
        self.opaque_function = Some(body);
        // Nested functions own their cursors; do not walk their generated VMs again.
        FunctionBody::new()
    }
    fn visit_function_body_end(&mut self, _: FunctionBody) -> FunctionBody {
        self.functions -= 1;
        self.opaque_function.take().expect("opaque source-error function")
    }
    fn visit_if_end(&mut self, node: If) -> If {
        if self.functions > 0 { return node; }
        let condition = self.condition(node.condition().clone()); node.with_condition(condition)
    }
    fn visit_else_if_end(&mut self, node: ElseIf) -> ElseIf {
        if self.functions > 0 { return node; }
        let condition = self.condition(node.condition().clone()); node.with_condition(condition)
    }
    fn visit_while(&mut self, node: While) -> While {
        if self.functions == 0 { self.loops.push(source_map::line(&node)); } node
    }
    fn visit_while_end(&mut self, node: While) -> While {
        if self.functions > 0 { return node; }
        self.loops.pop(); let condition = self.condition(node.condition().clone()); node.with_condition(condition)
    }
    fn visit_repeat(&mut self, node: Repeat) -> Repeat {
        if self.functions == 0 { self.loops.push(source_map::line(node.until())); } node
    }
    fn visit_repeat_end(&mut self, node: Repeat) -> Repeat {
        if self.functions > 0 { return node; }
        self.loops.pop(); let condition = self.condition(node.until().clone()); node.with_until(condition)
    }
    fn visit_numeric_for(&mut self, node: NumericFor) -> NumericFor {
        if self.functions == 0 { self.loops.push(source_map::line(&node)); } node
    }
    fn visit_numeric_for_end(&mut self, node: NumericFor) -> NumericFor {
        if self.functions == 0 { self.loops.pop(); } node
    }
    fn visit_generic_for(&mut self, node: GenericFor) -> GenericFor {
        if self.functions == 0 { self.loops.push(source_map::line(&node)); } node
    }
    fn visit_generic_for_end(&mut self, node: GenericFor) -> GenericFor {
        if self.functions > 0 { return node; }
        let line = self.loops.pop().flatten();
        if let Some(line) = line {
            if node.block().last_stmt().is_none() {
                let mut stmts = node.block().stmts_with_semicolon().cloned().collect::<Vec<_>>();
                stmts.push((self.assignment(line), None));
                let block = Block::new().with_stmts(stmts);
                return node.with_block(block);
            }
        }
        node
    }
    fn visit_block_end(&mut self, block: Block) -> Block {
        if self.functions > 0 { return block; }
        let (statements, last) = crate::util::take_block_statements(block);
        let mut stmts = Vec::new();
        for (stmt, semi) in statements {
            // Type declarations have no runtime effects or error locations.
            if !matches!(stmt, Stmt::TypeDeclaration(_) | Stmt::ExportedTypeDeclaration(_) | Stmt::TypeFunction(_) | Stmt::ExportedTypeFunction(_)) {
                if let Some(line) = source_map::line(&stmt) { stmts.push((self.assignment(line), None)); }
            }
            stmts.push((stmt, semi));
        }
        if let Some((last, _)) = &last {
            let line = if matches!(last, LastStmt::Continue(_)) { self.loops.last().copied().flatten() } else { source_map::line(last) };
            if let Some(line) = line { stmts.push((self.assignment(line), None)); }
        }
        Block::new().with_stmts(stmts).with_last_stmt(last)
    }
}

pub(crate) fn instrument(block: Block, cursor: &str, set: &str) -> (Block, bool) {
    let mut visitor = Mark { cursor, set, functions: 0, opaque_function: None, loops: Vec::new(), count: 0 };
    let block = block.visit_mut(&mut visitor);
    (block, visitor.count > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minify::Minify;
    use luaris_ast::{print, Transform};

    #[test]
    fn cursor_insertion_keeps_owned_statements_captures_and_semicolons() {
        let source = "local base=7;\nlocal function make(value)\n return function(...) return value,... end\nend;\nlocal result=make(base);\nreturn result(nil,false); -- trailing trivia\n";
        let _scope = source_map::Scope::enter(source);
        let ast = source_map::mark_original(parse(source).unwrap());
        let (block, changed) = instrument(ast.nodes().clone(), "cursor", "set_cursor");
        assert!(changed);
        let statements = block.stmts_with_semicolon().collect::<Vec<_>>();
        assert_eq!(statements.len(), 7);
        for (index, original) in ast.nodes().stmts_with_semicolon().enumerate() {
            assert_eq!(statements[index * 2 + 1], original);
        }
        assert_eq!(block.last_stmt_with_semicolon(), ast.nodes().last_stmt_with_semicolon());
        for (index, line) in [1, 2, 5, 6].into_iter().enumerate() {
            assert_eq!(statements[index * 2].0.to_string().trim(), format!("cursor[1]={line}"));
        }
    }

    #[test]
    fn tight_conditions_remain_valid_after_instrumentation_and_minification() {
        for source in [
            "if(true)then local x=1 elseif(false)then local x=2 end",
            "while(false)do break end",
            "repeat local x=1 until(true)",
            "for key,value in pairs({})do local x=value end",
        ] {
            let _scope = source_map::Scope::enter(source);
            let ast = source_map::mark_original(parse(source).unwrap());
            let (block, changed) = instrument(ast.nodes().clone(), "cursor", "set_cursor");
            assert!(changed);
            let output = print(&source_map::strip(Minify.apply(ast.with_nodes(block))));
            assert!(parse(&output).is_ok(), "instrumented condition must parse: {output}");
        }
    }
}
