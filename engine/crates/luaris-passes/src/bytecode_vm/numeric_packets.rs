//! Preserve numeric decomposition while authenticating one compound VM opcode.
//! Only literal-only arithmetic qualifies: it cannot call customer metamethods,
//! yield, mutate a capture, or observe an intermediate register write.
use super::*;

fn unwrap(expression: &Expression) -> &Expression {
    match expression {
        Expression::Parentheses { expression, .. } => unwrap(expression),
        _ => expression,
    }
}

fn literal(expression: &Expression) -> Option<String> {
    match unwrap(expression) {
        Expression::Number(token) => Some(token.token().to_string()),
        _ => None,
    }
}

fn numeric(expression: &Expression, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    match unwrap(expression) {
        Expression::Number(_) => true,
        Expression::UnaryOperator {
            unop: UnOp::Minus(_),
            expression,
        } => numeric(expression, depth + 1),
        Expression::BinaryOperator { lhs, binop, rhs }
            if matches!(
                binop,
                BinOp::Plus(_) | BinOp::Minus(_) | BinOp::Star(_) | BinOp::Caret(_)
            ) =>
        {
            numeric(lhs, depth + 1) && numeric(rhs, depth + 1)
        }
        _ => false,
    }
}

fn subtraction(expression: &Expression) -> Option<(String, String)> {
    let Expression::BinaryOperator {
        lhs,
        binop: BinOp::Minus(_),
        rhs,
    } = unwrap(expression)
    else {
        return None;
    };
    Some((literal(lhs)?, literal(rhs)?))
}

impl Compiler {
    pub(super) fn numeric_packet(&mut self, expression: &Expression, dst: usize) -> Option<bool> {
        // Keep loop literals visible to hoist_numeric_loop_constants. Hiding
        // those LOADKs in a packet would decode them again on every iteration.
        if !self.loops.is_empty() {
            return Some(false);
        }
        if let Some((left, right)) = subtraction(expression) {
            let left = self.konst(left);
            let right = self.konst(right);
            self.emit(LITERAL_SUBTRACT, dst as i64, left as i64, right as i64, 0);
            return Some(true);
        }
        if let Expression::BinaryOperator {
            lhs,
            binop: BinOp::Plus(_),
            rhs,
        } = unwrap(expression)
        {
            if let (
                Expression::BinaryOperator {
                    lhs: value,
                    binop: BinOp::Star(_),
                    rhs: base,
                },
                Some((left, right)),
            ) = (unwrap(lhs), subtraction(rhs))
            {
                if let Some(base) = literal(base).filter(|_| numeric(value, 0)) {
                    self.expr(value, dst)?;
                    let base = self.konst(base);
                    let left = self.konst(left);
                    let right = self.konst(right);
                    self.emit(
                        RADIX_ACCUMULATE,
                        dst as i64,
                        base as i64,
                        left as i64,
                        right as i64,
                    );
                    return Some(true);
                }
            }
        }
        if let Expression::BinaryOperator {
            lhs: value,
            binop: BinOp::Star(_),
            rhs,
        } = unwrap(expression)
        {
            if let Expression::BinaryOperator {
                lhs: base,
                binop: BinOp::Caret(_),
                rhs: exponent,
            } = unwrap(rhs)
            {
                let (exponent, negative) = match unwrap(exponent) {
                    Expression::UnaryOperator {
                        unop: UnOp::Minus(_),
                        expression,
                    } => (literal(expression), 1),
                    _ => (literal(exponent), 0),
                };
                if let (Some(base), Some(exponent)) = (literal(base), exponent) {
                    if numeric(value, 0) {
                        self.expr(value, dst)?;
                        let base = self.konst(base);
                        let exponent = self.konst(exponent);
                        self.emit(
                            LITERAL_POWER_SCALE,
                            dst as i64,
                            base as i64,
                            exponent as i64,
                            negative,
                        );
                        return Some(true);
                    }
                }
            }
        }
        Some(false)
    }
}
