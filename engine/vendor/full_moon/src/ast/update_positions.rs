use std::fmt::{self, Write};

use crate::{
    ast::Ast,
    tokenizer::{Position, Token, TokenKind, TokenReference},
    visitors::VisitorMut,
};

#[derive(Default)]
struct UpdatePositionsRewriter {
    start_position: Position,
    next_is_new_line: bool,
}

impl UpdatePositionsRewriter {
    fn begin_new_line(&mut self) {
        self.next_is_new_line = false;
        self.start_position.line = self
            .start_position
            .line
            .checked_add(1)
            .expect("source line exceeds 32-bit position range");
        self.start_position.character = 1;
    }

    fn update_token(&mut self, token: &mut Token) {
        token.start_position = self.start_position;
        if token.token_kind() != TokenKind::Eof {
            write!(self, "{token}").expect("updating source coordinates");
        }
        token.end_position = self.start_position;
        if self.next_is_new_line {
            self.begin_new_line();
        }
    }
}

impl Write for UpdatePositionsRewriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            if self.next_is_new_line {
                self.begin_new_line();
            }
            if character == '\n' {
                self.next_is_new_line = true;
            } else {
                self.start_position.character = self
                    .start_position
                    .character
                    .checked_add(1)
                    .expect("source character exceeds 32-bit position range");
            }
            self.start_position.bytes = self
                .start_position
                .bytes
                .checked_add(character.len_utf8() as u32)
                .expect("source byte offset exceeds 32-bit position range");
        }
        Ok(())
    }
}

impl VisitorMut for UpdatePositionsRewriter {
    fn visit_token_reference(&mut self, mut reference: TokenReference) -> TokenReference {
        let data = &mut *reference.data;
        for token in &mut data.leading_trivia {
            self.update_token(token);
        }
        self.update_token(&mut data.token);
        for token in &mut data.trailing_trivia {
            self.update_token(token);
        }
        reference
    }
}

impl Ast {
    /// Will update the positions of all the tokens in the tree
    /// Necessary if you are both mutating the tree and need the positions of the tokens
    pub fn update_positions(self) -> Self {
        let mut rewriter = UpdatePositionsRewriter {
            start_position: Position {
                bytes: 0,
                character: 1,
                line: 1,
            },

            ..Default::default()
        };

        rewriter.visit_ast(self)
    }
}

#[cfg(test)]
mod tests {
    use crate::{node::Node, parse};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_update_positions_validity() {
        let ast = parse("local foo = 1\nlocal bar = 2").unwrap();
        let old_positions: Vec<_> = ast
            .tokens()
            .map(|token| (token.start_position(), token.end_position()))
            .collect();
        let ast = ast.update_positions();
        assert_eq!(
            old_positions,
            ast.tokens()
                .map(|token| (token.start_position(), token.end_position()))
                .collect::<Vec<_>>(),
        );
    }
}
