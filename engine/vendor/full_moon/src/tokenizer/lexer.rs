use crate::{ast::LuaVersion, tokenizer::StringLiteralQuoteType, version_switch, ShortString};

use super::{
    Position, Symbol, Token, TokenReference, TokenType, TokenizerError, TokenizerErrorType,
};

#[cfg(feature = "luau")]
use super::{interpolated_strings, InterpolatedStringKind};

/// A lexer, which will produce a stream of tokens from a source string.
/// If you just want to create an [`Ast`](crate::ast::Ast) from a string, you want to use
/// [`parse`](crate::parse) instead.
pub struct Lexer<S = Box<str>> {
    pub(crate) source: LexerSource<S>,
    sent_eof: bool,

    next_token: Option<LexerResult<TokenReference>>,
    peek_token: Option<LexerResult<TokenReference>>,

    #[cfg(feature = "luau")]
    pub(crate) brace_stack: Vec<interpolated_strings::BraceType>,

    /// The Lua version(s) to parse for.
    pub lua_version: LuaVersion,
}

impl Lexer {
    /// Creates a new Lexer from the given source string and Lua version(s).
    pub fn new(source: &str, lua_version: LuaVersion) -> Self {
        Self::new_lazy(source, lua_version).prime()
    }

    /// Creates an owning lexer without processing the first token.
    pub fn new_lazy(source: &str, lua_version: LuaVersion) -> Self {
        Self::from_source(Box::from(source), lua_version)
    }

    /// Tokenizes an existing UTF-8 buffer without copying the source.
    pub fn borrowed(source: &str, lua_version: LuaVersion) -> Lexer<&str> {
        Lexer::from_source(source, lua_version).prime()
    }
}

impl<S: AsRef<str>> Lexer<S> {
    fn prime(mut self) -> Self {
        self.next_token = self.process_first_with_trivia();
        self.peek_token = self.process_next_with_trivia();
        self
    }

    pub(crate) fn from_source(source: S, lua_version: LuaVersion) -> Self {
        Self {
            source: LexerSource::new(source),
            sent_eof: false,

            next_token: None,
            peek_token: None,

            #[cfg(feature = "luau")]
            brace_stack: Vec::new(),

            lua_version,
        }
    }

    /// Returns the current token.
    pub fn current(&self) -> Option<&LexerResult<TokenReference>> {
        self.next_token.as_ref()
    }

    /// Returns the next token.
    pub fn peek(&self) -> Option<&LexerResult<TokenReference>> {
        self.peek_token.as_ref()
    }

    // Bounded parser lookahead without copying the source buffer or changing
    // the two-token stream. Used only to distinguish ::label:: from a cast.
    pub(crate) fn peek_following(&mut self, count: usize) -> Vec<LexerResult<TokenReference>> {
        let position = self.source.lexer_position;
        let sent_eof = self.sent_eof;
        #[cfg(feature = "luau")]
        let braces = self.brace_stack.clone();
        let tokens = std::iter::from_fn(|| self.process_next_with_trivia()).take(count).collect();
        self.source.lexer_position = position;
        self.sent_eof = sent_eof;
        #[cfg(feature = "luau")]
        { self.brace_stack = braces; }
        tokens
    }

    /// Consumes the current token and returns the next token.
    pub fn consume(&mut self) -> Option<LexerResult<TokenReference>> {
        let next = self.next_token.take()?;
        self.next_token = self.peek_token.take();
        self.peek_token = self.process_next_with_trivia();
        Some(next)
    }

    /// Returns a vector of all tokens left in the source string.
    pub fn collect(self) -> LexerResult<Vec<Token>> {
        let mut tokens = Vec::new();
        let mut lexer = self;
        let mut errors = Vec::new();

        while let Some(token_reference) = lexer.consume() {
            let token_reference = match token_reference {
                LexerResult::Ok(token_reference) => token_reference,

                LexerResult::Recovered(token_reference, mut new_errors) => {
                    errors.append(&mut new_errors);
                    token_reference
                }

                LexerResult::Fatal(mut new_errors) => {
                    errors.append(&mut new_errors);
                    continue;
                }
            };

            tokens.extend(token_reference.data.leading_trivia.into_vec());
            tokens.push(token_reference.data.token);
            tokens.extend(token_reference.data.trailing_trivia.into_vec());
        }

        LexerResult::new(tokens, errors)
    }

    fn create(
        &self,
        start_position: Position,
        token_type: TokenType,
    ) -> Option<LexerResult<Token>> {
        Some(LexerResult::Ok(Token {
            token_type,
            start_position,
            end_position: self.source.position(),
        }))
    }

    fn create_recovered(
        &self,
        start_position: Position,
        token_type: TokenType,
        errors: Vec<TokenizerError>,
    ) -> Option<LexerResult<Token>> {
        Some(LexerResult::new(
            Token {
                token_type,
                start_position,
                end_position: self.source.position(),
            },
            errors,
        ))
    }

    fn process_next_with_trivia(&mut self) -> Option<LexerResult<TokenReference>> {
        let mut leading_trivia = Vec::new();
        let mut errors: Option<Vec<TokenizerError>> = None;

        let nontrivial_token = loop {
            match self.process_next()? {
                LexerResult::Ok(token) if token.token_type().is_trivia() => {
                    leading_trivia.push(token);
                }

                LexerResult::Ok(token) => {
                    break token;
                }

                LexerResult::Fatal(error) => {
                    return Some(LexerResult::Fatal(error));
                }

                LexerResult::Recovered(token, mut new_errors) => {
                    if let Some(errors) = errors.as_mut() {
                        errors.append(&mut new_errors);
                    } else {
                        errors = Some(new_errors);
                    }

                    if token.token_type().is_trivia() {
                        leading_trivia.push(token);
                    } else {
                        break token;
                    }
                }
            }
        };

        let trailing_trivia = self.collect_trailing_trivia();
        let token = TokenReference::new(leading_trivia, nontrivial_token, trailing_trivia);

        if let Some(errors) = errors {
            Some(LexerResult::Recovered(token, errors))
        } else {
            Some(LexerResult::Ok(token))
        }
    }

    fn process_first_with_trivia(&mut self) -> Option<LexerResult<TokenReference>> {
        if self.source.current() == Some('#') && self.source.peek() == Some('!') {
            let start_position = self.source.position();
            let len = self.source.rest().find('\n').unwrap_or(self.source.rest().len());
            self.source.advance_to(self.source.lexer_position.index + len);
            let line = self.source.text_since(start_position);

            let end_position = self.source.position();

            let shebang = Token {
                token_type: TokenType::Shebang { line: line.into() },
                start_position,
                end_position,
            };

            // rewrite todo: handle LexerResult better here
            if let Some(LexerResult::Ok(mut token_reference)) = self.process_next_with_trivia() {
                let mut leading = std::mem::take(&mut token_reference.data.leading_trivia).into_vec();
                leading.insert(0, shebang);
                token_reference.data.leading_trivia = leading.into_boxed_slice();
                return Some(LexerResult::Ok(token_reference));
            }
        }

        self.process_next_with_trivia()
    }

    fn collect_trailing_trivia(&mut self) -> Vec<Token> {
        let mut trailing_trivia = Vec::new();

        loop {
            let sent_eof = self.sent_eof;
            let start_position: LexerPosition = self.source.lexer_position;

            // All things that can start trivia, so we can avoid when something definitely can't
            if matches!(
                self.source.current(),
                Some('\n' | '\r' | '\t' | '#' | '-' | ' ')
            ) {
                if let Some(LexerResult::Ok(token)) = self.process_next() {
                    if token.token_type().is_trivia() {
                        // Take all trivia up to and including the newline character. If we see a newline character
                        // we should break once we have taken it in.
                        let should_break =
                            if let TokenType::Whitespace { ref characters } = token.token_type() {
                                // Use contains in order to tolerate \r\n line endings and mixed whitespace tokens
                                characters.contains('\n')
                            } else {
                                false
                            };

                        trailing_trivia.push(token);

                        if should_break {
                            break;
                        }

                        continue;
                    }
                }
            }

            self.source.lexer_position = start_position;
            self.sent_eof = sent_eof;
            break;
        }

        trailing_trivia
    }

    /// Processes and returns the next token in the source string, ignoring trivia.
    pub fn process_next(&mut self) -> Option<LexerResult<Token>> {
        let start_position = self.source.position();

        let Some(next) = self.source.next() else {
            if self.sent_eof {
                return None;
            } else {
                self.sent_eof = true;
                return self.create(start_position, TokenType::Eof);
            }
        };

        match next {
            initial if is_identifier_start(initial) => {
                let tail = self.source.rest().bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
                self.source.advance_columns(tail);
                let identifier = self.source.text_since(start_position);

                self.create(
                    start_position,
                    // Lurath mixed grammar: Luau permits `goto` identifiers.
                    // Recognize a jump contextually in parse_stmt instead.
                    if identifier == "goto" && self.lua_version.has_luau() {
                        TokenType::Identifier { identifier: ShortString::from(identifier) }
                    } else if let Some(symbol) = Symbol::from_str(identifier, self.lua_version) {
                        TokenType::Symbol { symbol }
                    } else {
                        TokenType::Identifier {
                            identifier: ShortString::from(identifier),
                        }
                    },
                )
            }

            ' ' | '\t' | '\r' => {
                let horizontal = self.source.rest().bytes().take_while(|b| matches!(b, b' ' | b'\t')).count();
                self.source.advance_columns(horizontal);
                if self.source.rest().starts_with("\r\n") {
                    self.source.next();
                }
                // The token ends on the old line even when its final LF advances the cursor.
                let mut end_position = self.source.position();
                if self.source.consume('\n') {
                    end_position.bytes = self.source.position().bytes;
                }

                Some(LexerResult::Ok(Token {
                    token_type: TokenType::Whitespace {
                        characters: ShortString::from(self.source.text_since(start_position)),
                    },
                    start_position,
                    end_position,
                }))
            }

            initial @ '0' => {
                if matches!(self.source.current(), Some('x' | 'X')) {
                    let hex_character = self.source.next().unwrap();
                    self.read_hex_number(hex_character, start_position)
                } else if (self.lua_version.has_luau() || self.lua_version.has_luajit())
                    && matches!(self.source.current(), Some('b' | 'B'))
                {
                    let binary_character = self.source.next().unwrap();
                    self.read_binary_number(binary_character, start_position)
                } else {
                    self.read_number(start_position, initial.to_string())
                }
            }

            initial @ ('1'..='9') => self.read_number(start_position, initial.to_string()),

            quote @ ('"' | '\'' | '`') => {
                #[cfg(feature = "luau")]
                if self.lua_version.has_luau() && quote == '`' {
                    return Some(interpolated_strings::read_interpolated_string_section(
                        self,
                        start_position,
                        InterpolatedStringKind::Begin,
                        InterpolatedStringKind::Simple,
                    ));
                }

                let (string, recovered) = self.read_string(quote);
                self.create_recovered(
                    start_position,
                    string,
                    if recovered {
                        vec![TokenizerError {
                            error: TokenizerErrorType::UnclosedString,
                            range: (start_position, self.source.position()),
                        }]
                    } else {
                        Vec::new()
                    },
                )
            }

            '=' => {
                if self.source.consume('=') {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::TwoEqual,
                        },
                    )
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::Equal,
                        },
                    )
                }
            }

            '~' => {
                if self.source.consume('=') {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::TildeEqual,
                        },
                    )
                } else {
                    version_switch!(self.lua_version, {
                        lua53 => {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::Tilde,
                                },
                            )
                        }
                    });

                    Some(LexerResult::Fatal(vec![TokenizerError {
                        error: TokenizerErrorType::InvalidSymbol("~".to_owned()),
                        range: (start_position, self.source.position()),
                    }]))
                }
            }

            '\n' => Some(LexerResult::Ok(Token {
                token_type: TokenType::Whitespace {
                    characters: ShortString::from("\n"),
                },
                start_position,
                end_position: Position {
                    bytes: start_position.bytes.checked_add(1).expect("source byte offset exceeds 32-bit position range"),
                    ..start_position
                },
            })),

            '(' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::LeftParen,
                },
            ),

            ')' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::RightParen,
                },
            ),

            '[' => {
                let start_lexer_position = self.source.lexer_position;

                if self.source.current() == Some('[') || self.source.current() == Some('=') {
                    match self.read_multi_line_body() {
                        MultiLineBodyResult::Ok { blocks, body } => self.create(
                            start_position,
                            TokenType::StringLiteral {
                                literal: body,
                                multi_line_depth: blocks,
                                quote_type: StringLiteralQuoteType::Brackets,
                            },
                        ),

                        MultiLineBodyResult::Unclosed { blocks, body } => self.create_recovered(
                            start_position,
                            TokenType::StringLiteral {
                                literal: body,
                                multi_line_depth: blocks,
                                quote_type: StringLiteralQuoteType::Brackets,
                            },
                            vec![TokenizerError {
                                error: TokenizerErrorType::UnclosedString,
                                range: (start_position, self.source.position()),
                            }],
                        ),

                        MultiLineBodyResult::NotMultiLine => {
                            // Reset back, parse the one `[`, and let the rest be parsed again
                            self.source.lexer_position = start_lexer_position;

                            self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::LeftBracket,
                                },
                            )
                        }
                    }
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::LeftBracket,
                        },
                    )
                }
            }

            ']' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::RightBracket,
                },
            ),

            ':' => {
                version_switch!(self.lua_version, {
                    lua52 | luau | luajit => {
                        if self.source.consume(':') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::TwoColons,
                                },
                            );
                        }
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Colon,
                    },
                )
            }

            ',' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::Comma,
                },
            ),

            '+' => {
                version_switch!(self.lua_version, {
                    luau | cfxlua => {
                        if self.source.consume('=') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::PlusEqual,
                                },
                            );
                        }
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Plus,
                    },
                )
            }

            '*' => {
                version_switch!(self.lua_version, {
                    luau | cfxlua => {
                        if self.source.consume('=') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::StarEqual,
                                },
                            );
                        }
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Star,
                    },
                )
            }

            '/' => {
                version_switch!(self.lua_version, {
                    lua53 | luau | cfxlua => {
                        if self.source.consume('/') {
                            version_switch!(self.lua_version, {
                                luau => {
                                    if self.source.consume('=') {
                                        return self.create(start_position, TokenType::Symbol { symbol: Symbol::DoubleSlashEqual })
                                    }
                                }
                            });

                            return self.create(start_position, TokenType::Symbol { symbol: Symbol::DoubleSlash} );
                        }

                        version_switch!(self.lua_version, {
                            luau | cfxlua => {
                                if self.source.consume('=') {
                                    return self.create(
                                        start_position,
                                        TokenType::Symbol {
                                            symbol: Symbol::SlashEqual,
                                        },
                                    );
                                }
                            }
                        });

                        version_switch!(self.lua_version, {
                             cfxlua => {
                                if self.source.consume('*') {
                                    let (token, recovered) = self.read_c_style_comment();

                                    return self.create_recovered(
                                        start_position,
                                        token,
                                        if recovered {
                                            vec![TokenizerError {
                                                error: TokenizerErrorType::UnclosedComment,
                                                range: (start_position, self.source.position()),
                                            }]
                                        } else {
                                            Vec::new()
                                        },
                                    )
                                }
                            }
                        });
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Slash,
                    },
                )
            }

            '%' => {
                version_switch!(self.lua_version, {
                    luau => {
                        if self.source.consume('=') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::PercentEqual,
                                },
                            );
                        }
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Percent,
                    },
                )
            }

            '^' => {
                version_switch!(self.lua_version, {
                    luau | cfxlua => {
                        if self.source.consume('=') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::CaretEqual,
                                },
                            );
                        }
                    }
                });

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::Caret,
                    },
                )
            }

            '#' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::Hash,
                },
            ),

            '<' => {
                version_switch!(self.lua_version, {
                    lua53 | cfxlua => {
                        if self.source.consume('<') {
                            version_switch!(self.lua_version, {
                                cfxlua => {
                                    if self.source.consume('=') {
                                        return self.create(
                                            start_position,
                                            TokenType::Symbol {
                                                symbol: Symbol::DoubleLessThanEqual,
                                            },
                                        );
                                    }
                                }
                            });

                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::DoubleLessThan,
                                },
                            );
                        }
                    }
                });

                if self.source.consume('=') {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::LessThanEqual,
                        },
                    )
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::LessThan,
                        },
                    )
                }
            }

            '>' => {
                version_switch!(self.lua_version, {
                    lua53 | cfxlua => {
                        if self.source.consume('>') {
                            version_switch!(self.lua_version, {
                                cfxlua => {
                                    if self.source.consume('=') {
                                        return self.create(
                                            start_position,
                                            TokenType::Symbol {
                                                symbol: Symbol::DoubleGreaterThanEqual,
                                            },
                                        );
                                    }
                                }
                            });

                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::DoubleGreaterThan,
                                },
                            );
                        }
                    }
                });

                if self.source.consume('=') {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::GreaterThanEqual,
                        },
                    )
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::GreaterThan,
                        },
                    )
                }
            }

            '{' => {
                #[cfg(feature = "luau")]
                if self.lua_version.has_luau() {
                    self.brace_stack
                        .push(interpolated_strings::BraceType::Normal);
                }

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::LeftBrace,
                    },
                )
            }

            '}' => {
                #[cfg(feature = "luau")]
                if self.lua_version.has_luau()
                    && self.brace_stack.pop()
                        == Some(interpolated_strings::BraceType::InterpolatedString)
                {
                    return Some(interpolated_strings::read_interpolated_string_section(
                        self,
                        start_position,
                        InterpolatedStringKind::Middle,
                        InterpolatedStringKind::End,
                    ));
                }

                self.create(
                    start_position,
                    TokenType::Symbol {
                        symbol: Symbol::RightBrace,
                    },
                )
            }

            '.' => {
                if self.source.consume('.') {
                    if self.source.consume('.') {
                        self.create(
                            start_position,
                            TokenType::Symbol {
                                symbol: Symbol::Ellipsis,
                            },
                        )
                    } else {
                        version_switch!(self.lua_version, {
                            luau => {
                                if self.source.consume('=') {
                                    return self.create(
                                        start_position,
                                        TokenType::Symbol {
                                            symbol: Symbol::TwoDotsEqual,
                                        },
                                    );
                                }
                            }
                        });

                        self.create(
                            start_position,
                            TokenType::Symbol {
                                symbol: Symbol::TwoDots,
                            },
                        )
                    }
                } else if matches!(self.source.current(), Some('0'..='9')) {
                    self.read_number(start_position, ".".to_string())
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::Dot,
                        },
                    )
                }
            }

            '-' => {
                version_switch!(self.lua_version, {
                    luau | cfxlua => {
                        if self.source.consume('=') {
                            return self.create(
                                start_position,
                                TokenType::Symbol {
                                    symbol: Symbol::MinusEqual,
                                },
                            );
                        }

                        version_switch!(self.lua_version, {
                            luau => {
                                if self.source.consume('>') {
                                    return self.create(
                                        start_position,
                                        TokenType::Symbol {
                                            symbol: Symbol::ThinArrow
                                        }
                                    );
                                }
                            }
                        });
                    }
                });

                if self.source.consume('-') {
                    let (token, recovered) = self.read_comment();

                    self.create_recovered(
                        start_position,
                        token,
                        if recovered {
                            vec![TokenizerError {
                                error: TokenizerErrorType::UnclosedComment,
                                range: (start_position, self.source.position()),
                            }]
                        } else {
                            Vec::new()
                        },
                    )
                } else {
                    self.create(
                        start_position,
                        TokenType::Symbol {
                            symbol: Symbol::Minus,
                        },
                    )
                }
            }

            ';' => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::Semicolon,
                },
            ),

            // Ensure compound assignment operators (cfxlua) are checked first.
            #[cfg(feature = "cfxlua")]
            '&' if self.lua_version.has_cfxlua() && self.source.consume('=') => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::AmpersandEqual,
                },
            ),

            #[cfg(feature = "cfxlua")]
            '|' if self.lua_version.has_cfxlua() && self.source.consume('=') => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::PipeEqual,
                },
            ),

            #[cfg(feature = "cfxlua")]
            '?' if self.lua_version.has_cfxlua() && self.source.consume('.') => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::QuestionMarkDot,
                },
            ),

            // Now fall back to the plain operators
            #[cfg(any(feature = "lua53", feature = "luau"))]
            '&' if self.lua_version.has_lua53() || self.lua_version.has_luau() => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::Ampersand,
                },
            ),

            #[cfg(any(feature = "lua53", feature = "luau"))]
            '|' if self.lua_version.has_lua53() || self.lua_version.has_luau() => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::Pipe,
                },
            ),

            #[cfg(feature = "luau")]
            '?' if self.lua_version.has_luau() => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::QuestionMark,
                },
            ),

            #[cfg(feature = "luau")]
            '@' if self.lua_version.has_luau() => self.create(
                start_position,
                TokenType::Symbol {
                    symbol: Symbol::AtSign,
                },
            ),

            unknown_char => Some(LexerResult::Fatal(vec![TokenizerError {
                error: TokenizerErrorType::UnexpectedToken(unknown_char),
                range: (start_position, self.source.position()),
            }])),
        }
    }

    fn read_number(
        &mut self,
        start_position: Position,
        mut number: String,
    ) -> Option<LexerResult<Token>> {
        let mut hit_decimal = false;

        while let Some(next) = self.source.current() {
            if next.is_ascii_digit() || (self.lua_version.has_luau() && matches!(next, '_')) {
                number.push(self.source.next().expect("peeked, but no next"));
            } else if matches!(next, '.') {
                if hit_decimal {
                    return Some(self.eat_invalid_number(start_position, number));
                }

                hit_decimal = true;
                number.push(self.source.next().expect("peeked, but no next"));
            } else if matches!(next, 'e' | 'E') {
                return self.read_exponent_part(start_position, number);
            } else if self.lua_version.has_luajit()
                && matches!(next, 'u' | 'U' | 'l' | 'L' | 'i' | 'I')
            {
                return self.read_luajit_number_suffix(start_position, number);
            } else {
                break;
            }
        }

        self.create(
            start_position,
            TokenType::Number {
                text: ShortString::from(number),
            },
        )
    }

    fn eat_invalid_number(
        &mut self,
        start_position: Position,
        mut number: String,
    ) -> LexerResult<Token> {
        loop {
            if matches!(self.source.current(), Some(token) if token.is_ascii_whitespace())
                || self.source.current().is_none()
            {
                return LexerResult::new(
                    Token {
                        token_type: TokenType::Number {
                            text: number.into(),
                        },
                        start_position,
                        end_position: self.source.position(),
                    },
                    vec![TokenizerError {
                        error: TokenizerErrorType::InvalidNumber,
                        range: (start_position, self.source.position()),
                    }],
                );
            }

            number.push(self.source.next().expect("peeked, but no next"));
        }
    }

    // Starts from the exponent marker (like 'e')
    fn read_exponent_part(
        &mut self,
        start_position: Position,
        mut number: String,
    ) -> Option<LexerResult<Token>> {
        number.push(self.source.next().expect("peeked, but no next"));

        let next = self.source.current();
        if matches!(next, Some('+') | Some('-')) {
            number.push(self.source.next().expect("peeked, but no next"));
        }

        // Luau drops separators before converting, so `1e_1` and `1e+_1` are
        // valid; the exponent still needs a digit.
        let mut digits = false;
        while let Some(next) = self.source.current() {
            if next.is_ascii_digit() || (self.lua_version.has_luau() && matches!(next, '_')) {
                digits |= next.is_ascii_digit();
                number.push(self.source.next().expect("peeked, but no next"));
            } else {
                break;
            }
        }

        if !digits {
            return Some(self.eat_invalid_number(start_position, number));
        }

        self.create(
            start_position,
            TokenType::Number {
                text: ShortString::from(number),
            },
        )
    }

    fn read_hex_number(
        &mut self,
        hex_character: char,
        start_position: Position,
    ) -> Option<LexerResult<Token>> {
        let mut number = String::from_iter(['0', hex_character]);
        let mut hit_decimal = false;

        while let Some(next) = self.source.current() {
            match next {
                '0'..='9' | 'a'..='f' | 'A'..='F' => {
                    number.push(self.source.next().expect("peeked, but no next"));
                }

                '_' if self.lua_version.has_luau() => {
                    number.push(self.source.next().expect("peeked, but no next"));
                }

                '.' if self.lua_version.has_lua52() => {
                    if hit_decimal {
                        return Some(self.eat_invalid_number(start_position, number));
                    }

                    hit_decimal = true;
                    number.push(self.source.next().expect("peeked, but no next"));
                }

                'p' | 'P' if self.lua_version.has_lua52() => {
                    if number.len() == 2 {
                        return Some(self.eat_invalid_number(start_position, number));
                    }

                    return self.read_exponent_part(start_position, number);
                }

                'u' | 'U' | 'l' | 'L' | 'i' | 'I' if self.lua_version.has_luajit() => {
                    return self.read_luajit_number_suffix(start_position, number);
                }

                _ => break,
            }
        }

        if number.len() == 2 {
            return Some(self.eat_invalid_number(start_position, number));
        }

        self.create(
            start_position,
            TokenType::Number {
                text: ShortString::from(number),
            },
        )
    }

    fn read_binary_number(
        &mut self,
        binary_character: char,
        start_position: Position,
    ) -> Option<LexerResult<Token>> {
        debug_assert!(self.lua_version.has_luau() || self.lua_version.has_luajit());

        let mut number = String::from_iter(['0', binary_character]);

        while let Some(next) = self.source.current() {
            match next {
                '0' | '1' | '_' => {
                    number.push(self.source.next().expect("peeked, but no next"));
                }

                'u' | 'U' | 'l' | 'L' | 'i' | 'I' if self.lua_version.has_luajit() => {
                    return self.read_luajit_number_suffix(start_position, number);
                }

                _ => break,
            }
        }

        if number.len() == 2 {
            return Some(self.eat_invalid_number(start_position, number));
        }

        self.create(
            start_position,
            TokenType::Number {
                text: ShortString::from(number),
            },
        )
    }

    fn read_luajit_number_suffix(
        &mut self,
        start_position: Position,
        mut number: String,
    ) -> Option<LexerResult<Token>> {
        debug_assert!(self.lua_version.has_luajit());

        while let Some(next) = self.source.current() {
            if matches!(next, 'u' | 'U') {
                number.push(self.source.next().expect("peeked, but no next"));
                if !matches!(self.source.current(), Some('l' | 'L')) {
                    return Some(self.eat_invalid_number(start_position, number));
                }
            } else if matches!(next, 'l' | 'L') {
                number.push(self.source.next().expect("peeked, but no next"));
                if matches!(self.source.current(), Some('l' | 'L')) {
                    number.push(self.source.next().expect("peeked, but no next"));
                    break;
                } else {
                    return Some(self.eat_invalid_number(start_position, number));
                }
            } else if matches!(next, 'i' | 'I') {
                number.push(self.source.next().expect("peeked, but no next"));
                break;
            } else {
                return Some(self.eat_invalid_number(start_position, number));
            }
        }

        self.create(
            start_position,
            TokenType::Number {
                text: ShortString::from(number),
            },
        )
    }

    // (string, had to be recovered?)
    fn read_string(&mut self, quote: char) -> (TokenType, bool) {
        let quote_type = match quote {
            '"' => StringLiteralQuoteType::Double,
            '\'' => StringLiteralQuoteType::Single,
            #[cfg(feature = "cfxlua")]
            '`' => StringLiteralQuoteType::Backtick,
            _ => unreachable!(),
        };

        let start = self.source.lexer_position.index;
        let mut escape = false;
        let mut z_escaped = false;
        let (end, recovered) = loop {
            let end = self.source.lexer_position.index;
            let Some(next) = self.source.next() else { break (end, true) };
            match (escape, next) {
                (true, 'z') if self.lua_version.has_luajit() => {
                    escape = false;
                    z_escaped = true;
                }
                (true, _) => {
                    escape = false;
                    if self.lua_version.has_lua52() || self.lua_version.has_luau() {
                        z_escaped = true;
                    }
                }
                (false, '\\') => escape = true,
                (false, '\n' | '\r') if z_escaped => z_escaped = false,
                (false, '\n' | '\r') => break (end, true),
                (false, value) if value == quote => break (end, false),
                _ => {}
            }
        };
        let literal = ShortString::from(&self.source.source.as_ref()[start..end]);
        (TokenType::StringLiteral { literal, multi_line_depth: 0, quote_type }, recovered)
    }

    // (comment, had to be recovered?)
    fn read_comment(&mut self) -> (TokenType, bool) {
        let start = self.source.position();

        if self.source.consume('[') {
            match self.read_multi_line_body() {
                MultiLineBodyResult::Ok { blocks, body } => {
                    return (
                        TokenType::MultiLineComment {
                            blocks,
                            comment: body,
                        },
                        false,
                    );
                }

                MultiLineBodyResult::Unclosed { blocks, body } => {
                    return (
                        TokenType::MultiLineComment {
                            blocks,
                            comment: body,
                        },
                        true,
                    );
                }

                MultiLineBodyResult::NotMultiLine => {}
            }
        }

        let len = self.source.rest().find('\n').unwrap_or(self.source.rest().len());
        self.source.advance_to(self.source.lexer_position.index + len);
        (TokenType::SingleLineComment { comment: self.source.text_since(start).into() }, false)
    }

    fn read_multi_line_body(&mut self) -> MultiLineBodyResult {
        let mut blocks = 0;
        while self.source.consume('=') {
            blocks += 1;
        }

        if !self.source.consume('[') {
            return MultiLineBodyResult::NotMultiLine;
        }

        let start = self.source.lexer_position.index;
        let text = self.source.rest();
        for (index, _) in text.match_indices(']') {
            let suffix = &text.as_bytes()[index + 1..];
            if suffix.get(blocks) == Some(&b']') && suffix[..blocks].iter().all(|&b| b == b'=') {
                let body = ShortString::from(&text[..index]);
                self.source.advance_to(start + index + blocks + 2);
                return MultiLineBodyResult::Ok { blocks, body };
            }
        }
        let end = start + text.len();
        let body = ShortString::from(text);
        self.source.advance_to(end);
        MultiLineBodyResult::Unclosed { blocks, body }
    }

    #[cfg(feature = "cfxlua")]
    fn read_c_style_comment(&mut self) -> (TokenType, bool) {
        let start = self.source.lexer_position.index;
        let text = self.source.rest();
        let close = text.find("*/");
        let length = close.unwrap_or(text.len());
        let comment = ShortString::from(&text[..length]);
        self.source.advance_to(start + length + if close.is_some() { 2 } else { 0 });
        (TokenType::CStyleComment { comment }, close.is_none())
    }
}

fn is_identifier_start(character: char) -> bool {
    matches!(character, 'a'..='z' | 'A'..='Z' | '_')
}

pub(crate) struct LexerSource<S> {
    source: S,
    lexer_position: LexerPosition,
}

impl<S: AsRef<str>> LexerSource<S> {
    fn new(source: S) -> Self {
        Self {
            source,
            lexer_position: LexerPosition::new(),
        }
    }

    pub(crate) fn current(&self) -> Option<char> {
        self.char_at(self.lexer_position.index)
    }

    fn char_at(&self, index: usize) -> Option<char> {
        let text = self.source.as_ref();
        let byte = *text.as_bytes().get(index)?;
        if byte.is_ascii() {
            Some(byte as char)
        } else {
            text[index..].chars().next()
        }
    }

    // The caller has scanned this run of single-byte, non-newline characters.
    fn advance_columns(&mut self, count: usize) {
        let width = u32::try_from(count).expect("source byte offset exceeds 32-bit position range");
        let pos = &mut self.lexer_position.position;
        pos.bytes = pos.bytes.checked_add(width).expect("source byte offset exceeds 32-bit position range");
        pos.character = pos.character.checked_add(width).expect("source character exceeds 32-bit position range");
        self.lexer_position.index += count;
    }

    // Only pass complete UTF-8 ranges. Columns count Unicode scalars and LF starts a line.
    fn advance_to(&mut self, end: usize) {
        let consumed = &self.source.as_ref()[self.lexer_position.index..end];
        let pos = &mut self.lexer_position.position;
        let bytes = u32::try_from(consumed.len()).expect("source byte offset exceeds 32-bit position range");
        pos.bytes = pos.bytes.checked_add(bytes).expect("source byte offset exceeds 32-bit position range");
        if let Some((before, tail)) = consumed.rsplit_once('\n') {
            let lines = before.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
            pos.line = pos.line.checked_add(lines).expect("source line exceeds 32-bit position range");
            pos.character = (tail.chars().count() as u32).checked_add(1).expect("source character exceeds 32-bit position range");
        } else {
            pos.character = pos.character.checked_add(consumed.chars().count() as u32).expect("source character exceeds 32-bit position range");
        }
        self.lexer_position.index = end;
    }

    fn rest(&self) -> &str {
        &self.source.as_ref()[self.lexer_position.index..]
    }

    fn text_since(&self, start: Position) -> &str {
        &self.source.as_ref()[start.bytes()..self.lexer_position.index]
    }

    pub(crate) fn next(&mut self) -> Option<char> {
        let next = self.current()?;

        if next == '\n' {
            self.lexer_position.position.line = self.lexer_position.position.line.checked_add(1).expect("source line exceeds 32-bit position range");
            self.lexer_position.position.character = 1;
        } else {
            self.lexer_position.position.character = self.lexer_position.position.character.checked_add(1).expect("source character exceeds 32-bit position range");
        }

        self.lexer_position.position.bytes = self.lexer_position.position.bytes.checked_add((next.len_utf8()) as u32).expect("source byte offset exceeds 32-bit position range");
        self.lexer_position.index += next.len_utf8();

        Some(next)
    }

    pub(crate) fn peek(&self) -> Option<char> {
        self.char_at(self.lexer_position.index + self.current()?.len_utf8())
    }

    pub(crate) fn consume(&mut self, character: char) -> bool {
        if self.current() == Some(character) {
            self.next();
            true
        } else {
            false
        }
    }

    pub(crate) fn position(&self) -> Position {
        self.lexer_position.position
    }
}

#[derive(Clone, Copy)]
struct LexerPosition {
    position: Position,
    index: usize,
}

impl LexerPosition {
    fn new() -> Self {
        Self {
            position: Position {
                line: 1,
                character: 1,
                bytes: 0,
            },
            index: 0,
        }
    }
}

/// The result of a lexer operation.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum LexerResult<T> {
    /// The lexer operation was successful.
    Ok(T),
    /// The lexer operation was unsuccessful, and could not be recovered.
    Fatal(Vec<TokenizerError>),
    /// The lexer operation was unsuccessful, but some result can be extracted.
    Recovered(T, Vec<TokenizerError>),
}

impl<T: std::fmt::Debug> LexerResult<T> {
    fn new(value: T, errors: Vec<TokenizerError>) -> Self {
        if errors.is_empty() {
            Self::Ok(value)
        } else {
            Self::Recovered(value, errors)
        }
    }

    /// Unwraps the result, panicking if it is not [`LexerResult::Ok`].
    pub fn unwrap(self) -> T {
        match self {
            Self::Ok(value) => value,
            _ => panic!("expected ok, got {self:#?}"),
        }
    }

    /// Unwraps the errors, panicking if it is [`LexerResult::Ok`].
    pub fn unwrap_errors(self) -> Vec<TokenizerError> {
        match self {
            Self::Fatal(errors) | Self::Recovered(_, errors) => errors,
            _ => panic!("expected fatal error, got {self:#?}"),
        }
    }

    /// Returns the errors, if there was any.
    pub fn errors(self) -> Vec<TokenizerError> {
        match self {
            Self::Recovered(_, errors) => errors,
            _ => Vec::new(),
        }
    }
}

enum MultiLineBodyResult {
    Ok { blocks: usize, body: ShortString },
    NotMultiLine,
    Unclosed { blocks: usize, body: ShortString },
}

#[cfg(test)]
mod compact_position_tests {
    use super::*;

    #[test]
    fn checked_position_advances_do_not_wrap() {
        for field in ["bytes","line","character"] {
            let mut source=LexerSource::new(if field=="line" {"\n"}else{"a"});
            let position=&mut source.lexer_position.position;
            match field {
                "bytes"=>position.bytes=u32::MAX,
                "line"=>position.line=u32::MAX,
                _=>position.character=u32::MAX,
            }
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||source.next())).is_err(),"{field}");
        }
    }
}
