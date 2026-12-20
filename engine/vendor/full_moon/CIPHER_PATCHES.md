# full_moon 2.2.0

Vendored from the published crates.io 2.2.0 source, upstream commit
`47d4bf94104c0de70e26075e0f2c991b97af64ef` (the `full-moon` directory).
Upstream: https://github.com/Kampfkarren/full-moon

The included `LICENSE.md` is MPL-2.0 from that upstream commit. The source
files and these modifications retain that license. Keep this source and license
available with distributions of the modified parser.

Lurath changes, October 10, 2026:

- In mixed Luau/Lua 5.2+ parsing, lex `goto` as an identifier and recognize a
  goto statement only after assignment/call alternatives have been excluded.
  Ordinary Lua 5.2 keyword behavior is unchanged. This permits existing Luau
  identifiers, fields, types, and calls alongside contextual goto statements.
- Regression coverage is in `cipher-ast::extended_syntax` and the independent
  goto lowering tests. This patch only parses jumps; Lurath validates lexical
  scope and lowers them before any host compilation or VM generation.
- Bounded lookahead leaves `::label::` for statement parsing after expressions
  instead of consuming it as a Luau assertion. Parentheses disambiguate casts
  from labels in the mixed grammar.
- A compiled-in but version-disabled binary operator returns to the parser
  instead of panicking when it cannot be consumed.

Luaris changes, October 30, 2026:

- Box private Luau assertion/type-specifier payloads and if-expression keyword
  tokens, and numeric-for bounds/steps. Their inline sizes inflated every
  expression and statement, including generated Lua without those constructs.
  Constructors, getters, setters, token order, visitors, and serialized field
  shapes retain their existing contracts.
- Box the private `ContainedSpan` delimiter pair while preserving `tokens()`
  and its serialized tuple shape. This adds one allocation per span and reduces
  the inline storage of common expression, function, and type nodes.
- Keep `TokenReference` as a public named structure with one boxed private
  payload. Public getters, builders, dereferencing, Debug output and the named
  serialized object retain their contracts. Identity token visitors reuse the
  payload allocation; consuming lexer/error paths move their values without
  cloning them. This adds one allocation per newly created reference.
- On the 64-bit engine build, `TokenReference` shrinks from 136 to 8 bytes,
  `Expression` from 880 to 72, `Stmt` from 4,784 to 256, and `FunctionBody`
  from 1,944 to 176.
  `luaris-ast` tests guard layout ceilings and lossless typed/loop visitation;
  the vendored Luau tests exercise the public builders and optional fields.
- Invoke the existing borrowed token-reference hook before token/trivia
  traversal. Borrowed parameter, local/const assignment, and generic-for lists
  visit punctuation after annotations, matching the owning visitor. Type
  instantiations visit their right inner delimiter instead of repeating the
  left delimiter. Borrowed/owning token-reference sequence regressions cover
  these cases without changing the existing generic token callbacks.

- The parser borrows UTF-8 input. Owning lexer constructors still accept temporary source buffers. Identifiers, whitespace, comments, shebangs, and string literals copy their final text directly from source spans. Byte ranges, Unicode scalar columns, trivia, and error recovery retain their previous semantics.

Luaris changes, November 27, 2026:

- In Luau, digit separators may also start a decimal exponent (`1e_1`,
  `1e+_1`), as Luau removes them before conversion. The exponent still needs
  a digit; other Lua versions are unchanged. Covered by
  `luaris-ast::extended_syntax`.
- A cast to a plain type name may now be followed by a label
  (`local v = x :: T` then `::done::`). The label lookahead previously read
  `:: T ::` as the label `::T::`, which leaves a statement starting with
  `Name ::`; no such statement parses, so that reading is never taken now.
  Lookahead still restores the lexer state. Covered by
  `luaris-ast::extended_syntax`.
