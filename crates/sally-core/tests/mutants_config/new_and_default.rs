//! What cargo-mutants never mutates holds no decision logic in mutation scope: a function named
//! `new`, and every function of an `impl … Default for` block.
use super::scope::mutation_scope;
use super::{is_ident, matching_brace, root, strip_literals};

/// `src` (stripped) with every inline `#[cfg(test)]` module's body blanked: test helpers may
/// hold logic in a `fn new`, product code may not.
fn without_test_modules(src: &str) -> String {
    let mut out = src.to_owned();
    let mut from = 0;
    while let Some(at) = out[from..].find("#[cfg(test)]").map(|i| from + i) {
        let after = at + "#[cfg(test)]".len();
        let item = out[after..].trim_start();
        let is_mod = ["mod ", "pub mod ", "pub(crate) mod "]
            .iter()
            .any(|p| item.starts_with(p));
        let open = out[after..].find(['{', ';']).map(|i| after + i);
        if let (true, Some(open)) = (is_mod, open)
            && out[open..].starts_with('{')
        {
            let close = matching_brace(&out, open);
            out.replace_range(open..=close, &" ".repeat(close + 1 - open));
        }
        from = after;
    }
    out
}

/// Each `fn new` in `src` (stripped): where `fn` starts, and the index of its body's `{`, or
/// `None` for a declaration without a body (a trait's).
fn new_sites(src: &str) -> impl Iterator<Item = (usize, Option<usize>)> + '_ {
    src.match_indices("fn new").filter_map(|(at, _)| {
        let after = &src[at + "fn new".len()..];
        let word_start = at == 0 || !src[..at].ends_with(is_ident);
        (word_start && matches!(after.chars().next(), Some('(' | '<')))
            .then(|| (at, body_open(after).map(|i| at + "fn new".len() + i)))
    })
}

/// Each `fn new` with a body in `src` (stripped): the type of the innermost `impl` block holding
/// it (`(free fn)` outside every block), and the body between its braces.
fn news(src: &str) -> Vec<(String, String)> {
    let blocks = impl_blocks(src);
    let mut out = Vec::new();
    for (at, open) in new_sites(src) {
        let Some(open) = open else {
            continue; // a trait's declaration: no body, so the simple count disagrees
        };
        let close = matching_brace(src, open);
        let ty = blocks
            .iter()
            .rfind(|(_, o, c)| *o < at && at < *c)
            .map_or_else(|| "(free fn)".to_owned(), |(h, _, _)| impl_type(h));
        out.push((ty, src[open + 1..close].to_owned()));
    }
    out
}

/// Each `impl` block in `src` (stripped), in order: its header from `impl` to the block's `{`
/// with whitespace collapsed to one line (rustfmt wraps long ones), and the indices of its `{`
/// and `}`. An `impl Trait` in a parameter type has no block and is skipped; one in return
/// position (`-> impl Iterator<Item = u8> {`) is read as a block, which can only mislabel a
/// `fn new` nested in that function, never hide a `Default` impl (its header has no `for`).
fn impl_blocks(src: &str) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for (at, _) in src.match_indices("impl") {
        let word = (at == 0 || !src[..at].ends_with(is_ident))
            && !src[at + "impl".len()..].starts_with(is_ident);
        if !word {
            continue;
        }
        let Some(open) = block_open(&src[at..]).map(|i| at + i) else {
            continue;
        };
        let header = src[at..open].split_whitespace().collect::<Vec<_>>();
        out.push((header.join(" "), open, matching_brace(src, open)));
    }
    out
}

/// In `rest` (the text from an `impl` keyword): the index of its block's `{`, the first outside
/// `<…>`, `(…)`, `[…]` and `{…}` (an `->` arrow is not a `>`; inside braces, as in `Buf<{ N }>`,
/// only braces count). `None` when a `;` or an unmatched closer comes first: an `impl Trait` in
/// a type, not a block.
fn block_open(rest: &str) -> Option<usize> {
    let (mut depth, mut braces) = (0usize, 0usize);
    let mut prev = ' ';
    for (i, c) in rest.char_indices() {
        match c {
            '{' if depth == 0 && braces == 0 => return Some(i),
            ';' if depth == 0 && braces == 0 => return None,
            '{' => braces += 1,
            '}' => braces = braces.checked_sub(1)?,
            _ if braces > 0 => {}
            '<' | '(' | '[' => depth += 1,
            '>' if prev == '-' => {}
            '>' | ')' | ']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        prev = c;
    }
    None
}

/// Each function with a body inside an `impl … Default for T` block in `src` (stripped): `T`, the
/// function's name, and its body. cargo-mutants skips every such block, whatever its
/// functions are named. A trait path counts when its last segment is exactly `Default`.
fn defaults(src: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (header, open, close) in impl_blocks(src) {
        if !default_trait(&header) {
            continue;
        }
        let ty = impl_type(&header);
        let mut from = open + 1;
        while let Some(f) = src[from..close].find("fn ").map(|i| from + i) {
            let name: String = src[f + "fn ".len()..]
                .chars()
                .take_while(|&c| is_ident(c))
                .collect();
            let sig = f + "fn ".len() + name.len();
            let body = body_open(&src[sig..close]).map(|i| sig + i);
            let Some(body) = body.filter(|_| !src[..f].ends_with(is_ident)) else {
                from = sig;
                continue;
            };
            let end = matching_brace(src, body);
            out.push((ty.clone(), name, src[body + 1..end].to_owned()));
            from = end;
        }
    }
    out
}

/// `header` (from `impl` to the block's `{`) implements a trait whose path ends in `Default`.
fn default_trait(header: &str) -> bool {
    let rest = past_generics(header.trim_start_matches("impl").trim_start());
    let Some((tr, _)) = rest.split_once(" for ") else {
        return false;
    };
    let path = tr.split('<').next().unwrap_or_default().trim();
    path.rsplit("::").next() == Some("Default")
}

/// In `sig` (the text right after a `fn` name): the index of the body's `{`, the first at depth
/// 0 after the parameter list's matching `)`, or `None` when a `;` comes first (a declaration).
/// `<…>`, `(…)` and `[…]` nest (an `->` arrow is not a `>`), and inside a `{…}` that is not the
/// body (`Bar<{ N < 3 }>`) only braces count, so G5's const generic return is skipped.
fn body_open(sig: &str) -> Option<usize> {
    let (mut depth, mut braces) = (0usize, 0usize);
    let mut params_done = false;
    let mut prev = ' ';
    for (i, c) in sig.char_indices() {
        match c {
            '{' if depth == 0 && braces == 0 && params_done => return Some(i),
            ';' if depth == 0 && braces == 0 && params_done => return None,
            '{' => braces += 1,
            '}' => braces -= 1,
            _ if braces > 0 => {}
            '<' | '(' | '[' => depth += 1,
            '>' if prev == '-' => {}
            '>' | ']' => depth -= 1,
            ')' => {
                depth -= 1;
                params_done |= depth == 0;
            }
            _ => {}
        }
        prev = c;
    }
    None
}

/// The type an `impl` block is for, from its one-line `header` (as [`impl_blocks`] gives it):
/// the path after `for` when there is one, its last segment, without generics.
fn impl_type(header: &str) -> String {
    let mut rest = past_generics(header.trim_start_matches("impl").trim_start());
    if let Some((_, ty)) = rest.split_once(" for ") {
        rest = ty;
    }
    // `is_ident` takes `:`, so the whole path is read.
    let path: String = rest.chars().take_while(|&c| is_ident(c)).collect();
    path.rsplit("::").next().unwrap_or_default().to_owned()
}

/// `rest` (the text after `impl`) without a leading generic parameter list `<…>` (the `>` of an
/// `->` arrow, as in `<F: Fn() -> u8>`, does not close it).
fn past_generics(rest: &str) -> &str {
    if !rest.starts_with('<') {
        return rest;
    }
    let mut depth = 0usize;
    let mut prev = ' ';
    let end = rest
        .char_indices()
        .find(|&(_, c)| {
            depth = match c {
                '<' => depth + 1,
                '>' if prev == '-' => depth,
                '>' => depth - 1,
                _ => depth,
            };
            prev = c;
            depth == 0
        })
        .map_or(rest.len(), |(i, _)| i + 1);
    rest[end..].trim_start()
}

/// Why `body` (a stripped body of a `fn new` or of a function in a `Default` impl) holds decision
/// logic, or `None` for a delegating call or a plain struct literal. Mechanical and conservative:
/// a statement, `?`, `..`, a control-flow keyword or a nested `fn`, a closure, a `!` that is not
/// a macro's, a binary operator (rustfmt spaces every one), or a method call other than a
/// conversion. A false positive is fixed by delegating to a named function, never by
/// allowlisting.
fn logic_in(body: &str) -> Option<String> {
    const OPERATORS: [&str; 18] = [
        " + ", " - ", " * ", " / ", " % ", " == ", " != ", " < ", " > ", " <= ", " >= ", " && ",
        " || ", " & ", " | ", " ^ ", " << ", " >> ",
    ];
    // `fn`: an item nested in a body cargo-mutants skips is never visited either.
    const KEYWORDS: [&str; 9] = [
        "if", "else", "match", "for", "while", "loop", "let", "return", "fn",
    ];
    const CONVERSIONS: [&str; 6] = [
        "into",
        "clone",
        "to_owned",
        "to_string",
        "as_ref",
        "into_iter",
    ];
    let flat = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let spaced = format!(" {flat} ");
    if flat.contains(';') {
        return Some("a statement".into());
    }
    if flat.contains('?') {
        return Some("`?`".into());
    }
    // cargo-mutants deletes a field from a struct literal that has a `..base`.
    if flat.contains("..") {
        return Some("`..` (a struct base or a range)".into());
    }
    if let Some(op) = OPERATORS.iter().find(|op| spaced.contains(*op)) {
        return Some(format!("the operator `{}`", op.trim()));
    }
    if flat.contains('|') {
        return Some("a closure".into());
    }
    let words: Vec<&str> = flat
        .split(|c: char| !is_ident(c))
        .filter(|w| !w.is_empty())
        .collect();
    if let Some(k) = KEYWORDS.iter().find(|k| words.contains(k)) {
        return Some(format!("`{k}`"));
    }
    let chars: Vec<char> = flat.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|p| chars[p]);
        if c == '!' && !prev.is_some_and(is_ident) {
            return Some("`!`".into());
        }
        // A unary minus: not `->`, not after an operand (rustfmt spaces a binary one).
        if c == '-'
            && chars.get(i + 1) != Some(&'>')
            && !prev.is_some_and(|p| is_ident(p) || p == ')')
        {
            return Some("a unary `-`".into());
        }
        if c == '.' {
            let (name, call) = called(&chars, i + 1);
            if call && !CONVERSIONS.contains(&name.as_str()) {
                return Some(format!("the method call `.{name}(…)`"));
            }
        }
        if is_ident(c) && !prev.is_some_and(|p| is_ident(p) || p == '.') {
            let (path, call) = called(&chars, i);
            if call && std_path_call(&path) {
                return Some(format!("the call `{path}(…)`"));
            }
        }
    }
    None
}

/// The path or name starting at `chars[start]` (an optional turbofish `::<…>` skipped, `::`
/// trimmed), and whether a `(` follows it: `.sum::<u64>()` is the call `sum`.
fn called(chars: &[char], start: usize) -> (String, bool) {
    let name: String = chars[start..]
        .iter()
        .take_while(|&&q| is_ident(q))
        .collect();
    let mut j = start + name.chars().count();
    if name.ends_with("::") && chars.get(j) == Some(&'<') {
        let mut depth = 0usize;
        while let Some(&q) = chars.get(j) {
            let arrow = j > 0 && chars[j - 1] == '-';
            j += 1;
            match q {
                '<' => depth += 1,
                '>' if !arrow => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let call = chars.get(j) == Some(&'(');
    (name.trim_end_matches(':').to_owned(), call)
}

/// G1: a call of `path` computes rather than delegates: its qualifier is a primitive or a std
/// type, module or trait (`usize::max`, `std::cmp::min`) or a generic one (`<T as Ord>::max`,
/// read as `::max`), and it is not a constructor. `Self::f`, `Type::f` and bare `f` delegate.
fn std_path_call(path: &str) -> bool {
    const STD: [&str; 27] = [
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "f32",
        "f64",
        "bool",
        "char",
        "str",
        "std",
        "core",
        "alloc",
        "cmp",
        "mem",
        "Ord",
        "PartialOrd",
        "Iterator",
        "Option",
        "Result",
    ];
    const CONSTRUCTORS: [&str; 4] = ["new", "default", "from", "with_capacity"];
    let segments: Vec<&str> = path.split("::").collect();
    let Some((method, qualifiers)) = segments.split_last() else {
        return false;
    };
    !CONSTRUCTORS.contains(method) && qualifiers.iter().any(|q| q.is_empty() || STD.contains(q))
}

/// A `fn new` in mutation scope, by file and `impl` type, that delegates in one call: the guard
/// must find it and judge it clean, so a scan that finds no `fn new` at all cannot pass.
const CLEAN_NEW: (&str, &str) = ("crates/sallyd/src/rpc/rate.rs", "Rate");

/// Decision logic never lives in a function named `new` in mutation scope.
/// cargo-mutants skips a method or trait function named `new`, so logic there would go untested
/// by the nightly; this rule also covers a free `fn new`, which cargo-mutants does mutate. There
/// is no allowlist. Per file, a simple token count is the coverage proof.
#[test]
fn no_fn_new_in_mutation_scope_holds_logic() {
    let mut found = Vec::new();
    let mut clean = Vec::new();
    for file in mutation_scope() {
        let src =
            std::fs::read_to_string(root().join(&file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let code = without_test_modules(&strip_literals(&src));
        let found_here = news(&code);
        let simple = word_pairs(&code, "fn", "new");
        let what = "fn new (a body-less `fn new(..);` is a disagreement too)";
        assert_scanned(&file, what, simple, found_here.len());
        for (ty, body) in found_here {
            match logic_in(&body) {
                Some(why) => found.push(format!("{file}: {ty}::new holds {why}")),
                None => clean.push((file.clone(), ty)),
            }
        }
    }
    assert!(
        found.is_empty(),
        "move this logic into a named function (CONTRIBUTING.md):\n{}",
        found.join("\n")
    );
    let (file, ty) = CLEAN_NEW;
    assert!(
        clean.iter().any(|(f, t)| f == file && t == ty),
        "the guard did not judge {file}: {ty}::new clean; it read {clean:?}"
    );
}

/// An `impl Default` in mutation scope, by file and type, whose body is a plain struct literal:
/// the guard must find it and judge it clean, so a scan that finds no block cannot pass.
const CLEAN_DEFAULT: (&str, &str) = ("crates/sallyd/src/sandbox/scan.rs", "ScanLimits");

/// cargo-mutants skips every `impl … Default for` block, so in mutation scope each of its
/// functions is a delegating call or a plain struct literal, as for `fn new`. No allowlist. Per
/// file, a simple token count is the coverage proof.
#[test]
fn no_default_impl_in_mutation_scope_holds_logic() {
    let mut found = Vec::new();
    let mut clean = Vec::new();
    for file in mutation_scope() {
        let src =
            std::fs::read_to_string(root().join(&file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let code = without_test_modules(&strip_literals(&src));
        let found_here = defaults(&code);
        let simple = word_pairs(&code, "Default", "for");
        assert_scanned(&file, "Default impl", simple, found_here.len());
        for (ty, name, body) in found_here {
            match logic_in(&body) {
                Some(why) => found.push(format!("{file}: <{ty} as Default>::{name} holds {why}")),
                None => clean.push((file.clone(), ty)),
            }
        }
    }
    assert!(
        found.is_empty(),
        "move this logic into a named function or a literal (CONTRIBUTING.md):\n{}",
        found.join("\n")
    );
    let (file, ty) = CLEAN_DEFAULT;
    assert!(
        clean.iter().any(|(f, t)| f == file && t == ty),
        "the guard did not judge {file}: <{ty} as Default> clean; it read {clean:?}"
    );
}

#[test]
fn the_guard_finds_each_default_impl_with_its_type() {
    let src = strip_literals(
        "impl Default for A {\n    fn default() -> Self {\n        Self::new()\n    }\n}\n\
         impl<T: Clone> Default for B<T> {\n    \
         fn default() -> Self { Self { v: Vec::new() } }\n}\n\
         impl std::default::Default for C {\n    fn default() -> Self { Self { n: 4 << 30 } }\n}\n\
         impl Debug for D {\n    fn fmt(&self) -> u8 { if x { 1 } else { 2 } }\n}\n\
         impl DefaultThing for E {\n    fn default() -> Self { Self { n: 1 + 2 } }\n}\n\
         impl F {\n    fn implement() -> Self { Self { n: 3 * 4 } }\n}\n\
         #[cfg(test)]\nmod tests {\n    impl Default for G { \
         fn default() -> Self { if x { a } else { b } } }\n}\n",
    );
    let found = defaults(&without_test_modules(&src));
    let types: Vec<(&str, &str)> = found
        .iter()
        .map(|(t, n, _)| (t.as_str(), n.as_str()))
        .collect();
    assert_eq!(
        types,
        [("A", "default"), ("B", "default"), ("C", "default")]
    );
    let judged: Vec<bool> = found
        .iter()
        .map(|(_, _, b)| logic_in(b).is_some())
        .collect();
    assert_eq!(judged, [false, false, true], "{found:?}");
}

/// A `->` in the generics, a brace in the type or the where clause, and a wrapped header all
/// still yield the block's functions, with the type named.
#[test]
fn the_guard_finds_a_default_impl_behind_arrows_braces_and_wrapping() {
    let body = "fn default() -> Self { if x { a } else { b } }";
    let src = strip_literals(&format!(
        "impl<F: Fn() -> u8> Default for H<F> {{\n    {body}\n}}\n\
         impl Default for Buf<{{ N }}> {{\n    {body}\n}}\n\
         impl<T> Default for W<T>\nwhere\n    [(); {{ N }}]: Sized,\n{{\n    {body}\n}}\n\
         impl<T: Clone> std::default::Default\n    for Wrapped<T>\n{{\n    {body}\n}}\n\
         fn f(d: impl Default) -> u8 {{ 1 }}\n"
    ));
    let found = defaults(&src);
    let types: Vec<&str> = found.iter().map(|(t, _, _)| t.as_str()).collect();
    assert_eq!(types, ["H", "Buf", "W", "Wrapped"], "{found:?}");
    assert_eq!(word_pairs(&src, "Default", "for"), found.len());
    assert!(
        found.iter().all(|(_, _, b)| logic_in(b).is_some()),
        "{found:?}"
    );
}

#[test]
fn a_free_fn_new_is_labelled_free_and_a_method_by_its_innermost_impl() {
    let src = strip_literals(
        "impl A {\n    fn a() {}\n}\n\
         pub fn new() -> u8 { 1 }\n\
         impl B {\n    fn f() { struct C; impl C { fn new() -> u8 { 2 } } }\n    \
         fn new() -> Self { Self }\n}\n",
    );
    let types: Vec<String> = news(&src).into_iter().map(|(t, _)| t).collect();
    assert_eq!(types, ["(free fn)", "C", "B"]);
    assert_eq!(word_pairs(&src, "fn", "new"), types.len());
}

/// cargo-mutants never visits an item nested in a function it skips.
#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_nested_fn() {
    refuse(" fn h() -> u8 { 1 } Self { n: h() } ");
}

#[test]
fn the_guard_finds_each_fn_new_with_its_impl_type() {
    let src = strip_literals(
        "impl<T: X> Foo<T> {\n    pub fn new(a: T) -> Self { Self::build(a) }\n}\n\
         impl Bar for Baz { fn new_ish() {} }\n\
         trait Q { fn new() -> Self; }\n\
         impl Default for Baz {\n    fn new() -> Self {\n        // if a comment\n        \
         Self { a: \"if\" }\n    }\n}\n\
         #[cfg(test)]\nmod tests {\n    impl T { fn new() -> u8 { if x { 1 } else { 2 } } }\n}\n",
    );
    let code = without_test_modules(&src);
    let found = news(&code);
    let types: Vec<&str> = found.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(types, ["Foo", "Baz"]);
    // Trait Q's body-less `fn new` is a token the scanner does not return, so the
    // coverage check would refuse it.
    assert_eq!(word_pairs(&code, "fn", "new"), found.len() + 1);
    assert!(
        found.iter().all(|(_, b)| logic_in(b).is_none()),
        "{found:?}"
    );
}

#[test]
fn a_delegating_call_or_a_plain_struct_literal_is_no_logic() {
    for body in [
        " Self::from_forms(secrets) ",
        " Self { a, b: Vec::new(), c: Arc::new(Mutex::new(State::default())), d: x.into() } ",
        " Self { inner, stream: redaction.stream_of(&r) } ",
        " Self { n: vec![], m: format!(\"x\") } ",
    ] {
        let body = body.replace("stream_of", "clone");
        assert_eq!(logic_in(&strip_literals(&body)), None, "{body}");
    }
}

/// cargo-mutants deletes a field of a struct literal with a base: not a plain literal.
#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_struct_base() {
    // A plain base: only the `..` rule refuses it (`..Self::default()` also trips the method
    // call rule on its second dot).
    refuse(" Self { inner, ..base } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_branch() {
    refuse(" if a { Self { a } } else { Self { a: 0 } } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_statement() {
    refuse(" let a = 1; Self { a } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_an_operator() {
    refuse(" Self { burst: rate * 2 } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_method_call() {
    refuse(" Self { burst: rate.max(1) } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_closure_and_a_not() {
    refuse(" Self { v: x.into_iter().filter(|f| !f.is_empty()).collect() } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_question_mark() {
    refuse(" Ok(Self { v: parse(x)? }) ");
}

/// G1: a path call whose qualifier is a primitive or std type, module or trait is logic.
#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_primitive_ufcs_call() {
    refuse(" Self { burst: usize::max(rate, 1) } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_ufcs_saturating_add() {
    refuse(" Self { end: u64::saturating_add(start, len) } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_ufcs_then_some() {
    refuse(" Self { v: bool::then_some(on, x) } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_std_path_call() {
    refuse(" Self { a: std::cmp::min(a, b) } ");
}

#[test]
fn constructors_and_delegations_on_paths_are_no_logic() {
    for body in [
        " Self::build(a) ",
        " Self { v: Vec::with_capacity(n), s: String::from(x), a: Arc::new(x), d: Foo::default() } ",
        " Self { v: std::sync::Arc::new(x), w: u64::from(n), z: build(a) } ",
        " Self { v: Vec::<u8>::new() } ",
    ] {
        assert_eq!(logic_in(&strip_literals(body)), None, "{body}");
    }
}

/// G2: a turbofish method call is still a method call.
#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_turbofish_method_call() {
    refuse(" Self { total: sizes.into_iter().sum::<u64>() } ");
}

/// G3: a unary minus is logic (cargo-mutants deletes it).
#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_unary_minus() {
    refuse(" Self { offset: -delta } ");
}

#[test]
#[should_panic(expected = "holds")]
fn the_guard_refuses_a_negative_literal() {
    refuse(" Self { offset: -1 } ");
}

/// G5: the body is the first `{` after the parameter list at depth 0, not one inside the
/// generics or the return type; a `;` inside the return type is not a declaration's end.
#[test]
fn the_guard_finds_the_body_after_a_braced_return_type() {
    let src = strip_literals(
        "impl Foo {\n    fn new<T: Fn(u8)>(a: T) -> Bar<{ N }> { if a { x } else { y } }\n}\n\
         impl Baz {\n    fn new() -> [u8; 4] { [0, 1, 2, 3] }\n}\n\
         trait Q { fn new() -> [u8; 4]; }\n",
    );
    let found = news(&src);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(
        word_pairs(&src, "fn", "new"),
        3,
        "trait Q's declaration disagrees"
    );
    assert_eq!(found[0].0, "Foo");
    assert!(logic_in(&found[0].1).is_some(), "{found:?}");
    assert_eq!(found[1], ("Baz".to_owned(), " [0, 1, 2, 3] ".to_owned()));
}

/// Occurrences in `code` of the word `first`, whitespace, then the word `second` (no identifier
/// character before `first` or after `second`): a count simple enough to trust, which each
/// guard's structural scanner must match.
fn word_pairs(code: &str, first: &str, second: &str) -> usize {
    // Not `is_ident`, which takes `:` for paths: `std::default::Default for` is a pair.
    let word = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(first)
        .filter(|&(at, _)| {
            let after = &code[at + first.len()..];
            let rest = after.trim_start();
            !code[..at].ends_with(word)
                && rest.len() < after.len()
                && rest.starts_with(second)
                && !rest[second.len()..].starts_with(word)
        })
        .count()
}

/// The coverage proof: in `file` the scanner found as many `what` as the simple count
/// says are there. A false alarm is fixed by teaching the scanner the shape, never by an
/// allowlist.
fn assert_scanned(file: &str, what: &str, simple: usize, scanned: usize) {
    assert_eq!(
        simple, scanned,
        "{file}: {simple} {what} by token count, {scanned} by the scanner; teach the scanner"
    );
}

#[test]
#[should_panic(expected = "by token count")]
fn the_count_check_refuses_a_disagreement() {
    assert_scanned("x.rs", "Default impl", 1, 0);
}

#[test]
fn the_simple_counts_skip_identifiers_and_cross_lines() {
    let code = "impl Default\n    for A {}\nimpl MyDefault for B {}\nimpl Default fork\n\
                impl Defaultfor C {}\nfn new() {} fn newer() {} dfn new() {} fn  new() {} \
                fnnew() {}";
    assert_eq!(word_pairs(code, "Default", "for"), 1);
    assert_eq!(word_pairs(code, "fn", "new"), 2);
}

#[test]
fn an_impl_block_opens_outside_brackets_and_an_impl_in_a_type_has_none() {
    fn at(s: &str) -> Option<&str> {
        block_open(s).map(|i| &s[..i])
    }
    let arrow = "impl<F: Fn() -> u8> Default for H<F> { x }";
    assert_eq!(at(arrow), Some("impl<F: Fn() -> u8> Default for H<F> "));
    let header = "impl<T> Default for W<{ N }>\nwhere\n    [(); { N }]: Sized,\n";
    assert_eq!(at(&format!("{header}{{ x }}")), Some(header));
    for none in [
        "impl Default) -> u8 { 1 }",
        "impl Default> { 1 }",
        "impl Iterator<Item = u8>;",
        "impl X } {",
    ] {
        assert_eq!(block_open(none), None, "{none}");
    }
}

/// Panics with "holds …" when `body` holds logic.
fn refuse(body: &str) {
    if let Some(why) = logic_in(&strip_literals(body)) {
        panic!("holds {why}");
    }
}
