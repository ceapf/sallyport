#![allow(clippy::unwrap_used)]
//! [`layout`] and [`again`] on their own (RT-AG-04): the screen a prompt is laid out on, the
//! gutter, the rows of the action's start and end above the question, and when a prompt can only
//! be denied. The approver loop around them is in `approve_tests.rs`.

use super::*;

fn size(columns: u16, rows: u16) -> Size {
    Size { columns, rows }
}

const SCREEN: Size = Size {
    columns: 80,
    rows: 24,
};

fn plain(action: &str) -> Prompt {
    Prompt {
        id: "p1".to_owned(),
        session: "s-1".to_owned(),
        call: 3,
        digest: "d-p1".to_owned(),
        action: action.to_owned(),
        truncated: false,
        note: None,
        risk_tags: vec![],
        full: None,
        full_unavailable: false,
    }
}

/// Request text with no run and no escape, `n` bytes long.
fn text(n: usize) -> String {
    "abcdefghij".chars().cycle().take(n).collect()
}

/// The guttered rows of `shown`, without the gutter.
fn guttered(shown: &str) -> Vec<&str> {
    shown
        .lines()
        .filter_map(|l| l.strip_prefix(GUTTER))
        .collect()
}

/// The terminal's size unknown: laid out at 80 columns, deny-only, and a line says why.
#[test]
fn an_unknown_size_lays_out_at_80_columns_and_is_deny_only() {
    let p = plain(&text(200));
    for s in [size(0, 24), size(80, 0), size(0, 0)] {
        let l = layout(&p, Some(s));
        assert!(l.deny_only, "{s:?}");
        assert!(
            l.shown
                .contains("  (the terminal's size is not known: this prompt can only be denied)\n"),
            "{}",
            l.shown
        );
        assert!(
            guttered(&l.shown)
                .iter()
                .all(|r| r.len() == 75 || r.len() == 50)
        );
        assert!(again(&p, s).deny_only, "{s:?}");
    }
    let control = layout(&p, Some(SCREEN));
    assert!(!control.deny_only, "control: {}", control.shown);
    assert!(
        !control.shown.contains("can only be denied"),
        "{}",
        control.shown
    );
    assert!(!again(&p, SCREEN).deny_only, "control");
}

/// Under 40 columns: laid out at 80, deny-only, and a line says why; 40 itself is enough.
#[test]
fn under_40_columns_a_prompt_is_deny_only() {
    let p = plain(&text(200));
    let narrow = layout(&p, Some(size(39, 24)));
    assert!(narrow.deny_only);
    assert!(
        narrow.shown.contains(
            "  (the terminal is narrower than 40 columns: this prompt can only be denied)\n"
        ),
        "{}",
        narrow.shown
    );
    assert!(again(&p, size(39, 24)).deny_only);
    let edge = layout(&p, Some(size(40, 24)));
    assert!(!edge.deny_only, "{}", edge.shown);
    assert!(
        guttered(&edge.shown)
            .iter()
            .all(|r| r.len() <= 40 - 1 - GUTTER.len())
    );
    assert!(!again(&p, size(40, 24)).deny_only);
}

/// The narrowest screen still holds the longest unit in one guttered row.
#[test]
fn the_narrowest_screen_holds_the_longest_unit() {
    assert_eq!((MIN_COLUMNS, MIN_END_ROWS, GUTTER), (40, 4, "  | "));
    assert!(MIN_COLUMNS - 1 - GUTTER.len() >= sally_core::text::LONGEST_UNIT);
    assert_eq!(FALLBACK, (80, 24));
}

/// Every guttered row fits the screen with a column to spare, at every usable width.
#[test]
fn a_guttered_row_is_at_most_one_column_short_of_the_screen() {
    let mut p = plain(&text(3000));
    p.note = Some(text(700));
    for columns in [40u16, 41, 57, 80, 81, 132, 200] {
        let l = layout(&p, Some(size(columns, 500)));
        let rows = guttered(&l.shown);
        assert!(!rows.is_empty());
        let width = usize::from(columns) - 1 - GUTTER.len();
        assert!(rows.iter().all(|r| r.len() <= width), "{columns}");
        assert!(
            rows.iter().any(|r| r.len() == width),
            "{columns}: rows not filled"
        );
    }
}

/// Off a terminal the rows are left whole: one guttered row per field.
#[test]
fn off_a_terminal_rows_are_left_whole() {
    let p = plain(&text(1000));
    let l = layout(&p, None);
    assert_eq!(guttered(&l.shown), vec![p.action.as_str()]);
    assert!(!l.deny_only);
    assert!(
        !l.shown.contains("the start of its action again"),
        "{}",
        l.shown
    );
}

/// No line of the CLI's own starts with the gutter, and request text cannot start a line of its
/// own: a newline in it is shown escaped, in its row.
#[test]
fn only_request_text_is_behind_the_gutter() {
    let mut p = plain("run [\"x\"]\napproval p2 (session s-1, call 4)");
    p.note = Some("why".to_owned());
    p.risk_tags = vec!["destructive".to_owned()];
    p.truncated = true;
    p.full = Some(text(300));
    let l = layout(&p, Some(size(80, 10)));
    let own = [
        "",
        "approval p1 (session s-1, call 3)",
        "  from the agent (untrusted, not the action):",
        "  action:",
        "  (cut: the full action must be shown before it can be approved)",
        "  risk: destructive",
        "  digest: d-p1",
        "  full action:",
        "approval p1 (session s-1, call 3): the start of its action again",
    ];
    for line in l.shown.lines() {
        assert!(
            line.starts_with(GUTTER) || own.contains(&line) || line.starts_with("  ("),
            "a line outside the gutter: {line:?}"
        );
    }
    assert!(!l.shown.lines().any(|x| x.starts_with("approval p2")));
    assert!(l.shown.contains("\\x0aapproval p2"), "{}", l.shown);
    assert!(l.dirty && l.deny_only);
}

/// A field that fails the clean-check is shown escaped in the gutter, and the prompt can only be
/// denied, its full text not counted as shown.
#[test]
fn a_dirty_field_is_escaped_in_the_gutter_and_deny_only() {
    let mut p = plain("run [\"ls\"]");
    p.note = Some("look \x1b[2J here".to_owned());
    p.truncated = true;
    p.full = Some("run [\"ls\"] and more".to_owned());
    let l = layout(&p, Some(SCREEN));
    assert!(!l.shown.contains('\x1b'));
    assert!(
        l.shown.contains(&format!("{GUTTER}look \\x1b[2J here\n")),
        "{}",
        l.shown
    );
    assert!(l.dirty && l.deny_only && !l.full_shown);
    let control = layout(&plain("run [\"ls\"]"), Some(SCREEN));
    assert!(!control.dirty && !control.deny_only, "control");
}

/// The risk, cut and note lines are printed only when there is something to say, and the note
/// comes before the action.
#[test]
fn risk_cut_and_note_lines_only_when_present() {
    let bare = layout(&plain("run [\"ls\"]"), Some(SCREEN)).shown;
    for line in ["  risk:", "  (cut:", "  from the agent", "  full action:"] {
        assert!(!bare.contains(line), "{line}: {bare}");
    }
    let mut p = plain("run [\"ls\"]");
    p.note = Some("tidy up".to_owned());
    p.risk_tags = vec!["destructive".to_owned(), "network".to_owned()];
    p.truncated = true;
    p.full = Some("run [\"ls\", \"-la\"]".to_owned());
    let l = layout(&p, Some(SCREEN));
    let at = |s: &str| {
        l.shown
            .find(s)
            .unwrap_or_else(|| panic!("{s}: {}", l.shown))
    };
    assert!(at("  from the agent (untrusted, not the action):\n") < at("  action:\n"));
    assert!(at(&format!("{GUTTER}tidy up\n")) < at("  action:\n"));
    assert!(at("  action:\n") < at("  (cut: the full action must be shown"));
    assert!(at("  risk: destructive, network\n") < at("  digest: d-p1\n"));
    assert!(at("  digest: d-p1\n") < at("  full action:\n"));
    assert!(l.full_shown && !l.deny_only);
}

/// `n` rows of 75 characters, each starting with its number: `r0000`, `r0001`, …
fn numbered(n: usize) -> String {
    (0..n).map(|i| format!("r{i:04}{}", text(70))).collect()
}

/// The numbers of the [`numbered`] rows of `shown`, in order.
fn numbers(shown: &str) -> Vec<usize> {
    guttered(shown)
        .iter()
        .map(|r| r[1..5].parse().unwrap())
        .collect()
}

/// At 80x24 the again-block holds the first 10 and the last 10 rows of a long action and says
/// how many it left out between them; a risk line takes one of the last.
#[test]
fn the_actions_ends_above_the_question_are_20_rows_at_80x24() {
    let p = plain(&numbered(100));
    let a = again(&p, SCREEN);
    let ends: Vec<usize> = (0..10).chain(90..100).collect();
    assert_eq!(numbers(&a.shown), ends, "{}", a.shown);
    let left_out = "  (80 of 100 rows left out here, shown above; the end follows)";
    assert_eq!(a.shown.lines().nth(11), Some(left_out), "{}", a.shown);
    assert_eq!(a.shown.lines().count(), 24 - 1);
    assert!(!a.deny_only);
    let mut risky = p.clone();
    risky.risk_tags = vec!["destructive".to_owned()];
    let a = again(&risky, SCREEN);
    let ends: Vec<usize> = (0..10).chain(91..100).collect();
    assert_eq!(numbers(&a.shown), ends, "{}", a.shown);
    assert_eq!(a.shown.lines().count(), 24 - 1);
    // A short action fits whole, with no line about rows left out.
    let a = again(&plain("run [\"ls\"]"), SCREEN);
    assert_eq!(guttered(&a.shown), vec!["run [\"ls\"]"]);
    assert!(!a.shown.contains("left out"), "{}", a.shown);
}

/// An action whose rows just fit is shown whole; one row more is not.
#[test]
fn the_again_block_shows_a_whole_action_that_just_fits() {
    // Header, digest and the question take 3 rows.
    let a = again(&plain(&numbered(21)), SCREEN);
    assert_eq!(numbers(&a.shown), (0..21).collect::<Vec<_>>());
    assert!(!a.shown.contains("left out") && !a.deny_only, "{}", a.shown);
    let a = again(&plain(&numbered(22)), SCREEN);
    assert_eq!(numbers(&a.shown).len(), 20, "{}", a.shown);
    assert!(
        a.shown.contains("  (2 of 22 rows left out here"),
        "{}",
        a.shown
    );
}

/// At 40 columns the line about the rows left out takes two rows, and the block counts them: with
/// the question's row it is no taller than the screen. Rows counted here every 40 characters.
#[test]
fn a_narrow_again_block_is_no_taller_than_the_screen() {
    let a = again(&plain(&text(1_900)), size(40, 24));
    let rows: usize = a.shown.lines().map(|l| l.len().div_ceil(40)).sum();
    assert!(rows < 24, "{} rows and the question:\n{}", rows, a.shown);
    assert!(!a.deny_only);
}

/// Fewer than four rows of either end of the action above the question: deny-only. A shorter
/// action shown whole is enough.
#[test]
fn fewer_than_4_rows_of_either_end_of_the_action_is_deny_only() {
    let p = plain(&numbered(20));
    // Header, digest, the line about rows left out and the question take 4 rows.
    let short = again(&p, size(80, 11));
    assert_eq!(
        numbers(&short.shown),
        [0, 1, 2, 3, 17, 18, 19],
        "{}",
        short.shown
    );
    assert!(short.deny_only);
    let enough = again(&p, size(80, 12));
    assert_eq!(
        numbers(&enough.shown),
        [0, 1, 2, 3, 16, 17, 18, 19],
        "{}",
        enough.shown
    );
    assert!(!enough.deny_only);
    let two = plain(&text(2 * 75));
    let whole = again(&two, size(80, 5));
    assert_eq!(guttered(&whole.shown).len(), 2, "{}", whole.shown);
    assert!(!whole.deny_only);
    let cut = again(&two, size(80, 4));
    assert!(cut.deny_only, "{}", cut.shown);
}

/// At 80x24 a prompt of 19 action rows (23 rows and the question) fits; one of 20 does not, and
/// ends with the again-block.
#[test]
fn the_again_block_follows_from_the_first_row_too_many() {
    const AGAIN: &str = "the start of its action again";
    let fits = layout(&plain(&text(19 * 75)), Some(SCREEN));
    assert_eq!(fits.shown.lines().count(), 23, "{}", fits.shown);
    assert!(!fits.shown.contains(AGAIN), "{}", fits.shown);
    let over = layout(&plain(&text(20 * 75)), Some(SCREEN));
    assert!(over.shown.contains(AGAIN), "{}", over.shown);
}

/// A tall prompt whose again-block cannot hold four rows of each end of the action is deny-only,
/// though its own first rows were fine.
#[test]
fn a_tall_prompt_whose_again_block_is_too_short_is_deny_only() {
    let p = plain(&text(40 * 75));
    let short = layout(&p, Some(size(80, 11)));
    assert!(short.deny_only);
    let why = "  (the terminal has too few rows: this prompt can only be denied)\n";
    assert!(short.pages[0].contains(why), "{}", short.pages[0]);
    let control = layout(&p, Some(size(80, 12)));
    assert!(!control.deny_only, "control");
    assert!(!control.pages.concat().contains(why), "control");
    // Two reasons are no fewer than one: a cut action without its full text on that screen.
    let mut cut = p.clone();
    cut.truncated = true;
    cut.full_unavailable = true;
    assert!(layout(&cut, Some(size(80, 11))).deny_only);
    // Text that fails the clean-check is not told as a screen too short.
    let dirty = layout(&plain(&format!("\x1b{}", text(40 * 75))), Some(SCREEN));
    assert!(dirty.deny_only && !dirty.pages.concat().contains(why));
}

/// A full text that fails the clean-check makes the again-block deny-only too.
#[test]
fn a_dirty_full_text_makes_the_again_block_deny_only() {
    let mut p = plain("run [\"ls\"]");
    p.truncated = true;
    p.full = Some("run [\"ls\"] and \x1b[2J".to_owned());
    let a = again(&p, SCREEN);
    assert!(a.dirty && a.deny_only, "{}", a.shown);
    p.full = Some("run [\"ls\"] and more".to_owned());
    let a = again(&p, SCREEN);
    assert!(!a.dirty && !a.deny_only, "control: {}", a.shown);
}

/// Two dirty fields leave the prompt dirty (they do not cancel out), and the again-block says
/// so too.
#[test]
fn two_dirty_fields_keep_the_prompt_dirty() {
    let mut p = plain("run [\"\x1b\"]");
    p.note = Some("\x07".to_owned());
    let l = layout(&p, Some(SCREEN));
    assert!(l.dirty && l.deny_only);
    let a = again(&p, SCREEN);
    assert!(a.dirty && a.deny_only);
    let clean = again(&plain("run [\"ls\"]"), SCREEN);
    assert!(!clean.dirty && !clean.deny_only, "control");
}

/// A cut prompt's again-block is made from its full text, or, when that could not be sent, from
/// the cut action with a line that says so; the line counts toward the block's rows.
#[test]
fn a_cut_prompts_again_block_is_made_from_its_full_text() {
    let mut p = plain(&numbered(100));
    p.truncated = true;
    p.full = Some(numbered(300));
    let a = again(&p, SCREEN);
    let ends: Vec<usize> = (0..10).chain(290..300).collect();
    assert_eq!(numbers(&a.shown), ends, "{}", a.shown);
    assert!(
        a.shown.contains("  (280 of 300 rows left out here"),
        "{}",
        a.shown
    );
    assert!(!a.shown.contains("(cut:"), "{}", a.shown);
    assert_eq!(a.shown.lines().count(), 24 - 1);
    p.full_unavailable = true;
    let a = again(&p, SCREEN);
    let ends: Vec<usize> = (0..10).chain(91..100).collect();
    assert_eq!(numbers(&a.shown), ends, "{}", a.shown);
    assert_eq!(a.shown.lines().count(), 24 - 1);
    assert!(
        a.shown
            .contains("  (cut: the full action is too long to show)\n"),
        "{}",
        a.shown
    );
    assert!(
        !again(&plain(&text(100 * 75)), SCREEN)
            .shown
            .contains("(cut:")
    );
}

/// The first and the last row a page says it holds, and of how many.
fn page_rows(page: &str) -> (usize, usize, usize) {
    let line = page.lines().last().unwrap();
    let words: Vec<&str> = line.split(' ').collect();
    assert_eq!(
        line,
        format!(
            "  (approval p1, rows {} to {} of {} action from row {}; Enter goes on)",
            words[5],
            words[7],
            words[9],
            words[13].trim_end_matches(';')
        )
    );
    let n = |i: usize| words[i].trim_end_matches(',').parse().unwrap();
    (n(5), n(7), n(9))
}

/// Every page says at which row the action starts, so the rows of a note that runs over a page's
/// edge, with no label above them there, are not taken for the action's.
#[test]
fn every_page_says_where_the_action_starts() {
    let mut p = plain(&text(1_000));
    p.note = Some(text(500));
    let l = layout(&p, Some(size(40, 16)));
    // A blank line, the approval, the note's label (2 rows), 15 rows of the note, the action's.
    let start = 1 + 1 + 2 + 500_usize.div_ceil(35) + 1 + 1;
    assert_eq!(start, 21);
    for page in &l.pages {
        assert!(page.contains(", action from row 21; Enter"), "{page}");
    }
    let rows: Vec<_> = l.pages.iter().map(|x| page_rows(x)).collect();
    assert!(rows[1].0 < start, "the note runs over the edge: {rows:?}");
    assert!(l.pages[1].starts_with(GUTTER), "{}", l.pages[1]);
    // Without a note: the blank line, the approval and the label come before it.
    let l = layout(&plain(&text(40 * 75)), Some(SCREEN));
    assert!(l.pages[1].contains(", action from row 4; Enter"));
}

/// An approval's id that fails the clean-check is escaped in the page's own line too.
#[test]
fn a_page_line_is_clean() {
    let mut p = plain(&text(40 * 75));
    p.id = "p\x1b1".to_owned();
    let l = layout(&p, Some(SCREEN));
    assert!(l.pages[1].contains("  (approval p\\x1b1, rows 23 to "));
    assert!(l.deny_only && !l.pages.concat().contains('\x1b'));
}

/// The rows `text` takes when each line wraps every `width` characters, counted here.
fn rows_at(text: &str, width: usize) -> usize {
    text.lines().map(|x| x.len().div_ceil(width).max(1)).sum()
}

/// The pages of a prompt taller than the screen hold each of its lines once and in order, say
/// which rows they hold, and are, with the question's row, no taller than the screen: rows counted
/// here every `columns` characters.
#[test]
fn the_pages_hold_every_row_once() {
    let mut p = plain(&numbered(100));
    p.note = Some(text(700));
    p.risk_tags = vec!["destructive".to_owned()];
    for (columns, rows) in [(80, 24), (80, 13), (40, 24), (40, 16), (57, 17), (200, 30)] {
        let on = size(columns, rows);
        let whole = layout(&p, Some(size(columns, 60_000)));
        assert!(whole.pages.is_empty(), "control: it fits a tall screen");
        let l = layout(&p, Some(on));
        assert!(l.pages.len() > 1 && !l.deny_only, "{on:?}");
        let (mut held, mut next) = (String::new(), 1);
        for page in &l.pages {
            let taken = rows_at(page, usize::from(columns));
            assert!(taken < usize::from(rows), "{on:?}, {taken} rows:\n{page}");
            let lines = page.lines().count() - 1;
            let text: String = page.lines().take(lines).map(|x| format!("{x}\n")).collect();
            let (from, to, all) = page_rows(page);
            assert_eq!(from, next, "{on:?}");
            // A column is kept free, for a terminal that wraps on its last one.
            let usable = usize::from(columns) - 1;
            assert_eq!(to + 1 - from, rows_at(&text, usable), "{on:?}:\n{page}");
            assert_eq!(all, rows_at(&whole.shown, usable), "{on:?}");
            next = to + 1;
            held.push_str(&text);
        }
        assert_eq!(held, whole.shown, "{on:?}");
        assert!(l.shown.starts_with(&whole.shown), "{on:?}");
        assert!(l.shown.ends_with(&again(&p, on).shown), "{on:?}");
    }
}

/// At 80x24 a page holds 22 rows, its own line and the question; a prompt that fits, and one that
/// goes to no terminal, has no pages.
#[test]
fn a_page_holds_as_many_rows_as_fit() {
    let l = layout(&plain(&text(40 * 75)), Some(SCREEN));
    let rows: Vec<_> = l.pages.iter().map(|x| page_rows(x)).collect();
    assert_eq!(rows, [(1, 22, 44), (23, 44, 44)]);
    let fits = layout(&plain(&text(19 * 75)), Some(SCREEN));
    assert!(fits.pages.is_empty());
    let over = layout(&plain(&text(20 * 75)), Some(SCREEN));
    let rows: Vec<_> = over.pages.iter().map(|x| page_rows(x)).collect();
    assert_eq!(rows, [(1, 22, 24), (23, 24, 24)]);
    assert!(layout(&plain(&text(40 * 75)), None).pages.is_empty());
}

/// A cut prompt's pages hold its full text in the cut action's place; without a full text they
/// hold the cut action and say so.
#[test]
fn a_cut_prompts_pages_hold_its_full_text() {
    let mut p = plain("the cut action");
    p.truncated = true;
    p.full = Some(numbered(60));
    let pages = layout(&p, Some(SCREEN)).pages.concat();
    assert_eq!(numbers(&pages), (0..60).collect::<Vec<_>>(), "{pages}");
    assert!(!pages.contains("(cut:") && !pages.contains("the cut action"));
    p.action = numbered(40);
    p.full_unavailable = true;
    let l = layout(&p, Some(SCREEN));
    let pages = l.pages.concat();
    assert_eq!(numbers(&pages), (0..40).collect::<Vec<_>>(), "{pages}");
    assert!(pages.contains("  (cut: the full action is too long to show)\n"));
    assert!(l.deny_only);
}

/// A screen with no room for one row still gets every line, one to a page, and says on the first
/// why the prompt can only be denied when its size is the reason.
#[test]
fn a_screen_too_short_for_a_page_has_one_line_on_each() {
    let p = plain(&numbered(3));
    for rows in [1, 2, 3] {
        let l = layout(&p, Some(size(80, rows)));
        assert!(l.deny_only);
        // The blank line, the approval, why it is deny-only, the label, 3 rows and the digest.
        assert_eq!(l.pages.len(), 8, "{rows}: {:?}", l.pages);
        assert!(l.pages.iter().all(|x| x.lines().count() == 2));
    }
    let l = layout(&plain(&numbered(40)), Some(size(39, 24)));
    let why = "  (the terminal is narrower than 40 columns: this prompt can only be denied)\n";
    assert!(l.pages[0].contains(why), "{}", l.pages[0]);
}

/// A line that wraps is counted on its page as the rows it takes.
#[test]
fn a_line_that_wraps_is_counted_on_its_page() {
    let mut p = plain(&text(40 * 75));
    // "approval p1 (session " + 60 + ", call 3)" is 90 characters: two rows of 80 columns.
    p.session = "s".repeat(60);
    let l = layout(&p, Some(SCREEN));
    let rows: Vec<_> = l.pages.iter().map(|x| page_rows(x)).collect();
    assert_eq!(rows, [(1, 22, 45), (23, 44, 45), (45, 45, 45)]);
    assert_eq!(l.pages[0].lines().count(), 21 + 1);
}

/// A line of the CLI's own is counted as the rows it wraps to on a terminal that wraps on its
/// last column: 79 characters at 80 columns take one row, 80 take two.
#[test]
fn an_own_line_is_counted_as_the_rows_it_wraps_to() {
    let rows = |session: usize| {
        let mut p = plain(&text(100 * 75));
        p.session = "s".repeat(session);
        guttered(&again(&p, SCREEN).shown).len()
    };
    // "approval p1 (session " + session + ", call 3): the start of its action again"
    let fixed = "approval p1 (session , call 3): the start of its action again".len();
    assert_eq!(rows(79 - fixed), 20);
    assert_eq!(rows(80 - fixed), 19);
}

/// A prompt taller than the screen ends with the again-block, so the action's start is on the
/// last screen; one that fits does not repeat it.
#[test]
fn a_prompt_taller_than_the_screen_ends_with_its_start() {
    let tall = layout(&plain(&text(40 * 75)), Some(SCREEN));
    assert!(
        tall.shown
            .contains("approval p1 (session s-1, call 3): the start of its action again\n"),
        "{}",
        tall.shown
    );
    assert!(!tall.deny_only);
    let fits = layout(&plain(&text(10 * 75)), Some(SCREEN));
    assert!(
        !fits.shown.contains("the start of its action again"),
        "{}",
        fits.shown
    );
}
