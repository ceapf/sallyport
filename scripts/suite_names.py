#!/usr/bin/env python3
"""Holds the red-team tests, the suite document and the threat model to each other's names.

Run with `python3 -I scripts/suite_names.py <repository root>`; `make test-scripts` does, through
tests/scripts/suite_names_test.sh. Every failure is one line on stderr, and the exit code is 1.
`--tests <root>` prints each `<file> <test>` found instead.

- Every `rt_` test under crates/ is named in tests/redteam/REDTEAM_SUITE.md, or stands in
  tests/redteam/tests-not-in-the-suite, never both. Only a full name, or one a brace form
  (`rt_a_{b,c}_d`) writes out, names a test. A shortened name (`rt_a_…`, `rt_a_*`, or one that ends
  in `_`) names none, but some test's name must start so.
- Every test name the suite or that list writes exists.
- A row's Test column names the file of every test that carries the row's ID, and every
  `crates/…` path in it exists. It may name other files too.
- THREAT_MODEL.md cites every row, alone, in a list (`RT-FS-07, 08`) or in a range
  (`RT-FS-01..03`), or the row stands in tests/redteam/rows-not-in-the-threat-model, never both.
  Every row it cites exists. A lettered row (RT-SEC-06b) is cited only by its own ID, in full or as
  `06b` in a list: a range does not hold it.

A form the script cannot read is a failure, never skipped.
"""

import itertools
import re
import sys
from collections.abc import Iterator
from pathlib import Path

SUITE = "tests/redteam/REDTEAM_SUITE.md"
MODEL = "THREAT_MODEL.md"
WAITING = "tests/redteam/tests-not-in-the-suite"
UNCITED = "tests/redteam/rows-not-in-the-threat-model"

# `fn rt_…` where a function is declared, and the same words in any other form.
DECLARED = re.compile(r"\s*(?:pub(?:\([a-z]+\))? )?(?:async )?fn (rt_[a-z0-9_]+)\s*[(<]")
MENTIONED = re.compile(r"\bfn\s+(?:r#)?rt_|\bfn\s*$")
# A function whose name a macro fills in, `fn $name` or `fn [<…>]`.
FILLED_IN = re.compile(r"\bfn\s+(?:\$(\w+)\b(?!:)|\[)")
COMMENT = re.compile(r"\s*//")
TEST_ATTRIBUTE = re.compile(r"\s*#\[(?:tokio::)?test\b")

# A test name as the suite writes it. It ends at the closing backtick, or it is not read.
WRITTEN = re.compile(
    r"(?<![A-Za-z0-9])(?<![A-Za-z0-9]_)rt\\?_(?:\w|\{[^{}\s]*\})*(?:\.rs|…|\*)?"
)
BRACES = re.compile(r"\{([a-z0-9_]+(?:,[a-z0-9_]+)+)\}")
# What the suite says about names in general: the pattern itself, the bare prefix and the module.
PATTERN = "`rt_<category>_<nn>_…`"
GENERAL = frozenset({"rt_", "rt_tests"})

TEST_ID = re.compile(r"rt_([a-z]+)_(\d\d)([a-z]?)_")
ROW = re.compile(r"\| (RT-[A-Z]+-\d\d[a-z]?) \|")
# A table's row that starts with a row's ID, however it is written.
ANY_ROW = re.compile(r"[\s>]*\|?[\s*`_~\[]*(RT-[A-Z]+-\d\d[a-z]?)(?![A-Za-z0-9])[^|]*\|")
PATH = re.compile(r"crates/[\w./-]+")
ODD_PATH = re.compile(r"crates/[\w./-]*[{\[*?<…]")

# A row's ID and what follows it in a list or range. A number followed by a word is no item (`04
# MiB`), but for `when they land`.
ITEM = r"\d\d[a-z]?(?!\w)(?:\.\.\d\d[a-z]?(?!\w))?"
CITED = re.compile(rf"(?<!\w)RT-([A-Z]+)-({ITEM}(?:, ?{ITEM}(?=\s*(?:[^\w\s]|$|when\b)))*)")
# What a reader takes for one more item of the list, and CITED did not.
GOES_ON = re.compile(
    r"(?:[\s*`_]*(?:[,;/&+–—-]|\.{2,}|…|(?:and|or|plus|to|through)\b))+[\s*`_]*\d\d[a-z]?(?!\w)"
)
ANY_ID = re.compile(r"(?<!\w)RT-(?:\w|-|…)*")
PLAIN_ID = re.compile(r"RT-[A-Z]+-\d\d[a-z]?")

TEST_LINE = re.compile(r"(rt_[a-z0-9_]*[a-z0-9])")
UNCITED_LINE = re.compile(r"(RT-[A-Z]+-\d\d[a-z]?) #[1-9]\d* \S(?:.*\S)?")


class Report:
    """The failures found so far."""

    def __init__(self) -> None:
        self.failures: list[str] = []

    def add(self, text: str) -> None:
        self.failures.append(text)


def is_test(above: list[str]) -> bool:
    """Whether a function is a test, by the attributes and comments directly above it."""
    for line in reversed(above):
        if TEST_ATTRIBUTE.match(line):
            return True
        code = line.partition("//")[0].rstrip()
        if not COMMENT.match(line) and (not code or code.endswith((";", "{", "}"))):
            return False
    return False


def find_tests(root: Path, report: Report) -> dict[str, list[str]]:
    """Each rt_ test under crates/, with the files that declare one of that name. An rt_ function
    with no test attribute this script sees is a helper only when its file calls it; no name in the
    suite may stand for a helper."""
    tests: dict[str, list[str]] = {}
    for path in sorted((root / "crates").rglob("*.rs")):
        file = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        code = "\n".join(line.partition("//")[0] for line in lines)
        for number, line in enumerate(lines, 1):
            if COMMENT.match(line):
                continue
            if declared := DECLARED.match(line):
                if is_test(lines[: number - 1]):
                    tests.setdefault(declared[1], []).append(file)
                elif not re.search(rf"(?<!fn )\b{declared[1]}(?:::<[^;()]*>)?\(", code):
                    report.add(
                        f"{file}: line {number} declares {declared[1]}, which nothing here calls"
                        " and which has no test attribute this check knows directly above it"
                    )
            elif MENTIONED.search(line):
                report.add(
                    f"{file}: line {number} declares an rt_ function in a form this check"
                    " does not know"
                )
            elif (filled := FILLED_IN.search(line)) and not (
                filled[1] and re.search(rf"\bfn \${filled[1]}:ident\b", text)
            ):
                report.add(
                    f"{file}: line {number} makes a function whose name a macro fills in: take"
                    " `fn $name:ident`, so that `fn <name>` stands where the macro is called"
                )
    return tests


def expand(name: str) -> list[str]:
    """The names a brace form writes out; the name itself when it holds none."""
    parts = BRACES.split(name)
    choices = [part.split(",") if index % 2 else [part] for index, part in enumerate(parts)]
    return ["".join(choice) for choice in itertools.product(*choices)]


def names_in_suite(
    root: Path, suite: list[str], tests: dict[str, list[str]], report: Report
) -> set[str]:
    """The tests the suite names in full. Every other form is checked here and names none."""
    files = {path.name for path in (root / "crates").rglob("rt_*.rs")}
    named: set[str] = set()
    for number, line in enumerate(suite, 1):
        where = f"written in the suite (line {number})"
        line = line.replace(PATTERN, "")
        for match in WRITTEN.finditer(line):
            token = match[0]
            follows = line[match.end() : match.end() + 1]
            ended = follows == "`"
            if ended and token in GENERAL:
                continue
            if ended and token.endswith(".rs"):
                if token not in files:
                    report.add(f"{token}: {where}, and no file under crates/ has that name")
                continue
            cut = token.endswith(("_", "…", "*"))
            stems = expand(token.rstrip("…*"))
            if (
                not ended
                or (cut and len(stems) > 1)
                or any(re.fullmatch(r"rt_[a-z0-9_]*", stem) is None for stem in stems)
            ):
                report.add(
                    f"line {number} of the suite writes a test name in a form this check does"
                    f" not know: {token}{follows}"
                )
            elif cut:
                if not any(test.startswith(stems[0]) for test in tests):
                    report.add(f"{token}: {where}, and no test's name starts so")
            else:
                for stem in stems:
                    if stem in tests:
                        named.add(stem)
                    else:
                        report.add(f"{stem}: {where}, and no test has that name")
    return named


def find_rows(suite: list[str], report: Report) -> dict[str, str]:
    """Each row of the category tables (header `| ID |`, last column Test), with its Test column."""
    rows: dict[str, str] = {}
    counts: dict[str, int] = {}
    changed: dict[str, int] = {}  # the rows of a table that says what an earlier test became
    in_table = in_changes = False
    bars = 0  # in the category table's header: a row has as many, or more in its code spans
    for number, line in enumerate(suite, 1):
        if not line.startswith("|"):
            in_table = in_changes = False
        if line.startswith("| Row | Old |"):
            in_changes = True
        elif line.startswith("| ID |") and line.endswith("| Test |"):
            in_table = True
            bars = line.count("|")
        elif in_table and not line.startswith("|---"):
            row = ROW.match(line)
            if row is None:
                report.add(f"line {number} of the suite: a category table's row has no plain ID")
            elif line.count("|") < bars or not line.endswith("|"):
                report.add(f"line {number} of the suite: {row[1]} has a column too few")
            else:
                # From the right: a code span in an earlier column may hold a `|`.
                rows[row[1]] = line.rstrip("|").rpartition("|")[2]
                counts[row[1]] = counts.get(row[1], 0) + 1
        elif row := ANY_ROW.match(line):
            if in_changes:
                changed[row[1]] = number
            else:
                report.add(
                    f"line {number} of the suite: {row[1]} stands in a table this check does not"
                    " read"
                )
    for row_id, number in changed.items():
        if row_id not in rows:
            report.add(f"line {number} of the suite: {row_id} is in no category table")
    for row_id, count in counts.items():
        if count > 1:
            report.add(f"{row_id}: {count} rows of that ID")
    return rows


def check_files(
    root: Path, rows: dict[str, str], tests: dict[str, list[str]], waiting: set[str], report: Report
) -> None:
    """Each test's file is in its row's Test column, and each path there exists."""
    columns = {row_id: set(PATH.findall(column)) for row_id, column in rows.items()}
    for row_id, column in rows.items():
        for odd in ODD_PATH.findall(column):
            report.add(f"{row_id}: its Test column writes a path this check does not read: {odd}")
    for row_id, paths in columns.items():
        for path in sorted(paths):
            if not (root / path).exists():
                report.add(f"{row_id}: its Test column names {path}, which does not exist")
    for test, files in sorted(tests.items()):
        carried = TEST_ID.match(test)
        if carried is None:
            report.add(f"{files[0]}: {test} does not start with a row's ID")
            continue
        row_id = f"RT-{carried[1].upper()}-{carried[2]}{carried[3]}"
        if row_id not in rows:
            if test not in waiting:
                report.add(f"{test}: the suite has no row {row_id}")
            continue
        for file in sorted(set(files) - columns[row_id]):
            report.add(f"{row_id}: its Test column does not name {file}, which holds {test}")


def cited_in(line: str, below: str, number: int, report: Report) -> Iterator[str]:
    """The IDs of the rows one line of the threat model cites; `below` is the line under it."""
    where = f"{MODEL} line {number}"
    for odd in ANY_ID.findall(line):
        if PLAIN_ID.fullmatch(odd) is None:
            report.add(f"{where} holds a row's ID in a form this check does not know: {odd}")
    for match in CITED.finditer(line):
        # A list may be broken over two lines of a tree, past the tree's own bars.
        rest = f"{line[match.end() :]} {below.lstrip(' │|')}"
        if more := GOES_ON.match(rest):
            report.add(
                f"{where} holds a list this check does not read, after {match[0]}:"
                f" {more[0].strip()} (write `RT-FS-07, 08` on one line)"
            )
        for item in match[2].split(","):
            first, dots, last = item.strip().partition("..")
            written = f"RT-{match[1]}-{item.strip()}"
            if not dots:
                yield written
            elif not (first.isdigit() and last.isdigit()):
                report.add(f"{where} holds a range with a lettered end: {written}")
            elif int(first) > int(last):
                report.add(f"{where} holds a range that runs backwards: {written}")
            else:
                for value in range(int(first), int(last) + 1):
                    yield f"RT-{match[1]}-{value:02}"


def find_citations(root: Path, rows: dict[str, str], report: Report) -> set[str]:
    """The rows THREAT_MODEL.md cites."""
    cited: set[str] = set()
    lines = (root / MODEL).read_text(encoding="utf-8").splitlines()
    for number, (line, below) in enumerate(zip(lines, [*lines[1:], ""], strict=True), 1):
        for row_id in cited_in(line, below, number, report):
            cited.add(row_id)
            if row_id not in rows:
                report.add(f"{MODEL} line {number} cites {row_id}, and the suite has no such row")
    return cited


def read_list(root: Path, file: str, form: re.Pattern[str], report: Report) -> set[str]:
    """The names a list holds: one a line, in byte order, none twice; `#` starts a comment line."""
    names: set[str] = set()
    previous = ""
    for number, line in enumerate((root / file).read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("#"):
            continue
        match = form.fullmatch(line)
        if match is None:
            report.add(f"{file} line {number} is not in the form the list's header gives")
            continue
        name = match[1]
        if name <= previous:
            report.add(f"{file} line {number} is out of byte order or written twice: {name}")
        previous = name
        names.add(name)
    return names


def check(root: Path) -> tuple[Report, str]:
    """Every rule over the tree at `root`: the failures, and the line that sums up a good tree."""
    report = Report()
    suite = (root / SUITE).read_text(encoding="utf-8").splitlines()
    tests = find_tests(root, report)
    waiting = read_list(root, WAITING, TEST_LINE, report)
    uncited = read_list(root, UNCITED, UNCITED_LINE, report)
    named = names_in_suite(root, suite, tests, report)
    rows = find_rows(suite, report)
    cited = find_citations(root, rows, report)

    for found, nothing in (
        (tests, "no rt_ test under crates/"),
        (rows, "no row in the suite"),
        (cited, f"{MODEL} cites no row"),
    ):
        if not found:
            report.add(nothing)

    for test in sorted(tests.keys() - named - waiting):
        report.add(f"{test}: not named in the suite in full and not on the waiting list")
    for test in sorted(named & waiting):
        report.add(f"{test}: named in the suite and on the waiting list")
    for test in sorted(waiting - tests.keys()):
        report.add(f"{test}: on the waiting list, and no test has that name")
    check_files(root, rows, tests, waiting, report)

    for row_id in sorted(rows.keys() - cited - uncited):
        report.add(
            f"{row_id}: {MODEL} does not cite it, and it is not on the list of rows that wait"
        )
    for row_id in sorted(cited & uncited):
        report.add(f"{row_id}: cited in {MODEL} and on the list of rows that wait")
    for row_id in sorted(uncited - rows.keys()):
        report.add(f"{row_id}: on the list of rows that wait, and the suite has no such row")
    return report, (
        f"{len(tests)} tests, {len(waiting)} waiting; {len(rows)} rows, {len(uncited)} not cited"
    )


def main(arguments: list[str]) -> int:
    """Checks the tree the one argument names, or lists its tests after `--tests`."""
    list_tests = arguments[:1] == ["--tests"]
    roots = arguments[1:] if list_tests else arguments
    if len(roots) != 1:
        print("usage: suite_names.py [--tests] <repository root>", file=sys.stderr)
        return 2
    root = Path(roots[0])
    try:
        if list_tests:
            report = Report()
            for test, files in sorted(find_tests(root, report).items()):
                for file in files:
                    print(file, test)
        else:
            report, summary = check(root)
            if not report.failures:
                print(f"suite-names: {summary}")
    except (OSError, UnicodeDecodeError) as error:
        print(f"suite-names: {error}", file=sys.stderr)
        return 2
    for failure in report.failures:
        print(f"suite-names: {failure}", file=sys.stderr)
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
