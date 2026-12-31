#!/usr/bin/env python3
"""Runs the mutants of a branch's own change by the Makefile's lists.

`make mutants-diff` starts it (`python3 -I scripts/mutants_diff.py [--list] [<commit>]`, from the
repository root). The change is what HEAD adds to its merge base with <commit>, which is
origin/main if none is given. `--list` prints the plan and runs nothing. MUTANTS_DIFF_ONLY=<file>
takes one file of the plan alone; the others are named as left out.

Every file runs through the mutation target of its own list, so with that target's tests, limits,
lock and gate; what differs is `--in-diff`. For each file of the lists:

- a line of it changed that is no comment, and the change holds mutants of it: those run, and if its
  tests changed too, the plan names them and says that the rest of the file does not run;
- such a line changed, but none with a mutant: the whole file runs, also if a comment changed inside
  a function, which cargo-mutants takes for a change of that function;
- only its tests changed: the whole file runs, since a test that lost its hold shows only there;
- the file was in no list at the merge base: the whole file runs;
- every mutant of the change turned out not to build, each by an error of its own: the whole file
  runs after it, since the gate takes no run in which nothing was tested. If the build of one
  crashed or left no log, the file is red as it stands: that mutant was never tested.

A run takes files of one list that all run whole or all by their change, RUN_FILES and RUN_MUTANTS
at most; a file with more mutants runs alone. The gate judges the run, and the script each file of
it: its results have to be as many as the plan has mutants for it, and none missed or never tested.
That can turn a run red that the gate let pass. Where the gate is red, so is each file that it is
red for, and every file if it refused the run as a whole, as for a slow test of the baseline. The
one exception is a file of whose change nothing could be built: it runs whole, as above.

A file's tests are the test modules that it declares under `#[cfg(test)]`, and theirs, and
`<name>_tests.rs` beside `<name>.rs`, whoever declares it, and the module inside it. Those that it
had at the merge base count too. What a listed module declares also holds the listed files under its
folder that have no tests of their own: the folder of a mod.rs or a lib.rs, or x/ of an x.rs.

Everything else that changed is named, and does not run: a listed file of which only comments
changed, or that holds no mutant; the other listed files of a module whose tests changed, and a
listed file with no tests of its own beside tests that changed (one that has some is not named
there), of which at most their own change runs; a file taken off its list; the test arguments of a
list; and every other changed or deleted file of the repository, wherever it lies. A listed file may
compile it in (profiles/), a test may read it (tests/, images/, fuzz/, a document), and every run is
built and judged by some (Cargo.toml, the Makefile, .cargo/mutants.toml, .config/nextest.toml).
Whoever changed one of these runs whole each listed file that reads it, or whose tests do. The
nightly runs every list whole and stays the rule for zero survivors: a mutant in a line that did not
change, which a changed function no longer catches, shows only there.

Variables of the outer `make` and of the environment that would narrow a run (MUTANTS_SHARD, a
list of one file) do not reach the runs. A tree with changes that are not committed is refused, and
so is a test module that the script cannot read or whose file it cannot find, a listed file that is
gone, and a changed text under crates/ that is not UTF-8. The exit code is 1 if any run is red,
2 if there is no plan. Tested by tests/scripts/mutants_diff_test.sh.
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from difflib import SequenceMatcher, unified_diff
from pathlib import Path, PurePosixPath
from typing import Final, Literal, NamedTuple, NoReturn

OUT = Path("target/mutants-diff")
LIST = re.compile(
    r"^(MUTANTS_FILES|MUTANTS_WIDE_(?!PACKAGE_|TESTS_)[A-Z0-9_]+) :?= ?(.*)$", re.MULTILINE
)
PACKAGE = re.compile(r"^(MUTANTS(?:_WIDE)?_PACKAGE(?:_[A-Z0-9_]+)?) :?= ?(.*)$", re.MULTILINE)
TESTS = re.compile(r"^(MUTANTS_WIDE_TESTS_[A-Z0-9_]+) :?= ?(.*)$", re.MULTILINE)
TARGET = re.compile(r"^(mutants(?:-wide-[a-z0-9-]+)?):", re.MULTILINE)
# What decides how a mutant is made and which tests run on it, beside the lists.
SETTINGS = (".cargo/mutants.toml", ".config/nextest.toml")
# Said of a file whose change alone runs, though its tests changed.
TESTS_TOO = "its tests changed too, the rest of the file does not run"
# How a file of a run ended.
End = Literal["green", "RED", "not one could be built"]
GREEN: Final = "green"
RED: Final = "RED"
UNBUILT: Final = "not one could be built"
# A run of several files builds the tree and runs the unmutated tests once for them all. It holds
# the disk lock to its end, for which the tests of the disk floor wait 20 minutes at most. These two
# are meant to end it before that, at about a minute a mutant; nothing holds it to that.
RUN_FILES = 6
RUN_MUTANTS = 15
# The files whose modules stand beside them.
ROOTS = ("mod.rs", "lib.rs", "main.rs")
MODULE = re.compile(r"(\s*)(?:pub(?:\([a-z ]+\))? )?mod ([a-z0-9_]+);")
ATTRIBUTE = re.compile(r"\s*#\[(.*)\]\s*$")
CFG_TEST = re.compile(r"cfg\(.*\btest\b.*\)")
PATH = re.compile(r'path = "([^"]+)"')
COMMENT_OR_BLANK = re.compile(r"\s*(?://.*)?$")
INLINE = re.compile(r"(?:pub(?:\([a-z ]+\))? )?mod [a-z0-9_]+ \{")
RAW = re.compile(r'\bb?r(#*)"')
HUNK = re.compile(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class Listed(NamedTuple):
    """One file of a mutation list."""

    variable: str
    package: str

    @property
    def target(self) -> str:
        return target_of(self.variable)


class Lists(NamedTuple):
    """What a Makefile says of the mutation runs."""

    files: dict[str, Listed]
    tests: dict[str, str]


class Tree(NamedTuple):
    """The files of HEAD, as they lie here, or, with `base`, those of that commit."""

    base: str = ""
    files: frozenset[str] = frozenset()
    changed: frozenset[str] = frozenset()

    def has(self, file: str) -> bool:
        return file in self.files if self.base else Path(file).is_file()

    def read(self, file: str) -> str:
        if self.base and file in self.changed:
            return output("git", "show", f"{self.base}:{file}")
        return Path(file).read_text(encoding="utf-8")


HERE = Tree()


class Step(NamedTuple):
    """One file of the plan."""

    file: str
    listed: Listed
    whole: bool
    mutants: int
    why: str


def stop(message: str) -> NoReturn:
    print(f"mutants-diff: {message}", file=sys.stderr)
    sys.exit(2)


def target_of(variable: str) -> str:
    if variable == "MUTANTS_FILES":
        return "mutants"
    return "mutants-wide-" + variable.removeprefix("MUTANTS_WIDE_").lower().replace("_", "-")


def environment() -> dict[str, str]:
    """This process's environment, without what an outer make or a shell would narrow a run by."""
    make = ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "GNUMAKEFLAGS", "MAKELEVEL", "MAKEFILES")
    kept = os.environ.items()
    return {k: v for k, v in kept if k not in make and not k.startswith("MUTANTS_")}


def output(*command: str) -> str:
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        stop(f"{' '.join(command[:3])} failed with exit {done.returncode}: {done.stderr.strip()}")
    return done.stdout


def lists_of(makefile: str) -> Lists:
    """Every file of every mutation list that `makefile` gives, by its path."""
    # Without `check`: make -pn ends with an error for a makefile whose target is refused, and
    # prints its variables all the same. A target without its list is refused below.
    command = ["make", "-pn", "-f", makefile, "mutants-paths"]
    printed = subprocess.run(
        command, capture_output=True, text=True, check=False, env=environment()
    ).stdout
    packages = dict(PACKAGE.findall(printed))
    files: dict[str, Listed] = {}
    targets = set()
    for variable, entries in LIST.findall(printed):
        name = variable.replace("MUTANTS_WIDE_", "MUTANTS_WIDE_PACKAGE_")
        name = name.replace("MUTANTS_FILES", "MUTANTS_PACKAGE")
        if not packages.get(name):
            stop(f"{makefile} gives {variable} no package ({name})")
        targets.add(target_of(variable))
        for entry in entries.split():
            for file in sorted(glob.glob(entry)) if re.search(r"[*?[]", entry) else [entry]:
                files[file] = Listed(variable, packages[name])
    if bare := set(TARGET.findall(printed)) ^ targets:
        stop(f"{makefile}: no list and target together: {', '.join(sorted(bare))}")
    if not files:
        stop(f"{makefile} gives no mutation list")
    return Lists(files, dict(TESTS.findall(printed)))


def attributes_above(file: str, lines: list[str], number: int) -> list[str]:
    """The attributes of the item at `lines[number]`."""
    attributes = []
    for above in reversed(lines[:number]):
        if attribute := ATTRIBUTE.match(above):
            attributes.append(attribute[1])
        elif not above.strip():
            break
        elif COMMENT_OR_BLANK.match(above):
            continue
        elif above.rstrip().endswith("]"):
            stop(f"{file}:{number + 1}: an attribute over several lines is not read here")
        else:
            break
    return attributes


def inline_tests(file: str, text: str) -> set[int]:
    """The numbers of the lines of `text` that stand in a test module inside `file` itself."""
    lines = text.splitlines()
    inside: set[int] = set()
    for number, line in enumerate(lines):
        if not INLINE.match(line):
            continue
        if any(CFG_TEST.search(a) for a in attributes_above(file, lines, number)):
            inside.update(range(number + 1, end_of(lines, number) + 2))
    return inside


def end_of(lines: list[str], number: int) -> int:
    """The index of the last line of the module that begins at `lines[number]`."""
    if lines[number].partition("//")[0].rstrip().endswith("}"):
        return number
    closing = ""
    for index in range(number + 1, len(lines)):
        line = lines[index]
        # rustfmt puts the module's own closing brace alone at the start of a line. A raw text over
        # several lines may hold such a line too. So may an ordinary one, or a comment in `/*`: the
        # module ends too early here then, and a change of tests behind that line counts as code.
        if not closing and line.rstrip() == "}":
            return index
        if closing or not COMMENT_OR_BLANK.match(line):
            closing = open_text(line, closing)
    # Not found: what follows counts as tests, and a change there as a change of the tests.
    return len(lines) - 1


def open_text(line: str, closing: str) -> str:
    """What closes the raw text that is open at the end of `line`; `closing`: at its start."""
    while True:
        if closing:
            _, found, line = line.partition(closing)
            if not found:
                return closing
        raw = RAW.search(line)
        if not raw:
            return ""
        closing, line = f'"{raw[1]}', line[raw.end() :]


def test_modules(tree: Tree, file: str, *, is_test: bool, by_path: bool) -> set[str]:
    """The files of the test modules that `file` declares, and of theirs."""
    lines = tree.read(file).splitlines()
    parent = PurePosixPath(file).parent
    own = PurePosixPath(file)
    # Where rustc looks for `mod x;`: beside mod.rs, lib.rs, main.rs and a file that a `#[path]`
    # names, and in a folder of the file's own name else.
    folder = parent if by_path or own.name in ROOTS else parent / own.stem
    found: set[str] = set()
    for number, line in enumerate(lines):
        module = MODULE.match(line)
        if not module:
            continue
        if module[1]:
            stop(f"{file}:{number + 1}: a module declared inside another one is not read here")
        attributes = attributes_above(file, lines, number)
        if not is_test and not any(CFG_TEST.search(a) for a in attributes):
            continue
        named = next((p[1] for a in attributes if (p := PATH.search(a))), None)
        name = module[2]
        places = [parent / named] if named else [folder / f"{name}.rs", folder / name / "mod.rs"]
        place = next((p for p in map(os.path.normpath, places) if tree.has(p)), None)
        if place is None:
            stop(f"{file}:{number + 1}: the file of the test module `{name}` is not found")
        if place not in found:
            found |= {place} | test_modules(tree, place, is_test=True, by_path=named is not None)
    return found


def tests_of(files: dict[str, Listed], tree: Tree = HERE) -> tuple[dict[str, set[str]], set[str]]:
    """For each listed file, the files that hold its tests; and those with none of their own."""
    declared = {f: test_modules(tree, f, is_test=False, by_path=False) - set(files) for f in files}
    tests: dict[str, set[str]] = {}
    for file, own in declared.items():
        path = PurePosixPath(file)
        beside = str(path.with_name(f"{path.stem}_tests.rs"))
        tests[file] = own | ({beside} if tree.has(beside) else set())
    without = [f for f in files if not tests[f] and not inline_tests(f, tree.read(f))]
    for file, own in declared.items():
        for other in without:
            if folder_of(file) in PurePosixPath(other).parents:
                tests[other] = tests[other] | own
    return tests, set(without)


def folder_of(file: str) -> PurePosixPath:
    """The folder that holds the modules under `file`."""
    path = PurePosixPath(file)
    return path.parent if path.name in ROOTS else path.with_suffix("")


def mutants(package: str, file: str, diff: Path | None) -> int:
    """How many mutants cargo-mutants lists for `file`, of the change alone if `diff` is given."""
    chosen = ["--package", package, "--file", file]
    if diff:
        chosen += ["--in-diff", str(diff)]
    listed = output("cargo", "mutants", "--list", "--colors=never", *chosen)
    return sum(line.startswith(f"{file}:") for line in listed.splitlines())


def names(*command: str) -> frozenset[str]:
    """The paths that a git command prints with `-z`, which quotes none of them."""
    return frozenset(filter(None, output("git", *command).split("\0")))


def difference(base: str, *arguments: str) -> str:
    """git's diff from `base` to HEAD, in a form that no git configuration changes."""
    form = ["--no-ext-diff", "--no-color", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/"]
    return output("git", "diff", *form, *arguments[:1], base, "HEAD", *arguments[1:])


def changed_lines(base: str, file: str) -> tuple[bool, bool]:
    """Whether code of `file` changed, and whether a test inside it did.

    Counted are the lines added and taken out that are neither blank nor a comment.
    """
    before = output("git", "show", f"{base}:{file}")
    texts = {"+": Path(file).read_text(encoding="utf-8"), "-": before}
    inside = {side: inline_tests(file, text) for side, text in texts.items()}
    at = {"+": 0, "-": 0}
    code = test = False
    for line in difference(base, "-U0", "--", file).splitlines():
        if hunk := HUNK.match(line):
            at = {"-": int(hunk[1]), "+": int(hunk[2])}
        elif (side := line[:1]) in at and at[side]:
            if not COMMENT_OR_BLANK.match(line[1:]):
                test |= at[side] in inside[side]
                code |= at[side] not in inside[side]
            at[side] += 1
    return code, test


def without_comments(base: str, file: str) -> str:
    """The diff of `file` in which a comment or a blank line that changed stands as unchanged.

    Empty if none did: git's own diff says it all then.
    """
    before = output("git", "show", f"{base}:{file}").splitlines(keepends=True)
    after = Path(file).read_text(encoding="utf-8").splitlines(keepends=True)
    kept: list[str] = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if tag == "equal":
            kept += after[j1:j2]
        else:
            kept += [line for line in before[i1:i2] if not COMMENT_OR_BLANK.match(line)]
            kept += [line for line in after[j1:j2] if COMMENT_OR_BLANK.match(line)]
    if kept == before:
        return ""
    return "".join(unified_diff(kept, after, f"a/{file}", f"b/{file}"))


def mutants_of_change(listed: Listed, base: str, file: str, diff: Path) -> int:
    """How many mutants the change of `file` holds; none if only its comments hold any.

    To cargo-mutants a comment inside a function is a change of that function. So it would stand in
    for a line that changed and has no mutant.
    """
    count = mutants(listed.package, file, diff)
    if count and (bare := without_comments(base, file)):
        code = diff.with_stem(f"{diff.stem}-code")
        code.write_text(bare, encoding="utf-8")
        return count if mutants(listed.package, file, code) else 0
    return count


def plan(base: str, diff: Path) -> list[Step]:
    """What runs. Names what changed and does not."""
    now = lists_of("Makefile")
    with tempfile.NamedTemporaryFile("w", suffix=".mk") as old:
        old.write(output("git", "show", f"{base}:Makefile"))
        old.flush()
        before = lists_of(old.name)
    # Its globs were expanded over the files of today: one that was not there yet was in no list.
    there = names("ls-tree", "-r", "--name-only", "-z", base)
    before = Lists({f: listed for f, listed in before.files.items() if f in there}, before.tests)
    changed = names("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", base, "HEAD")
    tests, without = tests_of(now.files)
    # The tests that a file had count too: they may be gone, or be declared by nobody now.
    had, _ = tests_of(before.files, Tree(base, there, changed))
    held = {file: own | had.get(file, set()) for file, own in tests.items()}
    steps: list[Step] = []
    for file, listed in now.files.items():
        # A comment inside a function counts as a change of that function to cargo-mutants, so it
        # would stand in for a test that changed.
        both = file in changed and file in before.files
        code, inline = changed_lines(base, file) if both else (False, False)
        lost = held[file] - tests[file]
        touched = sorted(held[file] & changed | lost | ({file} if inline else set()))
        if file not in before.files:
            why = "it is new in its list"
        elif code and (count := mutants_of_change(listed, base, file, diff)):
            why = "the change"
            if touched:
                why = f"{why}; {TESTS_TOO}: {', '.join(touched)}"
            steps.append(Step(file, listed, False, count, why))
            continue
        elif touched:
            why = "its tests changed: " + ", ".join(touched)
        elif code:
            why = "it changed, by no line that has a mutant"
        else:
            if file in changed:
                print(f"{file}: only comments changed, no run")
            continue
        steps.append(Step(file, listed, True, mutants(listed.package, file, None), why))
    name_by_tests(steps, held, changed, without)
    name_the_rest(now, before, changed - set(now.files).union(*held.values()))
    # The gate takes no run in which nothing was tested.
    empty = {step.file for step in steps if not step.mutants and reached(step)}
    for step in steps:
        if step.file in empty:
            print(f"{step.file}: holds no mutant: no run ({step.why})")
    return [step for step in steps if step.file not in empty]


def reached(step: Step) -> bool:
    """Whether cargo-mutants reaches the file; the target of one that it does not reach is red."""
    chosen = ["--package", step.listed.package, "--file", step.file]
    return step.file in output("cargo", "mutants", "--list-files", *chosen).splitlines()


def name_by_tests(
    steps: list[Step], held: dict[str, set[str]], changed: frozenset[str], without: set[str]
) -> None:
    """Prints the files that tests which changed may hold too, and that do not run whole."""
    tests = set().union(*held.values()) - set(held)
    beside = {PurePosixPath(file).parent for file in tests & changed}
    modules = {folder_of(file) for file, own in held.items() if own & changed}
    planned = {step.file: step for step in steps}
    for file in held:
        path = PurePosixPath(file)
        step = planned.get(file)
        # What runs whole needs no word, and a change that runs beside the file's tests has its own.
        if step and (step.whole or TESTS_TOO in step.why):
            continue
        ends = "only its change runs" if step else "no run"
        if modules & set(path.parents):
            print(f"{file}: tests of its module changed, none of its own: {ends}")
        elif path.parent in beside and file in without:
            print(f"{file}: has no tests of its own, and tests beside it changed: {ends}")


def name_the_rest(now: Lists, before: Lists, others: frozenset[str]) -> None:
    """Prints what else could matter to a mutation run; `others` changed and are no part of it."""
    for file in before.files:
        if file not in now.files and Path(file).is_file():
            print(f"{file}: taken off its list: no run")
    # Whatever it is: a listed file may compile it in, a test may read it, the build may use it.
    for file in sorted(others):
        if file in SETTINGS:
            print(f"{file}: changed, and every mutation run reads it: no run")
        else:
            print(f"{file}: changed, in no list and not known as a listed file's test: no run")
    for variable in sorted(set(now.tests) | set(before.tests)):
        if now.tests.get(variable) != before.tests.get(variable):
            print(f"{variable}: changed, so its list runs with other tests: no run")


def runs_of(steps: list[Step]) -> list[list[Step]]:
    """The plan as runs of files of one list and one kind, in the order of their first files."""
    runs: list[list[Step]] = []
    filling: dict[tuple[str, bool], list[Step]] = {}
    for step in steps:
        # One that fills a run has it to itself, and those behind it go on with the one before. So
        # has one without a mutant: cargo-mutants does not reach it, and its target is red for that
        # before anything runs.
        if not 0 < step.mutants < RUN_MUTANTS:
            runs.append([step])
            continue
        kind = (step.listed.variable, step.whole)
        together = filling.get(kind, [])
        room = RUN_MUTANTS - sum(other.mutants for other in together)
        if together and len(together) < RUN_FILES and step.mutants <= room:
            together.append(step)
            continue
        runs.append([step])
        filling[kind] = runs[-1]
    return runs


def verdicts(steps: list[Step], out: Path, *, passed: bool) -> list[End]:
    """How each file of the run in `out` ended, by its own results; `passed` is the gate's word.

    The gate asks of a run whether anything in it was tested, so one caught mutant would hide a file
    whose mutants all failed to build, or did not run. In a run that it refused as a whole every
    file is red: one that is green beside a red one would look done with.
    """
    every: list[End] = [RED] * len(steps)
    kinds = ("caught", "timeout", "unviable", "missed", "untested", "refused")
    lists = [out / "mutants.out" / f"{kind}.txt" for kind in kinds]
    # The last two are the gate's: without them nobody knows whether a mutant can be built, or
    # whether the run counts.
    if not all(path.is_file() for path in lists):
        return every
    *results, refused = [path.read_text(encoding="utf-8").splitlines() for path in lists]
    if refused:
        return every
    ends: list[End] = []
    for step in steps:
        own = [sum(line.startswith(f"{step.file}:") for line in lines) for lines in results]
        caught, timeout, unviable, missed, untested = own
        if missed or untested or caught + timeout + unviable != step.mutants:
            ends.append(RED)
        elif caught or timeout:
            ends.append(GREEN)
        else:
            ends.append(RED if step.whole else UNBUILT)
    # A run in which nothing was built is red too, and that is each file's own word. One that is red
    # for no reason seen here is red for all of them.
    return ends if passed or RED in ends or GREEN not in ends else every


def run(steps: list[Step], diff: Path) -> tuple[bool, Path]:
    """Runs files through their list's target; whether the gate let them pass, and the output."""
    first = steps[0]
    name = first.file.removeprefix("crates/").removesuffix(".rs").replace("/", "-")
    others = f"-and-{len(steps) - 1}" if steps[1:] else ""
    out = OUT / (name + others + ("-whole" if first.whole else ""))
    files = " ".join(step.file for step in steps)
    command = ["make", first.listed.target, f"{first.listed.variable}={files}"]
    command.append(f"MUTANTS_OUT={out}")
    if not first.whole:
        command.append(f"MUTANTS_IN_DIFF={diff}")
    # With a diff that holds no mutant cargo-mutants ends with 0 and touches no output, so the gate
    # would judge an earlier run.
    if (earlier := out / "mutants.out").exists():
        shutil.rmtree(earlier)
    out.mkdir(parents=True, exist_ok=True)
    return subprocess.run(command, check=False, env=environment()).returncode == 0, out


def run_all(steps: list[Step], diff: Path) -> bool:
    """Runs the plan, prints how each run ended, and says whether all are green."""
    green = True
    results = ["mutants-diff:"]
    left = runs_of(steps)
    while left:
        together = left.pop(0)
        sys.stdout.flush()
        started = time.monotonic()
        passed, out = run(together, diff)
        minutes = f"{(time.monotonic() - started) / 60:.1f} min"
        if together[1:]:
            minutes += f" for {len(together)} files"
        words = verdicts(together, out, passed=passed)
        again = []
        for step, word in zip(together, words, strict=True):
            results.append(f"{step.file}: {step.mutants} mutants, {word} ({minutes}, {out})")
            if word == UNBUILT:
                count = mutants(step.listed.package, step.file, None)
                again.append([Step(step.file, step.listed, True, count, word)])
        left = again + left
        green = green and RED not in words
    print("\n".join(results) if steps else "mutants-diff: nothing to run")
    return green


def main() -> int:
    arguments = sys.argv[1:]
    only_list = arguments[:1] == ["--list"]
    arguments = arguments[only_list:]
    if len(arguments) > 1 or any(a.startswith("-") for a in arguments):
        stop("usage: mutants_diff.py [--list] [<commit>]")
    if left := output("git", "status", "--porcelain", "--untracked-files=normal").strip():
        stop(f"the tree has changes that are not committed:\n{left}")
    base = output("git", "merge-base", *(arguments or ["origin/main"]), "HEAD").strip()
    OUT.mkdir(parents=True, exist_ok=True)
    # A batch hands its file to each run: a plan that is printed beside it writes one of its own.
    diff = OUT / ("plan.diff" if only_list else "change.diff")
    try:
        # With the lines around each change: cargo-mutants finds a removed line by them.
        diff.write_text(difference(base, "-U3", "--", "crates"), encoding="utf-8")
        steps = plan(base, diff)
    except (OSError, UnicodeError) as error:
        stop(f"no plan: {error}")
    if only := os.environ.get("MUTANTS_DIFF_ONLY"):
        if only not in {step.file for step in steps}:
            stop(f"{only} is not in the plan")
        for step in steps:
            if step.file != only:
                print(f"{step.file}: in the plan, left out by MUTANTS_DIFF_ONLY")
        steps = [step for step in steps if step.file == only]
    for step in steps:
        part = "the whole file" if step.whole else "in the change"
        print(f"{step.file}: {step.mutants} mutants, {part} ({step.why})")
    if not steps:
        print(f"no mutation run for what changed since {base}")
    return 0 if only_list or run_all(steps, diff) else 1


if __name__ == "__main__":
    sys.exit(main())
