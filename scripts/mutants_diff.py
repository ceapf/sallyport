#!/usr/bin/env python3
"""Runs the mutants of a branch's own change, one file at a time, by the Makefile's lists.

`make mutants-diff` starts it (`python3 -I scripts/mutants_diff.py [--list] [<commit>]`, from the
repository root). The change is what HEAD adds to its merge base with <commit>, which is
origin/main if none is given. `--list` prints the plan and runs nothing. MUTANTS_DIFF_ONLY=<file>
takes one file of the plan alone; the others are named as left out.

Every file runs through the mutation target of its own list, so with that target's tests, limits,
lock and gate; what differs is `--in-diff`. For each file of the lists:

- a line of it changed that is no comment, and the change holds mutants of it: those run, and if its
  tests changed too, the plan names them and says that the rest of the file does not run;
- such a line changed, but none with a mutant: the whole file runs;
- only its tests changed: the whole file runs, since a test that lost its hold shows only there;
- the file was in no list at the merge base: the whole file runs;
- every mutant of the change turned out not to build: the whole file runs after it, since the gate
  takes no run in which nothing was tested.

A file's tests are the test modules that it declares under `#[cfg(test)]`, and theirs, and
`<name>_tests.rs` beside `<name>.rs`, whoever declares it, and the module inside it. What a module
declares also holds the listed files of its folder that have no tests of their own: those beside a
mod.rs or a lib.rs, or in the folder x/ of an x.rs.

Everything else that changed and could matter is named, and does not run: a listed file of which
only comments changed; the other listed files of a module whose tests changed; a listed file with
no tests of its own beside tests that changed (one that has some is not named there); a file taken
off its list; every other changed or deleted file of a mutated package, such as those under tests/;
and the settings of the mutation runs. Whoever changed one of these runs what it tests whole, or
leaves it to the nightly. The nightly runs every list whole and stays the rule for zero survivors: a
mutant in a line that did not change, which a changed function no longer catches, shows only there.

Variables of the outer `make` and of the environment that would narrow a run (MUTANTS_SHARD, a
list of one file) do not reach the runs. A tree with changes that are not committed is refused, and
so is a test module that the script cannot read or whose file it cannot find. The exit code is 1 if
any run is red, 2 if there is no plan. Tested by tests/scripts/mutants_diff_test.sh.
"""

import glob
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import NamedTuple, NoReturn

OUT = Path("target/mutants-diff")
LIST = re.compile(
    r"^(MUTANTS_FILES|MUTANTS_WIDE_(?!PACKAGE_|TESTS_)[A-Z0-9_]+) :?= ?(.*)$", re.MULTILINE
)
PACKAGE = re.compile(r"^(MUTANTS(?:_WIDE)?_PACKAGE(?:_[A-Z0-9_]+)?) :?= ?(.*)$", re.MULTILINE)
TESTS = re.compile(r"^(MUTANTS_WIDE_TESTS_[A-Z0-9_]+) :?= ?(.*)$", re.MULTILINE)
TARGET = re.compile(r"^(mutants(?:-wide-[a-z0-9-]+)?):", re.MULTILINE)
# What decides how a mutant is made and which tests run on it, beside the lists.
SETTINGS = (".cargo/mutants.toml", ".config/nextest.toml")
# The files whose modules stand beside them.
ROOTS = ("mod.rs", "lib.rs", "main.rs")
MODULE = re.compile(r"(\s*)(?:pub(?:\([a-z ]+\))? )?mod ([a-z0-9_]+);")
ATTRIBUTE = re.compile(r"\s*#\[(.*)\]\s*$")
CFG_TEST = re.compile(r"cfg\(.*\btest\b.*\)")
PATH = re.compile(r'path = "([^"]+)"')
COMMENT_OR_BLANK = re.compile(r"\s*(?://.*)?$")
INLINE = re.compile(r"(?:pub(?:\([a-z ]+\))? )?mod [a-z0-9_]+ \{")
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


class Step(NamedTuple):
    """One run of the plan."""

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
            # rustfmt puts the module's own closing brace alone at the start of a line.
            end = next((n for n in range(number, len(lines)) if lines[n][:1] == "}"), number)
            inside.update(range(number + 1, end + 2))
    return inside


def test_modules(file: str, *, is_test: bool, by_path: bool) -> set[str]:
    """The files of the test modules that `file` declares, and of theirs."""
    lines = Path(file).read_text(encoding="utf-8").splitlines()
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
        place = next((os.path.normpath(p) for p in places if Path(p).is_file()), None)
        if place is None:
            stop(f"{file}:{number + 1}: the file of the test module `{name}` is not found")
        if place not in found:
            found |= {place} | test_modules(place, is_test=True, by_path=named is not None)
    return found


def tests_of(files: dict[str, Listed]) -> tuple[dict[str, set[str]], set[str]]:
    """For each listed file, the files that hold its tests; and those with none of their own."""
    declared = {f: test_modules(f, is_test=False, by_path=False) - set(files) for f in files}
    everything = set().union(*declared.values())
    tests: dict[str, set[str]] = {}
    for file, own in declared.items():
        path = PurePosixPath(file)
        beside = str(path.with_name(f"{path.stem}_tests.rs"))
        tests[file] = own | ({beside} & everything)
    without = [file for file in files if not has_tests(file, tests)]
    for file, own in declared.items():
        for other in without:
            if folder_of(file) in PurePosixPath(other).parents:
                tests[other] = tests[other] | own
    return tests, set(without)


def folder_of(file: str) -> PurePosixPath:
    """The folder that holds the modules under `file`."""
    path = PurePosixPath(file)
    return path.parent if path.name in ROOTS else path.with_suffix("")


def has_tests(file: str, tests: dict[str, set[str]]) -> bool:
    """Whether `file` has tests: a file of them, or a module inside it."""
    return bool(tests[file] or inline_tests(file, Path(file).read_text(encoding="utf-8")))


def mutants(package: str, file: str, diff: Path | None) -> int:
    """How many mutants cargo-mutants lists for `file`, of the change alone if `diff` is given."""
    chosen = ["--package", package, "--file", file]
    if diff:
        chosen += ["--in-diff", str(diff)]
    listed = output("cargo", "mutants", "--list", "--colors=never", *chosen)
    return sum(line.startswith(f"{file}:") for line in listed.splitlines())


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


def plan(base: str, diff: Path) -> list[Step]:
    """What runs. Names what changed and does not."""
    now = lists_of("Makefile")
    with tempfile.NamedTemporaryFile("w", suffix=".mk") as old:
        old.write(output("git", "show", f"{base}:Makefile"))
        old.flush()
        before = lists_of(old.name)
    # Its globs were expanded over the files of today: one that was not there yet was in no list.
    there = set(output("git", "ls-tree", "-r", "--name-only", base).splitlines())
    before = Lists({f: listed for f, listed in before.files.items() if f in there}, before.tests)
    changed = set(difference(base, "--name-only").splitlines())
    tests, without = tests_of(now.files)
    steps: list[Step] = []
    for file, listed in now.files.items():
        # A comment inside a function counts as a change of that function to cargo-mutants, so it
        # would stand in for a test that changed.
        both = file in changed and file in before.files
        code, inline = changed_lines(base, file) if both else (False, False)
        touched = sorted(tests[file] & changed | ({file} if inline else set()))
        if file not in before.files:
            why = "it is new in its list"
        elif code and (count := mutants(listed.package, file, diff)):
            why = "the change"
            if touched:
                rest = "its tests changed too, the rest of the file does not run"
                why = f"{why}; {rest}: {', '.join(touched)}"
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
    planned = {step.file for step in steps}
    known = set(now.files).union(*tests.values())
    beside = {PurePosixPath(file).parent for file in known & changed - set(now.files)}
    modules = {folder_of(file) for file in now.files if tests[file] & changed}
    for file in now.files:
        path = PurePosixPath(file)
        if file in planned:
            continue
        if modules & set(path.parents):
            print(f"{file}: tests of its module changed, none of its own: no run")
        elif path.parent in beside and file in without:
            print(f"{file}: has no tests of its own, and tests beside it changed: no run")
    name_the_rest(now, before, changed - known)
    return steps


def name_the_rest(now: Lists, before: Lists, others: set[str]) -> None:
    """Prints what else could matter to a mutation run; `others` changed and are no part of it."""
    for file in before.files:
        if file not in now.files and Path(file).is_file():
            print(f"{file}: taken off its list: no run")
    packages = tuple(sorted({f"crates/{listed.package}/" for listed in now.files.values()}))
    for file in sorted(others):
        if file.startswith(packages):
            print(f"{file}: changed, but in no list and no listed file's test: no run")
    for file in SETTINGS:
        if file in others:
            print(f"{file}: changed, and every mutation run reads it: no run")
    for variable in sorted(set(now.tests) | set(before.tests)):
        if now.tests.get(variable) != before.tests.get(variable):
            print(f"{variable}: changed, so its list runs with other tests: no run")


def nothing_tested(out: Path) -> bool:
    """Whether the run in `out` is whole and none of its mutants could be built."""
    names = ("caught", "missed", "timeout", "unviable")
    lists = [out / "mutants.out" / f"{name}.txt" for name in names]
    if not all(path.is_file() for path in lists):
        return False
    *tested, unviable = (path.read_text(encoding="utf-8").strip() for path in lists)
    return not any(tested) and bool(unviable)


def run(step: Step, diff: Path) -> tuple[bool, Path]:
    """Runs one file through its list's target; whether the gate let it pass, and the output."""
    name = step.file.removeprefix("crates/").removesuffix(".rs").replace("/", "-")
    out = OUT / (name + ("-whole" if step.whole else ""))
    command = ["make", step.listed.target, f"{step.listed.variable}={step.file}"]
    command.append(f"MUTANTS_OUT={out}")
    if not step.whole:
        command.append(f"MUTANTS_IN_DIFF={diff}")
    out.mkdir(parents=True, exist_ok=True)
    return subprocess.run(command, check=False, env=environment()).returncode == 0, out


def run_all(steps: list[Step], diff: Path) -> bool:
    """Runs the plan, prints how each run ended, and says whether all are green."""
    green = True
    results = ["mutants-diff:"]
    left = list(steps)
    while left:
        step = left.pop(0)
        sys.stdout.flush()
        started = time.monotonic()
        passed, out = run(step, diff)
        minutes = (time.monotonic() - started) / 60
        word = "green" if passed else "RED"
        if not passed and not step.whole and nothing_tested(out):
            word = "not one could be built"
            count = mutants(step.listed.package, step.file, None)
            left.insert(0, Step(step.file, step.listed, True, count, word))
        else:
            green = green and passed
        results.append(f"{step.file}: {step.mutants} mutants, {minutes:.1f} min, {word} ({out})")
    print("\n".join(results) if steps else "mutants-diff: nothing to run")
    return green


def main() -> int:
    arguments = sys.argv[1:]
    only_list = arguments[:1] == ["--list"]
    arguments = arguments[only_list:]
    if len(arguments) > 1 or any(a.startswith("-") for a in arguments):
        stop("usage: mutants_diff.py [--list] [<commit>]")
    if left := output("git", "status", "--porcelain").strip():
        stop(f"the tree has changes that are not committed:\n{left}")
    base = output("git", "merge-base", *(arguments or ["origin/main"]), "HEAD").strip()
    OUT.mkdir(parents=True, exist_ok=True)
    diff = OUT / "change.diff"
    # With the lines around each change: cargo-mutants finds a removed line by them.
    diff.write_text(difference(base, "-U3", "--", "crates"), encoding="utf-8")

    steps = plan(base, diff)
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
        print(f"no listed file and no test of one changed since {base}")
    return 0 if only_list or run_all(steps, diff) else 1


if __name__ == "__main__":
    sys.exit(main())
