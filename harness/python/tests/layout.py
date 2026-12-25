"""The harness as the image lays it out, in a folder of a test's own: a copy of the program, the
pinned packages beside it, and the fake tool server where the relay is.

`make test-harness` (scripts/test-harness.sh) gives the two things a test cannot make: the pinned
packages, unpacked as the image unpacks them, and a Python with nothing installed, so that a package
of the host cannot stand in for one that is missing.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from typing import Any

from fake_model import FakeModel, Reply

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PROGRAM = REPO / "images/harness/harness"
PACKAGES = Path(os.environ["HARNESS_PACKAGES"])
PYTHON = os.environ["HARNESS_PYTHON"]
TASK = "Say what notes.txt holds."


def broker_depth() -> int:
    """How deep the broker lets one message nest, from its own source."""
    source = (REPO / "crates/sallyd/src/rpc/message.rs").read_text()
    found = re.search(r"pub const MAX_DEPTH: usize = (\d+);", source)
    assert found, "no MAX_DEPTH in message.rs"
    return int(found[1])


BROKER_DEPTH = broker_depth()


@dataclass(frozen=True)
class Tools:
    """What the fake tool server does (fake_tools.py says what each member means)."""

    mode: str = "ok"
    text: str = ""
    seconds: float = 0


@dataclass(frozen=True)
class Ran:
    """How one run ended."""

    status: int
    out: str
    err: str
    requests: list[dict[str, Any]]
    refused: list[str]
    tool_lines: list[dict[str, Any]]
    read_limits: list[str | None]

    def calls(self) -> list[dict[str, Any]]:
        """The parameters of each tool call the tool server read."""
        return [m["params"] for m in self.tool_lines if m.get("method") == "tools/call"]

    def answers(self) -> list[str]:
        """The tool results in the last request."""
        return [m["content"] for m in self.requests[-1]["messages"] if m["role"] == "tool"]

    def failed_with(self, line: str) -> None:
        """It ended with status 1 and exactly this line on standard error."""
        assert (self.status, self.err) == (1, f"harness: {line}\n")


def lay_out(folder: Path, tools: Tools) -> Path:
    """The image's /opt/sallyport in `folder`; the program's path there."""
    opt = folder / "sallyport"
    opt.mkdir(parents=True)
    shutil.copy(PROGRAM, opt / "harness")
    (opt / "packages").symlink_to(PACKAGES)
    relay = opt / "sally-shim"
    relay.write_text(f"#!{PYTHON} -I\n{(HERE / 'fake_tools.py').read_text()}")
    relay.chmod(0o755)
    fake = {"log": str(folder / "tools.log"), "depth": BROKER_DEPTH, **vars(tools)}
    (opt / "fake.json").write_text(json.dumps(fake))
    return opt / "harness"


def run(
    folder: Path,
    replies: list[Reply],
    tools: Tools | None = None,
    *,
    env: dict[str, str | None] | None = None,
    stdin: int = subprocess.DEVNULL,
    stdout: int = subprocess.PIPE,
    stderr: int = subprocess.PIPE,
    without: str | None = None,
    limit: float = 30,
) -> Ran:
    """Runs the program to its end. `env` changes its variables (None takes one away), and
    `without` names a file of the image's folder that is not there. What it writes is kept unless
    `stdout` or `stderr` is a descriptor of the test's own."""
    program = lay_out(folder, tools or Tools())
    if without:
        (program.parent / without).unlink()
    with FakeModel(replies) as model:
        given = {
            "OPENAI_BASE_URL": model.url,
            "OPENAI_API_KEY": "sallyport",
            "SALLY_TASK": TASK,
            **(env or {}),
        }
        done = subprocess.run(
            [PYTHON, "-I", str(program)],
            env={k: v for k, v in given.items() if v is not None},
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            text=True,
            timeout=limit,
            check=False,
        )
    log = folder / "tools.log"
    lines = log.read_text().splitlines() if log.exists() else []
    return Ran(
        done.returncode,
        done.stdout or "",
        done.stderr or "",
        model.requests,
        model.refused,
        [json.loads(line) for line in lines],
        model.read_limits,
    )


def load(folder: Path) -> Any:
    """The program as a module; nothing of it runs but its definitions."""
    loader = SourceFileLoader("harness", str(lay_out(folder, Tools())))
    spec = spec_from_loader("harness", loader)
    assert spec
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module
