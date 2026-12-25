"""What an installer would check of the pinned wheels, which the harness image unpacks without one:
nothing in them needs more than unpacking, they do not overwrite each other, and together they are
exactly what `openai` and `mcp` need.
"""

from __future__ import annotations

import os
import zipfile
from collections import Counter
from email.message import Message
from email.parser import HeaderParser
from pathlib import Path, PurePosixPath

import pytest
from layout import PACKAGES, REPO
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.tags import compatible_tags, cpython_tags, parse_tag
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

WHEELS = Path(os.environ["HARNESS_WHEELS"])
WANTED = ("openai", "mcp")
# The image's interpreter, by the names a requirement's marker uses.
IMAGE = {
    "implementation_name": "cpython",
    "os_name": "posix",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "platform_system": "Linux",
    "python_full_version": "3.12.16",
    "python_version": "3.12",
    "sys_platform": "linux",
}
# What else a marker may name: `packaging` fills these from the host, so no requirement may.
OF_THE_HOST = ("implementation_version", "platform_release", "platform_version")
# glibc of the image's Debian (trixie, 2.41) and every older one a wheel here may name.
PLATFORMS = [f"manylinux_2_{n}_x86_64" for n in range(41, 16, -1)] + ["manylinux2014_x86_64"]


def pins() -> dict[str, str]:
    """The URL of each file pinned for the harness image, by the pin's name."""
    lines = [line.split() for line in (REPO / "images/pins").read_text().splitlines()]
    return {f[1]: f[2] for f in lines if f[:1] == ["file"] and f[5] == "harness"}


PINS = pins()


def names(pin: str) -> list[str]:
    """The files of a wheel."""
    with zipfile.ZipFile(WHEELS / pin) as wheel:
        return [n for n in wheel.namelist() if not n.endswith("/")]


def about(pin: str, name: str) -> Message:
    """One file of a wheel's own description of itself, `METADATA` or `WHEEL`."""
    [path] = [n for n in names(pin) if n.endswith(f".dist-info/{name}") and n.count("/") == 1]
    with zipfile.ZipFile(WHEELS / pin) as wheel:
        return HeaderParser().parsestr(wheel.read(path).decode())


def needs(pin: str, extra: str) -> list[Requirement]:
    """What a wheel's own metadata requires on the image's interpreter; `extra` may be empty."""
    listed = about(pin, "METADATA").get_all("Requires-Dist", [])
    all_of_them = [Requirement(line) for line in listed]
    for wanted in all_of_them:
        assert not any(name in str(wanted.marker) for name in OF_THE_HOST), wanted
    here = {**IMAGE, "extra": extra}
    return [r for r in all_of_them if r.marker is None or r.marker.evaluate(here)]


def test_every_pin_is_a_wheel_of_the_registry_for_the_images_python() -> None:
    fits = {*cpython_tags((3, 12), platforms=PLATFORMS)}
    fits |= {*compatible_tags((3, 12), "cp312", PLATFORMS)}
    for pin, url in PINS.items():
        assert url.startswith("https://files.pythonhosted.org/packages/"), url
        name, version, _, tags = parse_wheel_filename(url.rsplit("/", 1)[1])
        assert pin == f"wheel-{name}"
        assert tags & fits, url
        # The file is what its name says.
        metadata = about(pin, "METADATA")
        assert canonicalize_name(metadata["Name"]) == name
        assert Version(metadata["Version"]) == version
        own_tags = about(pin, "WHEEL").get_all("Tag", [])
        assert {tag for line in own_tags for tag in parse_tag(line)} == tags
        assert SpecifierSet(metadata["Requires-Python"]).contains(IMAGE["python_full_version"]), url


@pytest.mark.parametrize("pin", PINS)
def test_a_wheel_needs_no_more_than_unpacking(pin: str) -> None:
    for name in names(pin):
        path = PurePosixPath(name)
        assert not path.is_absolute(), name
        assert ".." not in path.parts, name
        # Files an installer moves elsewhere, and files Python runs at its start.
        assert not path.parts[0].endswith(".data"), name
        assert path.suffix != ".pth", name


def test_no_path_is_in_two_wheels() -> None:
    held = Counter(name for pin in PINS for name in names(pin))
    assert [name for name, count in held.items() if count > 1] == []


def test_the_pins_are_what_the_two_packages_need_and_nothing_else() -> None:
    versions = {}
    for url in PINS.values():
        name, version, _, _ = parse_wheel_filename(url.rsplit("/", 1)[1])
        versions[name] = version
    reached: set[tuple[str, str]] = set()
    left = [Requirement(name) for name in WANTED]
    while left:
        wanted = left.pop()
        name = canonicalize_name(wanted.name)
        assert name in versions, f"{wanted} is not pinned"
        assert wanted.specifier.contains(versions[name], prereleases=True), wanted
        for extra in ("", *wanted.extras):
            if (name, extra) not in reached:
                reached.add((name, extra))
                left += needs(f"wheel-{name}", extra)
    assert {name for name, _ in reached} == set(versions)


def test_the_unpacked_packages_are_the_wheels_files() -> None:
    unpacked = {
        str(p.relative_to(PACKAGES))
        for p in PACKAGES.rglob("*")
        if p.is_file() and p.parent.name != "__pycache__"
    }
    assert unpacked == {name for pin in PINS for name in names(pin)}
