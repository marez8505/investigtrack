"""
Regression tests for dependency floors.

Jinja2 3.1.0 through 3.1.5 are affected by GHSA-cpwx-vrp4-4pq7 (sandbox
breakout). The app uses a non-sandboxed Environment with fixed templates, so
the advisory is not directly reachable, but both install paths must require
the patched 3.1.6 release.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _jinja2_floor(path: pathlib.Path) -> tuple[int, ...]:
    text = path.read_text(encoding="utf-8")
    match = re.search(r"jinja2\s*>=\s*([0-9]+(?:\.[0-9]+)*)", text, re.IGNORECASE)
    assert match, f"jinja2 floor not found in {path.name}"
    return tuple(int(part) for part in match.group(1).split("."))


def test_requirements_jinja2_floor_is_patched():
    assert _jinja2_floor(ROOT / "requirements.txt") >= (3, 1, 6)


def test_setup_jinja2_floor_is_patched():
    assert _jinja2_floor(ROOT / "setup.py") >= (3, 1, 6)