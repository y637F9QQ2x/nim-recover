"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
SERVER_VERSION_RE = re.compile(r"^v?(\d+)([.-](\d+))?([.-](\d+))?$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] and set(manifest["type"]) <= VALID_TYPES and manifest["type"] == ["helper"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) and v for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long and "Plugins > Nim Recover" in long
    assert "Settings > Nim Recover" in long and len(long) < 4000
    assert "nimfilt" in long and "first" not in long.lower()   # prior art is credited, no "first" claim
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto" and len(manifest["author"]) <= 128


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Nim Recover" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Demangle Nim names, strings and type information"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and SERVER_VERSION_RE.match(version) and len(version) <= 16
    assert version == "1.0.0"
    from nim_recover import __version__

    assert __version__ == version


def test_license(manifest):
    raw = (ROOT / "LICENSE").read_bytes()
    assert b"\r" not in raw
    assert raw.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}
    assert b"\r" not in (ROOT / "plugin.json").read_bytes()


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml",
                 ".gitattributes", ".github/workflows/ci.yml", ".github/workflows/release.yml",
                 "tests/data/PROVENANCE.md"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_text(encoding="utf-8").split() == ["*", "text=auto", "eol=lf"]
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    assert 'source = ["nim_recover/core"]' in pyproject and "fail_under = 90" in pyproject
    assert (ROOT / "nim_recover" / "__init__.py").is_file()
    assert (ROOT / "nim_recover" / "core" / "__init__.py").is_file()


def test_no_ai_attribution_or_bylines():
    """Docs and code carry no AI attribution and no author byline (the copyright notice is enough)."""
    banned = ("co-authored-by", "generated with claude", "anthropic", "chatgpt", "openai")
    for path in [ROOT / "README.md", ROOT / "plugin.json", ROOT / "tests" / "data" / "PROVENANCE.md"] + \
            sorted((ROOT / "nim_recover").rglob("*.py")):
        text = path.read_text(encoding="utf-8").lower()
        assert not [word for word in banned if word in text], path
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Kazuma Matsumoto" not in readme   # the name belongs in LICENSE and the author metadata only
    assert "nimfilt" in readme and "BSD" in readme
