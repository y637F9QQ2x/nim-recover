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
    # Demangle Name... and Remove Nim Components run in the command callback, not as background tasks
    assert "Commands run in the background with Cancel" not in long
    assert "all except Demangle Name... and Remove Nim Components" in long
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
    assert version == "1.0.6"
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
    assert pyproject.splitlines()[0] == "# Nim Recover is a Binary Ninja plugin, not an installable Python distribution."
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    assert 'source = ["nim_recover/core"]' in pyproject and "fail_under = 90" in pyproject
    assert 'include = ["nim_recover/core/*"]' in pyproject and "branch = true" in pyproject
    assert (ROOT / "nim_recover" / "__init__.py").is_file()
    assert (ROOT / "nim_recover" / "core" / "__init__.py").is_file()


def test_no_ai_attribution_or_bylines():
    """Docs and code carry no AI attribution and no author byline (the copyright notice is enough)."""
    banned = ("co-authored-by", "generated with cl" + "aude", "anthro" + "pic", "chat" + "gpt", "open" + "ai")
    for path in [ROOT / "README.md", ROOT / "plugin.json", ROOT / "tests" / "data" / "PROVENANCE.md"] + \
            sorted((ROOT / "nim_recover").rglob("*.py")):
        text = path.read_text(encoding="utf-8").lower()
        assert not [word for word in banned if word in text], path
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Kazuma Matsumoto" not in readme   # the name belongs in LICENSE and the author metadata only
    assert "nimfilt" in readme and "BSD" in readme


def test_readme_documents_commands_settings_and_prior_art():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from nim_recover import plugin

    for name, _description, _action in plugin.COMMANDS:
        assert f"Plugins > Nim Recover > {name}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`nim_recover.{key}`" in readme and properties["title"] in readme, key
    for credit in ("nimfilt", "Nim-IDA-FLIRT-Generator", "nimrod", "not affiliated with or endorsed by"):
        assert credit in readme, credit
    assert "all except Demangle Name... and Remove Nim Components" in readme
    assert "debug information are kept" not in readme   # debug-info names are auto symbols: they are replaced
    assert "| `BN_PYTHON_API` |" in readme and "| `NIM_RECOVER_PERF` |" in readme
    assert 'bv.query_metadata("nim_recover.state")' in readme


#: Claims of superiority that the README and the long description must not make.
BOASTS = re.compile(r"\b(?:the first|the only|best|better than|faster|superior|state[- ]of[- ]the[- ]art)\b", re.I)


def test_prior_art_is_credited_humbly(manifest):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    prior = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for text in ("nimfilt", "ESET", "BSD-2-Clause", "Nim-IDA-FLIRT-Generator", "Cisco Talos", "nimrod",
                 "ATRAPS LLC", "Apache-2.0", "MIT license", "No code from these projects is used",
                 "not affiliated with or endorsed by", "thanks"):
        assert text in prior, text
    for text in (readme, manifest["longdescription"]):
        assert not BOASTS.search(text), BOASTS.search(text)
    assert "no nimfilt code is used" in manifest["longdescription"]
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")


def test_demangling_is_not_claimed_for_every_naming_scheme(manifest):
    """The README limits the support (no NIFC ``name_i<n>`` names, MSVC names without parameters), so neither
    the README nor the long description may claim every Nim naming scheme."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "`name_i<n>`" in readme
    for text in (readme, manifest["longdescription"]):
        assert not re.search(r"\bevery\s+Nim\s+naming\s+scheme", text, re.I)
    assert "Demangles the Nim naming schemes of the compilers up to 2.4 (" in manifest["longdescription"]
    assert "- **Demangling** of the Nim naming schemes listed below, following" in readme


def test_no_machine_paths_in_shipped_files():
    """No file of the repository names a home directory or a path of the development machine."""
    patterns = [p.lower() for p in ("C:" + "/Users", "C:" + "\\Users", "C:" + "\\\\Users", "C:" + "/Tools",
                                    "C:" + "\\Tools", "/" + "home/", "/" + "Users/", "$" + "HOME", "~" + "/",
                                    "nim" + "fix/")]
    skipped = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
    checked = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or skipped & set(path.relative_to(ROOT).parts) or path.suffix in (".gz", ".pyc") \
                or path.name == ".coverage":
            continue
        text = path.read_bytes().decode("utf-8", "replace").lower()
        assert not [p for p in patterns if p in text], path
        checked += 1
    assert checked >= 40


def test_workflows():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "os: [ubuntu-latest, windows-latest]" in ci and "fail-fast: false" in ci
    assert "macos" not in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release
