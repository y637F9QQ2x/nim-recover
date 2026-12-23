"""Static policy checks over the plugin sources (no execution of plugin code)."""

import ast
import io
import tokenize
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "nim_recover"
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
TESTS = sorted((ROOT / "tests").rglob("*.py"))
LOCAL_NAMES = {PACKAGE.name} | {p.stem for p in SOURCES} | {"core"}
STDLIB_FOR_CORE = {"__future__", "bisect", "dataclasses", "re", "struct", "types", "typing"}
FORBIDDEN_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "ctypes",
                     "pickle", "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "tomllib", "asyncio"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_OS = {"system", "popen", "startfile", "fork", "forkpty", "remove", "unlink"}
MUTABLE_FACTORIES = {"list", "dict", "set", "bytearray", "defaultdict", "OrderedDict", "deque", "Counter"}


def forbidden_os_name(name):
    return name in FORBIDDEN_OS or name.startswith(("exec", "spawn"))
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs",
                    # added in Python 3.11
                    "Never", "LiteralString", "assert_never", "assert_type", "reveal_type", "Required", "NotRequired",
                    "Unpack", "TypeVarTuple", "dataclass_transform"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node, node.level, node.module or ""


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_sources_parse_with_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Match)], "keep to if/elif for readability"


@pytest.mark.parametrize("path", [p for p in SOURCES if p.name != "__init__.py"], ids=lambda p: p.name)
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=lambda p: p.name)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for _node, level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert not top.startswith("binaryninja"), f"{path.name} imports {module}"
        if level == 0:
            assert top in STDLIB_FOR_CORE, f"{path.name} imports {module}"
        else:
            assert level == 1, f"{path.name}: core modules import only their siblings"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_package_internal_imports_are_relative(path):
    for _node, level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_only_the_adapter_and_plugin_import_binaryninja():
    users = {p.name for p in SOURCES for _n, level, module in imports(parse(p))
             if level == 0 and module.split(".")[0] == "binaryninja"}
    assert users == {"bn_adapter.py", "plugin.py"}


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first = try_node.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == f"{PACKAGE.name}.plugin"


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_dangerous_code(path):
    tree = parse(path)
    for node, _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
        if isinstance(node, ast.ImportFrom) and module == "os":
            names = [alias.name for alias in node.names]
            assert not [name for name in names if forbidden_os_name(name)], f"{path.name} imports os.{names}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in FORBIDDEN_CALLS, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                assert not (func.value.id == "os" and forbidden_os_name(func.attr)), f"{path.name} calls os.{func.attr}"
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}


def test_the_forbidden_os_check_catches_every_variant():
    for name in ("system", "popen", "startfile", "fork", "forkpty", "remove", "unlink", "execv", "execvpe", "spawnl",
                 "spawnvpe"):
        assert forbidden_os_name(name), name
    for name in ("path", "getpid", "fspath", "environ", "replace"):
        assert not forbidden_os_name(name), name


def test_core_has_no_module_level_mutable_state():
    """Core modules keep no module-level state: no list, dict or set binding at all (lookup tables are frozen
    with ``types.MappingProxyType``, ``frozenset`` or tuples), and nothing is mutated in place."""
    for path in CORE:
        tree = parse(path)
        mutable = set()
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                value = node.value
                mutable |= set(names)  # no module-level name may be changed in place, whatever it holds
                if names == ["__all__"]:
                    continue  # the conventional export list
                assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), \
                    f"{path.name}:{node.lineno} binds module-level mutable state {names}"
                if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                    assert value.func.id not in MUTABLE_FACTORIES, \
                        f"{path.name}:{node.lineno} binds module-level mutable state {names}"
            if isinstance(node, ast.Global):
                raise AssertionError(f"{path.name} uses global")
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                raise AssertionError(f"{path.name} uses global")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id in mutable and \
                    node.func.attr in {"append", "extend", "update", "add", "pop", "clear", "setdefault", "remove"}:
                raise AssertionError(f"{path.name} mutates module-level {node.func.value.id}")
            if isinstance(node, (ast.Subscript,)) and isinstance(node.ctx, ast.Store) and \
                    isinstance(node.value, ast.Name) and node.value.id in mutable:
                raise AssertionError(f"{path.name} assigns into module-level {node.value.id}")


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_invisible_or_bidi_characters_in_sources(path):
    text = path.read_text(encoding="utf-8")
    bad = [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]
    assert not bad, bad


@pytest.mark.parametrize("path", TESTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_tests_parse_with_python_3_10_grammar(path):
    """The tests and the fake Binary Ninja run on Python 3.10 too."""
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]


#: Names standard library modules gained after Python 3.10, per module.
POST_310_NAMES = {
    "typing": frozenset(FORBIDDEN_TYPING | {"get_overloads", "clear_overloads", "NoDefault", "get_protocol_members",
                                            "is_protocol"}),
    "datetime": frozenset({"UTC"}),
    "enum": frozenset({"StrEnum", "verify", "EnumCheck", "ReprEnum", "global_enum", "member", "nonmember",
                       "property"}),
    "itertools": frozenset({"batched"}),
    "hashlib": frozenset({"file_digest"}),
    "contextlib": frozenset({"chdir"}),
    "operator": frozenset({"call"}),
    "math": frozenset({"cbrt", "exp2", "sumprod"}),
}


def post_310_library_uses(tree):
    """Uses of names the standard library gained after Python 3.10 (``typing.Self``, ``datetime.UTC``, ...).

    With ``from __future__ import annotations`` an annotation is never
    evaluated, so a 3.11 name in one passes a Python 3.10 test run silently.
    A module imported under another name (``import typing as t``) is
    followed through its alias, and a star import from one of the modules
    of :data:`POST_310_NAMES` is reported, since the names it binds cannot
    be told apart afterwards.
    """
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    aliases[top] = top
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in POST_310_NAMES:
            names = POST_310_NAMES[node.module]
            found += [f"{node.module}.{a.name}" for a in node.names if a.name in names or a.name == "*"]
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = aliases.get(node.value.id, node.value.id)
            if node.attr in POST_310_NAMES.get(module, ()):
                found.append(f"{module}.{node.attr}")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            found += [name for name in names if name.split(".")[0] == "tomllib"]
    return found


@pytest.mark.parametrize("path", SOURCES + TESTS + [ENTRY], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_names_added_to_the_standard_library_after_python_3_10(path):
    assert not post_310_library_uses(parse(path)), path.name


@pytest.mark.parametrize("source", [
    "from typing import Never", "from typing import Self", "import typing\nx: typing.Self",
    "import typing\ndef f() -> typing.LiteralString: ...", "from typing import assert_never",
    "import datetime\ndatetime.UTC", "from datetime import UTC", "import tomllib", "from tomllib import loads",
    "import typing\ntyping.reveal_type(1)",
    # aliased modules, star imports and post-3.10 names of other modules
    "import typing as t\nx: t.Self", "import datetime as dt\ndt.UTC", "from typing import *", "from datetime import *",
    "from typing import get_overloads", "import typing\ntyping.NoDefault", "from enum import StrEnum",
    "import enum as e\nclass C(e.StrEnum): ...", "from enum import verify, EnumCheck", "import itertools\nitertools.batched",
    "from itertools import batched", "import hashlib as h\nh.file_digest", "from contextlib import chdir",
    "import operator\noperator.call", "import math\nmath.cbrt(8.0)", "from math import sumprod",
])
def test_the_post_310_check_catches_every_form(source):
    assert post_310_library_uses(ast.parse(source))


def test_the_post_310_check_accepts_names_python_3_10_has():
    source = "import typing, datetime\nfrom typing import Optional, Dict\nx: typing.Optional[int]\ndatetime.timezone.utc"
    assert not post_310_library_uses(ast.parse(source))
    source = ("import typing as t, enum as e, itertools as it\nfrom enum import Enum, IntFlag\nx: t.Optional[int]\n"
              "class C(e.Enum): ...\nit.pairwise\nfrom math import isqrt\nfrom .typing import Self")
    assert not post_310_library_uses(ast.parse(source))
