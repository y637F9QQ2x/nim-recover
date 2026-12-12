"""The core against real compiler output: 28 builds of tests/data/nim-src by Nim 1.6.20, 2.0.16, 2.2.10 and 2.4.2.

The expectations come from the generated C of each build (its nimcache), not
from this plugin: the string literals and type names the C code defines and
the file each initialisation procedure was generated into.  The fixtures keep
only what the Nim compiler generated (``tests/data/nim-src/sanitize.py``).
"""

import base64
import gzip
import importlib.util
import json
import re
from pathlib import Path

import pytest

import nimfixtures as nf
from nim_recover.core.demangle import KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_PROC, demangle
from nim_recover.core.modulename import (CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, STYLE_DIGITS,
                                         STYLE_ORDS, decode_init_path, decode_unique, encode_unique)
from nim_recover.core.recover import analyze
from nim_recover.core.rtti import find_type_chains, find_type_infos
from nim_recover.core.strings import KIND_V1, KIND_V2, scan_strings

NAMES = nf.names()

#: Procedures of the fixture program and the module each belongs to.
PROGRAM = {
    "greet": (CATEGORY_PROJECT, "main"), "$": (CATEGORY_PROJECT, "main"), "==": (CATEGORY_PROJECT, "main"),
    "[]": (CATEGORY_PROJECT, "main"), "[]=": (CATEGORY_PROJECT, "main"), "breed": (CATEGORY_PROJECT, "main"),
    "breed=": (CATEGORY_PROJECT, "main"), "<=>": (CATEGORY_PROJECT, "main"), "speak": (CATEGORY_PROJECT, "main"),
    "failing": (CATEGORY_PROJECT, "main"), "makeCounter": (CATEGORY_PROJECT, "main"),
    ":anonymous": (CATEGORY_PROJECT, "main"), "unicodeNamé": (CATEGORY_PROJECT, "main"),
    "字": (CATEGORY_PROJECT, "main"), "helperProc": (CATEGORY_PROJECT, "lib/util2"),
    "newSquare": (CATEGORY_PROJECT, "Shapes"), "area": (CATEGORY_PROJECT, "Shapes"),
    "fakeHello": (CATEGORY_NIMBLE, "fakepkg", "fakepkg"),
}
#: Literals of the program that every build keeps in data (optimised builds fold short ones into code).
KEPT_LITERALS = [b"Rex", b"Shiba", b"a literal with\ttab and \"quotes\"", b"alpha", b"bad input", b"beta",
                 b"caught: ", b"count ", b"embedded\x00NUL", b"green", b"kanji", b"multi\nline",
                 b"nim-recover fixture marker 7f3a", b"pkg", b"x,y,z"]


def _native(name):
    return name.endswith(("-native", "-itanium"))


def _style(name):
    return STYLE_ORDS if nf.build(name)["nim"].startswith(("1.", "2.0")) else STYLE_DIGITS


@pytest.fixture(scope="module")
def analyses():
    return {}


def _analysis(cache, name, symbols=True):
    key = (name, symbols)
    if key not in cache:
        cache[key] = analyze(nf.image(name), nf.symbols(name) if symbols else ())
    return cache[key]


def test_every_fixture_is_present():
    assert len(NAMES) == 28
    builds = {(nf.build(n)["nim"], nf.build(n)["mm"], nf.build(n)["backend"]) for n in NAMES}
    for version in ("1.6.20", "2.0.16", "2.2.10", "2.4.2"):
        assert (version, "refc", "c") in builds and (version, "orc", "c") in builds
    assert {nf.build(n)["target"] for n in NAMES} == {"linux64", "linux32", "win64"}
    assert {nf.build(n)["backend"] for n in NAMES} == {"c", "cpp"}


@pytest.mark.parametrize("name", NAMES)
def test_detected_with_and_without_symbols(name, analyses):
    full = _analysis(analyses, name)
    stripped = _analysis(analyses, name, symbols=False)
    assert full.is_nim and full.detection.score >= 60
    assert stripped.is_nim and stripped.detection.score >= 30


@pytest.mark.parametrize("name", NAMES)
def test_build_hints(name, analyses):
    build = nf.build(name)
    hints = _analysis(analyses, name).hints
    if build["nim"] in ("1.6.20", "2.0.16") or build["variant"] == "debug":
        assert hints.nim_version == build["nim"] and hints.version_range == build["nim"]
    elif build["nim"] == "2.2.10":
        assert hints.version_range == "2.2 - 2.3"
    else:
        assert hints.version_range == ">= 2.4"
    assert hints.memory.startswith("refc" if build["mm"] == "refc" else "ARC/ORC")
    assert hints.backend == ("C++ (Itanium ABI)" if build["backend"] == "cpp" else "C")
    assert hints.debug_info == _native(name)
    assert hints.stack_traces == (build["variant"] == "debug")
    assert hints.style == _style(name)
    stripped = _analysis(analyses, name, symbols=False).hints
    assert stripped.memory == hints.memory


@pytest.mark.parametrize("name", NAMES)
def test_program_procedures_demangle_to_their_modules(name, analyses):
    analysis = _analysis(analyses, name)
    found = {}
    for entry in analysis.entries:
        if entry.symbol.kind == KIND_PROC and entry.symbol.name in PROGRAM and entry.module is not None:
            found.setdefault(entry.symbol.name, set()).add(entry.module.key)
    for nim_name, key in PROGRAM.items():
        if _native(name) and nim_name == "[]=":
            continue  # the native encoding names the generic's owner (tables, or the generic itself in 1.6)
        assert nim_name in found, nim_name
        expected = {key}
        if _native(name) and nim_name == "fakeHello":
            expected = {(CATEGORY_PROJECT, "fakepkg")}  # --debugger:native names only spell the module name
        if _native(name) and nim_name == "helperProc" and not nf.build(name)["nim"].startswith("1."):
            expected = {(CATEGORY_PROJECT, "util2")}    # no initialisation procedure reveals the directory
        assert expected <= found[nim_name], (nim_name, found[nim_name])


@pytest.mark.parametrize("name", NAMES)
def test_modules(name, analyses):
    modules = _analysis(analyses, name).modules
    keys = {m.key for m in modules}
    assert {(CATEGORY_PROJECT, "main"), (CATEGORY_PROJECT, "Shapes"), (CATEGORY_STDLIB, "system")} <= keys
    assert "util2" in {m.path.name for m in modules}
    if not _native(name):
        assert (CATEGORY_NIMBLE, "fakepkg", "fakepkg") in keys and (CATEGORY_PROJECT, "lib/util2") in keys
    # only module-like names become modules (no types or routines that lack a symbol)
    assert all(m.path.name[:1].islower() or m.path.name == "Shapes" for m in modules)


@pytest.mark.parametrize("name", NAMES)
def test_initialisation_names_decode_to_their_c_files(name):
    """decode_init_path inverts the compiler exactly: the init name and the C file name come from one path."""
    checked = 0
    for cname, prefix, module in nf.load(name)["expected"]["functions"]:
        match = re.match(r"^(at.+?)(DatInit000|HcrInit000|Init000)$", cname)
        if match is None:
            continue
        assert decode_init_path(match.group(1)) == (prefix, module + ".nim"), cname
        symbol = demangle(cname)
        assert symbol.kind in (KIND_INIT, KIND_DATINIT, KIND_HCRINIT)
        checked += 1
    assert checked >= 1


@pytest.mark.parametrize("name", NAMES)
def test_unique_module_names_round_trip(name):
    style = _style(name)
    seen = 0
    for _address, _kind, raw in nf.raw_symbols(name):
        symbol = demangle(raw, style=style)
        if symbol is None or not symbol.encoded_module or symbol.kind != KIND_PROC or symbol.encoded_module.startswith(
                "at") or symbol.scheme not in ("nim-1.6", "nim-2.4"):
            continue
        decoded = decode_unique(symbol.encoded_module, style)
        assert encode_unique(decoded, style) == symbol.encoded_module, raw
        seen += 1
    assert seen >= 50 or _native(name)


@pytest.mark.parametrize("name", NAMES)
def test_string_literals(name):
    scan = scan_strings(nf.image(name))
    expected = nf.expected_literals(name)
    assert scan.kind == (KIND_V1 if nf.build(name)["mm"] == "refc" else KIND_V2)
    assert {kind for kind, _value in expected} == {scan.kind}
    values = {value for _kind, value in expected}
    # no false positives: every literal found is one the generated C defines
    assert all(item.value in values for item in scan.strings)
    found = {item.value for item in scan.strings}
    for literal in KEPT_LITERALS:
        assert literal in found, literal
    if nf.build(name)["variant"] == "debug":
        assert {v for v in values if v} <= found   # nothing is folded into code without optimisation
    if scan.kind == KIND_V2:
        assert scan.refs and all(ref.payload in scan.by_address() for ref in scan.refs)


@pytest.mark.parametrize("name", NAMES)
def test_type_names(name):
    chains = find_type_chains(nf.image(name))
    infos = find_type_infos(nf.image(name))
    expected = set(nf.expected_rtti(name))
    assert {c.text for c in chains} | {i.name.text for i in infos} == expected
    build = nf.build(name)
    if build["mm"] in ("orc", "arc") and build["nim"] == "1.6.20":
        assert any(c.type.qualified == "main.Dog" and [t.qualified for t in c.chain] == ["main.Dog", "main.Animal",
                                                                                      "RootObj"] for c in chains)
    if build["variant"] == "typenames":
        symbols = {address: raw for address, _kind, raw in nf.raw_symbols(name)}
        assert infos and all(symbols.get(i.address, "").startswith("NTIv2__") for i in infos)
        dog = next(i for i in infos if i.name.text == "unknown.main.Dog:ObjectType")
        assert dog.depth == 2 and dog.size > 0
    else:
        assert infos == []


@pytest.mark.parametrize("name", [n for n in NAMES if nf.build(n)["mm"] == "refc"])
def test_refc_type_information_symbols_spell_types(name, analyses):
    types = {e.symbol.type_name for e in _analysis(analyses, name).entries if e.symbol.type_name}
    if nf.build(name)["backend"] == "c":
        assert {"dog:objecttype", "animal:objecttype"} <= types


@pytest.mark.parametrize("name", [n for n in NAMES if nf.build(n)["variant"] == "debug"])
def test_debug_builds_reveal_source_paths(name, analyses):
    analysis = _analysis(analyses, name, symbols=False)
    paths = [s.path for s in analysis.sources]
    assert any(p.endswith("/proj/main.nim") for p in paths) and any(p.endswith("/lib/system.nim") for p in paths)
    assert analysis.hints.nim_version == nf.build(name)["nim"]


#: The modules of the fixture program (``tests/data/nim-src``) by their path in the project.
PROJECT_MODULES = {"main", "lib/util2", "Shapes"}


@pytest.mark.parametrize("name", NAMES)
def test_every_decoded_module_is_a_module_of_the_program_or_the_library(name, analyses):
    """Stronger than the round trip: from Nim 2.2 on "83hapes" re-encodes alike as "Shapes" and as "83hapes"."""
    from nim_recover.core.known import STDLIB_MODULES
    native_names = {"util2", "fakepkg"} if _native(name) else set()   # owners only spell the module name
    for entry in _analysis(analyses, name).entries:
        module = entry.module
        if module is None or entry.symbol.scheme == "nim-fixed":
            continue
        if module.category == CATEGORY_STDLIB:
            assert module.path in STDLIB_MODULES or any(m.endswith("/" + module.path) for m in STDLIB_MODULES), \
                (entry.symbol.raw, module)
        elif module.category == CATEGORY_NIMBLE:
            assert (module.package, module.path) == ("fakepkg", "fakepkg"), (entry.symbol.raw, module)
        else:
            assert module.path in PROJECT_MODULES | native_names, (entry.symbol.raw, module)


@pytest.mark.parametrize("name", NAMES)
def test_decoded_names_mangle_back_to_the_symbol(name, analyses):
    from nim_recover.core.demangle import _FORM_V16, _FORM_V24
    from nim_recover.core.mangle import mangle
    checked = 0
    for entry in _analysis(analyses, name).entries:
        symbol = entry.symbol
        if symbol.kind != KIND_PROC or symbol.wrapper or symbol.scheme not in ("nim-1.6", "nim-2.4"):
            continue
        core = symbol.raw.split(".")[0]
        match = _FORM_V24.match(core) or _FORM_V16.match(core)
        assert symbol.exact and mangle(symbol.name) == match.group("name"), symbol.raw
        checked += 1
    assert checked >= 50 or _native(name) or nf.build(name)["backend"] == "cpp"


def test_export_lists_the_named_type_information():
    from nim_recover.core.report import export

    name = "nim2.2.10-orc-c-linux64-typenames"
    data = export(analyze(nf.image(name), nf.symbols(name)))
    dog = next(t for t in data["type_infos"] if t["name"] == "unknown.main.Dog:ObjectType")
    assert dog["type"] == "main.Dog" and dog["depth"] == 2 and dog["size"] > 0 and dog["name_address"]


# --------------------------------------------------------------------------- what the fixtures may contain


def _sanitizer():
    path = Path(__file__).resolve().parent / "data" / "nim-src" / "sanitize.py"
    spec = importlib.util.spec_from_file_location("nim_recover_fixture_sanitize", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


#: Text that only the C runtime, the other linked libraries or a build machine would have left in a fixture (the
#: directory names are spelled in pieces, so that searching the repository for machine paths finds none).
FOREIGN_TEXT = (b"GCC: (", b"Mingw", b"mingw", b"pseudo relocation", b"_matherr", b"VirtualQuery", b"dragonbox",
                b"schubfach", b"/" + b"home/", b"/" + b"Users/", b"/" + b"root/", b"nim" + b"fix/", b"C:" + b"\\",
                b"C:" + b"/")


@pytest.mark.parametrize("name", NAMES)
def test_fixture_holds_only_what_the_nim_compiler_generated(name):
    """Sanitizing a fixture again changes nothing: no C runtime or library bytes, symbols or build paths are left."""
    sanitizer = _sanitizer()
    fixture = nf.load(name)
    assert fixture["sanitized"] == sanitizer.SANITIZE_VERSION
    assert sanitizer.sanitize(fixture) == fixture
    # the stored JSON is exactly what sanitize.py writes (the gzip header differs between Python versions)
    stored = gzip.decompress((nf.FIXTURES / f"{name}.json.gz").read_bytes())
    assert gzip.decompress(sanitizer.dump(fixture)) == stored
    assert (nf.FIXTURES / f"{name}.json.gz").stat().st_size <= 64 * 1024
    blobs = [base64.b64decode(r["data"]) for r in fixture["regions"] if r["data"]]
    blobs.append(json.dumps(fixture["expected"]).encode())
    blobs.append(json.dumps(fixture["symbols"]).encode())
    for blob in blobs:
        assert not [text for text in FOREIGN_TEXT if text in blob], name
    assert all(defined for *_rest, defined, _text in fixture["symbols"])   # no imports


def test_sanitizer_zeroes_foreign_bytes_and_replaces_build_paths():
    sanitizer = _sanitizer()
    flag = 1 << 62
    literal = b"hello"
    header = (len(literal)).to_bytes(8, "little") + (len(literal) | flag).to_bytes(8, "little")
    path = b"/build/agent7/tc/nim-2.2.10/lib/system.nim"   # a build machine's directory
    data = header + literal + b"\x00" * 3 + b"GCC: (GNU) 15\x00" + b"fatal.nim\x00" + path + b"\x00\x00"
    fixture = {
        "file": {"ptr": 8}, "regions": [{"name": ".rodata", "addr": 0x1000, "size": len(data), "flags": "r",
                                         "data": base64.b64encode(data).decode()}],
        "symbols": [[0x2000, "FUNC", 0, "GLOBAL", "symtab", True, "greet__main_u56"],
                    [0x2010, "FUNC", 0, "GLOBAL", "symtab", True, "frame_dummy"],
                    [0x2020, "FUNC", 0, "GLOBAL", "symtab", True, "toDecimal64__stdZprivateZdragonbox_u1"],
                    [0, "FUNC", 0, "GLOBAL", "dynsym", False, "puts@GLIBC_2.2.5"]],
        "expected": {"literals": [["v1", "hello"]], "rtti": [], "exception_names": [], "node_names": [],
                     "functions": [["greet__main_u56", "@m", "main"],
                                   ["toDecimal64__stdZprivateZdragonbox_u1", "@p", "std/private/dragonbox"]]},
    }
    result = sanitizer.sanitize(fixture)
    kept = base64.b64decode(result["regions"][0]["data"])
    assert len(kept) == len(data) and kept.startswith(header + literal + b"\x00")
    assert b"GCC" not in kept and b"fatal.nim\x00" in kept
    assert b"agent7" not in kept and b"/nim-2.2.10/lib/system.nim\x00" in kept
    neutral = sanitizer.placeholder(len(b"/build/agent7/tc"))
    assert len(neutral) == len(b"/build/agent7/tc") and neutral + b"/nim-2.2.10/lib/system.nim" in kept
    assert sanitizer.placeholder(4) == b"/xxx"
    assert [s[-1] for s in result["symbols"]] == ["greet__main_u56"]
    assert result["expected"]["functions"] == [["greet__main_u56", "@m", "main"]]
    assert sanitizer.sanitize(result) == result
    assert fixture["regions"][0]["data"] == base64.b64encode(data).decode()   # the input is not changed
    assert json.loads(gzip.decompress(sanitizer.dump(result))) == result
