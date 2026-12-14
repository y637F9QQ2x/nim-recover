"""The whole analysis (recover.py) on synthetic inputs."""

import pytest

from nim_recover.core.demangle import KIND_MAIN, KIND_PROC, KIND_RUNTIME
from nim_recover.core.errors import AnalysisCancelled
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.modulename import CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, STYLE_DIGITS, STYLE_ORDS
from nim_recover.core.recover import (CATEGORY_LABELS, NimAnalysis, RecoverOptions, SymbolInput, analyze,
                                      component_path)
from nim_recover.core.modulename import ModulePath
from test_core_strings import v1, v2


def _syms(*items):
    return [SymbolInput(addr, name, fn) for addr, name, fn in items]


RUNTIME = b"fatal.nim\0sysFatal\0SIGSEGV: Illegal storage access. (Attempt to read from nil?)\0"


def test_analyze_symbols_modules_and_detection():
    image = MemoryImage([Region(0x8000, RUNTIME + v2("Hello, ") * 1)], code=[(0x1000, 0x2000)])
    symbols = _syms((0x1000, "NimMain", True), (0x1010, "greet__main_u56", True),
                    (0x1020, "helperProc__libZutil50_u4", True), (0x1030, "atmmaindotnim_DatInit000", True),
                    (0x1040, "dollar___systemZdollars_u3", True), (0x1050, "raiseOverflow", True),
                    (0x1060, "fakeHello__OOZnimbleZpkgs50Zfakepkg4548O49O48Zfakepkg_u1", True),
                    (0x9000, "gVar__main_u7", False),
                    (0x1010, "greet__main_u56", True), (0x1070, "memcpy", True))
    analysis = analyze(image, symbols)
    assert isinstance(analysis, NimAnalysis) and analysis.is_nim and analysis.symbol_count == 10
    assert len(analysis.entries) == 8  # the duplicate and memcpy are dropped
    assert analysis.decoded == frozenset({"symbols", "strings", "rtti"})
    keys = {m.key: m for m in analysis.modules}
    assert keys[(CATEGORY_PROJECT, "main")].functions == (0x1010,)
    assert keys[(CATEGORY_PROJECT, "main")].init == (0x1030,) and keys[(CATEGORY_PROJECT, "main")].data == (0x9000,)
    assert keys[(CATEGORY_PROJECT, "lib/util2")].component == ("Nim", "Project", "lib.util2")
    assert keys[(CATEGORY_STDLIB, "dollars")].path.path == "system/dollars"
    assert (CATEGORY_NIMBLE, "fakepkg", "fakepkg") in keys
    assert [e.symbol.kind for e in analysis.runtime_functions()] == [KIND_MAIN, KIND_RUNTIME]
    assert len(analysis.functions()) == 7
    assert analysis.entries_by_address()[0x1010][0].symbol.name == "greet"
    # the second pass picked up the style from "libZutil50" (a digit code only old compilers write)
    assert analysis.hints.style == STYLE_ORDS
    assert analysis.strings.strings[0].value == b"Hello, "


def test_style_inference_from_init_paths_and_new_forms():
    a = analyze(MemoryImage(), _syms((1, "atmdotdotatsnimminus2dot2dot10atslibatssystemdotnim_Init000", True),
                                     (2, "x__libZutil50_u4", True)))
    assert a.hints.style == STYLE_DIGITS     # the library path names Nim 2.2.10
    keys = [m.key for m in a.modules]
    assert (CATEGORY_PROJECT, "lib/util50") in keys
    a = analyze(MemoryImage(), _syms((1, "atmdotdotatsnimminus1dot6dot20atslibatssystemdotnim_Init000", True)))
    assert a.hints.style == STYLE_ORDS
    a = analyze(MemoryImage(), _syms((1, "greet_u0__main", True), (2, "atpsystemdotnim_Init000", True),
                                     (3, "x__pkgZfoo_u1", True)))
    assert a.hints.style == STYLE_DIGITS and a.hints.version_range == ">= 2.4"


def test_owner_resolution_for_debugger_native_names():
    symbols = _syms((1, "atmmaindotnim_DatInit000", True), (2, "_ZN4main11makeCounterE", True),
                    (3, "_ZN11makeCounter15colonanonymous_E", True), (4, "_ZN6system9allocImplE6range0", True),
                    (5, "_ZN7fakepkg9fakeHelloE6string", True), (6, "_ZN3foo3barE3int", True),
                    (7, "_ZN3bar3bazE3int", True))
    a = analyze(MemoryImage(), symbols)
    modules = {e.symbol.name: e.module for e in a.entries}
    assert modules["makeCounter"].key == (CATEGORY_PROJECT, "main")
    assert modules[":anonymous"].key == (CATEGORY_PROJECT, "main")         # owner is a routine of main
    assert modules["allocImpl"].key == (CATEGORY_STDLIB, "system")         # a library module by name
    assert modules["fakeHello"].key == (CATEGORY_PROJECT, "fakepkg")       # an owner nothing else names
    assert modules["bar"].key == (CATEGORY_PROJECT, "foo")
    assert modules["baz"].key == (CATEGORY_PROJECT, "foo")                 # owned by the routine bar of foo


def test_nim_160_names_are_enabled_by_library_hits():
    symbols = _syms((1, "a_systemZdollars_1", True), (2, "b_system_2", True), (3, "c_pureZstrutils_3", True),
                    (4, "d_main_4", True))
    a = analyze(MemoryImage(), symbols)
    assert any("1.6.0" in w for w in a.warnings) and len(a.entries) == 4
    assert analyze(MemoryImage(), symbols[:2]).entries == ()
    forced = analyze(MemoryImage(), symbols[3:], RecoverOptions(allow_160=True))
    assert forced.entries[0].symbol.name == "d"
    other = analyze(MemoryImage(), symbols + _syms((9, "e__main_u1", True)))
    assert {e.symbol.name for e in other.entries} == {"e"}


def test_options_select_the_parts():
    head = RUNTIME + b"|unknown.main.A:ObjectType|RootObj|\0"
    head += b"\0" * (-len(head) % 8)
    image = MemoryImage([Region(0x100, head + v1("x") + v1("y") + v1("z"))])
    only_strings = analyze(image, _syms((1, "NimMain", True)), RecoverOptions(symbols=False, rtti=False))
    assert only_strings.decoded == frozenset({"strings"}) and only_strings.entries == ()
    assert only_strings.strings.kind == "v1" and only_strings.chains == ()
    only_rtti = analyze(image, (), RecoverOptions(strings=False))
    assert only_rtti.strings is None and len(only_rtti.chains) == 1 and only_rtti.decoded == {"rtti"}
    nothing = analyze(image, (), RecoverOptions(symbols=False, strings=False, rtti=False))
    assert nothing.sources == () and nothing.decoded == frozenset()
    capped = analyze(image, (), RecoverOptions(max_strings=1))
    assert len(capped.strings.strings) == 1 and any("first 1 string" in w for w in capped.warnings)


def test_source_paths_give_the_version():
    image = MemoryImage([Region(0, RUNTIME + b"/opt/nim-2.2.10/lib/system/fatal.nim\0")])
    a = analyze(image, ())
    assert a.hints.nim_version == "2.2.10" and a.hints.version_range == "2.2.10"
    assert any("source paths" in r for r in a.hints.reasons)


def test_progress_and_cancel():
    seen = []
    analyze(MemoryImage([Region(0, v2("a"))]), _syms((1, "NimMain", True)), progress=seen.append)
    assert seen[0] == "Looking for run-time type information" and any(s.startswith("Demangling 1") for s in seen)
    with pytest.raises(AnalysisCancelled):
        analyze(MemoryImage(), _syms((1, "NimMain", True)), cancelled=lambda: True)
    calls = {"n": 0}

    def later():
        calls["n"] += 1
        return calls["n"] > 3

    with pytest.raises(AnalysisCancelled):
        analyze(MemoryImage(), _syms((1, "NimMain", True)), cancelled=later)


def test_cancel_is_polled_for_every_symbol(monkeypatch):
    """One crafted symbol takes about half a second to decode: Cancel used to wait for 256 of them."""
    from nim_recover.core import recover
    calls = {"demangle": 0}
    real = recover.demangle

    def counting(*args, **kwargs):
        calls["demangle"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(recover, "demangle", counting)
    symbol = "atm" + "minusdot" * 255 + "_Init000"
    with pytest.raises(AnalysisCancelled):
        analyze(MemoryImage(), [SymbolInput(i, symbol) for i in range(512)],
                cancelled=lambda: calls["demangle"] > 0)
    assert 1 <= calls["demangle"] <= 2


def test_a_scan_stopped_by_its_candidate_cap_is_reported():
    image = MemoryImage([Region(0x1000, (1 << 62).to_bytes(8, "little") * 5000)])
    analysis = analyze(image, (), RecoverOptions(max_strings=1))
    assert analysis.strings.truncated and analysis.strings.strings == ()
    assert "the string literal scan stopped at a limit" in analysis.warnings


def test_component_path():
    assert component_path(ModulePath("x", CATEGORY_STDLIB, "pure/strutils", "strutils")) == (
        "Nim", "Standard library", "strutils")
    assert component_path(ModulePath("x", CATEGORY_NIMBLE, "winim/inc/winbase", "winbase", "winim")) == (
        "Nim", "Nimble packages", "winim", "inc.winbase")
    assert component_path(ModulePath("x", CATEGORY_NIMBLE, "lean", "lean", None)) == (
        "Nim", "Nimble packages", "?", "lean")
    assert component_path(ModulePath("x", "other", "a/b", "b")) == ("Nim", "Project", "a.b")
    assert set(CATEGORY_LABELS) == {CATEGORY_STDLIB, CATEGORY_PROJECT, CATEGORY_NIMBLE}


def test_better_module_path_is_kept():
    symbols = _syms((1, "atmdotdotatsnimminus1dot6dot20atslibatssystemdotnim_Init000", True),
                    (2, "x__system_u1", True), (3, "y__systemZdollars_u2", True),
                    (4, "atpdollarsdotnim_Init000", True))
    a = analyze(MemoryImage(), symbols)
    system = next(m for m in a.modules if m.key == (CATEGORY_STDLIB, "system"))
    assert system.path.nim_version == "1.6.20" and system.functions == (2,) and system.init == (1,)
    dollars = next(m for m in a.modules if m.key == (CATEGORY_STDLIB, "dollars"))
    assert dollars.path.path == "system/dollars"
    assert all(e.symbol.kind != KIND_PROC or e.module is not None for e in a.entries)


def test_binary_matches_of_the_literal_layout_are_no_evidence():
    """Large programs not written in Nim hold dozens of size words that happen to look like a literal header.

    Counting those made a Go binary and a large C++ library score 11.5 (above the threshold of 10) together with
    the generic message "value out of range"; only text literals or referenced ones are evidence.
    """
    junk = b"".join(v2(bytes([1, 2, 3, 0, 5, 6, 7, 8]) * k) for k in range(1, 30))
    analysis = analyze(MemoryImage([Region(0x1000, junk + b"value out of range\0")]))
    assert len(analysis.strings.strings) >= 20 and analysis.strings.plausible() == 0
    assert not analysis.is_nim and analysis.detection.score == 1.5 and analysis.hints.memory == ""
    text = b"".join(v2(f"message number {k}") for k in range(25))
    analysis = analyze(MemoryImage([Region(0x1000, text + b"value out of range\0")]))
    assert analysis.strings.plausible() == 25 and analysis.is_nim
    assert analysis.hints.memory.startswith("ARC/ORC")


def test_repeated_symbol_names_are_demangled_once(monkeypatch):
    from nim_recover.core import recover

    calls = []
    real = recover.demangle

    def counting(name, **kwargs):
        calls.append(name)
        return real(name, **kwargs)

    monkeypatch.setattr(recover, "demangle", counting)
    symbols = [SymbolInput(0x1000 + 16 * i, "greet__main_u5", True) for i in range(50)]
    found = recover._demangle_all(symbols, None, False, None)
    assert len(found) == 50 and calls == ["greet__main_u5"]
