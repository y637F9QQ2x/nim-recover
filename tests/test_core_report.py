"""Names, reports, export and metadata (report.py)."""

import json

from nim_recover.core.demangle import demangle
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.recover import Entry, RecoverOptions, SymbolInput, analyze
from nim_recover.core.report import (MAX_NAME, MAX_REPORT_STRINGS, applied_rows, export, function_names,
                                     markdown_report, metadata_summary, plaintext_report, rtti_label, sanitize_name,
                                     string_label)
from nim_recover.core.rtti import KIND_CHAIN, RttiName, TypeRef
from nim_recover.core.strings import KIND_V2, NimString
from test_core_strings import v2

RUNTIME = b"fatal.nim\0sysFatal\0SIGSEGV: Illegal storage access. (Attempt to read from nil?)\0"


def _entry(raw, address=0x1000, function=True):
    symbol = demangle(raw)
    return Entry(address, symbol, function, symbol.module)


def test_function_names():
    assert function_names(_entry("greet__main_u56")) == ("greet", "main::greet")
    assert function_names(_entry("X5BX5Deq___main_u181")) == ("[]=", "main::[]=")
    assert function_names(_entry("atmmaindotnim_DatInit000")) == ("DatInit000", "main::DatInit000")
    assert function_names(_entry("NimMain")) is None and function_names(_entry("raiseOverflow")) is None
    native = _entry("_ZN4main5greetE6string")
    assert function_names(native) == ("greet", "main::greet")          # the owner when no module is known
    hashed = _entry("newSeq__9bx6ivtd9b8Z9bHJ5C9bNZaIqg")
    assert function_names(hashed) == ("newSeq", "newSeq")
    bare_init = Entry(1, demangle("atmmaindotnim_DatInit000"), True, None)
    assert function_names(bare_init) is None


def test_sanitize_and_labels():
    assert sanitize_name("a\x00b\nc") == "a?b?c" and len(sanitize_name("x" * 5000)) == MAX_NAME
    item = NimString(KIND_V2, 0x1234, 12, b"Hello, world", 8)
    assert string_label(item) == "nimstr_Hello_world"
    assert string_label(NimString(KIND_V2, 0x1234, 3, b"\xff\x00!", 8)) == "nimstr_1234"
    assert string_label(NimString(KIND_V2, 0x10, 60, b"x" * 60, 8)) == "nimstr_" + "x" * 40
    name = RttiName(0x50, "|unknown.main.Dog:ObjectType|RootObj|",
                    (TypeRef("Dog:ObjectType", "main", "unknown"), TypeRef("RootObj")), KIND_CHAIN)
    assert rtti_label(name) == "nimrtti_main_Dog"
    assert rtti_label(RttiName(0x60, "|字|", (TypeRef("字"),), KIND_CHAIN)) == "nimrtti_60"
    assert applied_rows([("Functions renamed", 3)]) == [("Functions renamed", "3")]


def _analysis(**options):
    head = RUNTIME + b"|unknown.main.Dog:ObjectType|RootObj|\0/x/nim-2.0.16/lib/system.nim\0"
    head += b"\0" * (-len(head) % 8)
    image = MemoryImage([Region(0x8000, head + v2("Hello | *world*") + v2("tab\there") * 2)])
    symbols = [SymbolInput(0x1000, "NimMain"), SymbolInput(0x1010, "greet__main_u56"),
               SymbolInput(0x1020, "atmmaindotnim_DatInit000"), SymbolInput(0x1030, "x__systemZdollars_u1"),
               SymbolInput(0x1040, "y__pkgZfakepkg_u1"), SymbolInput(0x9000, "NTIdog58objecttype__zN9aj4N7MKAZ9ahJemRf7HsA_",
                                                                     False)]
    return analyze(image, symbols, RecoverOptions(**options))


def test_markdown_report():
    analysis = _analysis()
    md = markdown_report(analysis, "Nim Recover: sample", [("Functions renamed", "2")])
    assert md.startswith("# Nim Recover: sample\n") and "| Nim binary | yes (score" in md
    assert "| Compiler version | 2.0.16 |" in md and "| Memory management | ARC/ORC (NimStringV2) |" in md
    assert "| Functions renamed | 2 |" in md and "## Evidence" in md and "## Modules" in md
    assert "| project | main |  | main | 1 / 1 |" in md
    assert "| nimble | fakepkg | fakepkg | fakepkg | 1 / 0 |" in md
    assert "main.Dog -\\> RootObj" in md and "| dog:objecttype | refc NTI symbol |" in md
    assert "- `/x/nim-2.0.16/lib/system.nim` (Nim 2.0.16)" in md
    assert "Hello \\| \\*world\\*" in md and "tab\\\\there" in md          # escaped for Markdown
    assert "## String literals (3)" in md


def test_report_limits_and_minimal_analysis():
    blob = b"".join(v2(f"s{i}") for i in range(MAX_REPORT_STRINGS + 5))
    analysis = analyze(MemoryImage([Region(0, RUNTIME + b"\0" * (-len(RUNTIME) % 8) + blob)]), ())
    md = markdown_report(analysis, "t")
    assert "5 more literals are in the export." in md
    empty = analyze(MemoryImage(), (), RecoverOptions(strings=False, rtti=False))
    md = markdown_report(empty, "t")
    assert "| Nim binary | no (score 0" in md and "- none" in md and "String literals" not in md
    assert "Symbols demangled" not in md and "Type names" not in md


def test_plaintext_report():
    analysis = _analysis()
    text = plaintext_report(analysis, "Nim Recover: sample", [("Functions renamed", "2")])
    lines = text.splitlines()
    assert lines[0] == "Nim Recover: sample" and set(lines[1]) == {"="}
    assert "Changes:" in text and "  Functions renamed: 2" in text and "Modules (category" in text
    assert "Type information:" in text and "Source paths:" in text and "String literals (3):" in text
    assert "\x00" not in text and "\t" not in text


def test_export_round_trips_through_json():
    analysis = _analysis()
    data = json.loads(json.dumps(export(analysis)))
    assert data["detection"]["is_nim"] and data["build"]["nim_version"] == "2.0.16"
    assert data["pointer_size"] == 8 and not data["big_endian"]
    assert {s["name"] for s in data["symbols"]} >= {"NimMain", "greet", "DatInit000"}
    greet = next(s for s in data["symbols"] if s["name"] == "greet")
    assert greet["qualified"] == "main::greet" and greet["module"]["path"] == "main" and greet["function"]
    assert data["strings"]["kind"] == KIND_V2 and len(data["strings"]["items"]) == 3
    assert data["type_chains"][0]["types"] == ["main.Dog", "RootObj"] and data["type_infos"] == []
    assert [p["nim_version"] for p in data["source_paths"]] == [None, "2.0.16"]
    assert any(m["component"] == ["Nim", "Project", "main"] for m in data["modules"])
    assert export(_analysis(strings=False))["strings"] is None


def test_metadata_summary_is_simple():
    summary = metadata_summary(_analysis())
    assert summary["is_nim"] and summary["nim_version"] == "2.0.16" and summary["strings"] == 3
    assert summary["string_kind"] == KIND_V2 and summary["type_chains"] == 1
    for value in summary.values():
        assert isinstance(value, (str, int, float, bool, list))
    assert metadata_summary(_analysis(strings=False))["strings"] == 0


def test_source_paths_are_code_spans_without_escapes():
    """Backslash escapes show literally inside a Markdown code span, so paths are not escaped there."""
    windows = rb"C:\Users\a_b\app.nim"
    blob = (RUNTIME + b"/home/u/my_proj/src/repr_v2.nim\0" + windows + b"\0").ljust(256, b"\0")
    md = markdown_report(analyze(MemoryImage([Region(0x8000, blob)])), "sample")
    assert "- `/home/u/my_proj/src/repr_v2.nim`" in md and "- `" + windows.decode() + "`" in md
    assert r"my\_proj" not in md and r"a\_b" not in md and "\\\\" not in md


def test_code_spans_with_backticks():
    from nim_recover.core.report import _code
    assert _code("a_b") == "`a_b`" and _code("a`b") == "``a`b``" and _code("``x") == "``` ``x ```"
    assert _code("tab\there") == "`tab?here`"
