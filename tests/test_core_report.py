"""Names, reports, export and metadata (report.py)."""

import json

import pytest

from nim_recover.core.demangle import demangle
from nim_recover.core.errors import AnalysisCancelled
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.recover import Entry, RecoverOptions, SymbolInput, analyze
from nim_recover.core.report import (MAX_NAME, MAX_REPORT_STRINGS, MAX_REPORT_TYPES, METADATA_FORMAT, METADATA_VERSION,
                                     applied_rows, export, function_names, markdown_report, metadata_summary,
                                     plaintext_report, read_state, rtti_label, sanitize_name, string_label)
from nim_recover.core.rtti import KIND_CHAIN, RttiName, TypeRef
from nim_recover.core.strings import KIND_V2, NimString, describe_value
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


def _chain_rows(md):
    return [line for line in md.splitlines() if line.startswith("| 0x") and " | main.T" in line]


@pytest.mark.parametrize("extra", [0, 5])
def test_report_lists_at_most_max_report_types_type_names(extra):
    blob = b"".join(f"|pkg.main.T{i}|".encode() + b"\0" for i in range(MAX_REPORT_TYPES + extra))
    analysis = analyze(MemoryImage([Region(0x8000, blob)]), ())
    assert len(analysis.chains) == MAX_REPORT_TYPES + extra and analysis.warnings == ()
    md = markdown_report(analysis, "t")
    assert len(_chain_rows(md)) == MAX_REPORT_TYPES
    text = plaintext_report(analysis, "t")
    assert sum(1 for line in text.splitlines() if line.startswith("  0x") and "  main.T" in line) == MAX_REPORT_TYPES
    assert len(export(analysis)["type_chains"]) == MAX_REPORT_TYPES + extra
    if extra:
        assert md.endswith(f"\n\n{extra} more type names are in the export.\n")
        assert f"\n  {extra} more type names are in the export.\n" in text
    else:
        assert "more type names" not in md and "more type names" not in text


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


def test_export_can_be_cancelled():
    """describe_value of a large literal takes a while; the export polls Cancel between literals."""
    analysis = _analysis()
    assert analysis.strings.strings
    with pytest.raises(AnalysisCancelled):
        export(analysis, cancelled=lambda: True)
    assert export(analysis, cancelled=lambda: False) == export(analysis)
    blob = b"".join(v2(f"s{i}") for i in range(300))
    many = analyze(MemoryImage([Region(0, blob)]), (), RecoverOptions(symbols=False, rtti=False))
    polls = []
    assert len(export(many, cancelled=lambda: polls.append(1) and False)["strings"]["items"]) == 300
    assert len(polls) == 5                                   # literals 0, 64, 128, 192 and 256


def _one_large_literal(value):
    analysis = analyze(MemoryImage([Region(0x100000, v2(value))]), (), RecoverOptions(symbols=False, rtti=False))
    assert [s.length for s in analysis.strings.strings] == [len(value)]
    return analysis


def test_export_polls_cancel_while_a_large_literal_is_described():
    """The export polled only before every 64th literal: describing one 64 MiB literal ignored Cancel for 30 s."""
    value = b"\xc3\xa9\xff" * (1 << 18)                    # 768 KiB that is not UTF-8: the slow path
    analysis = _one_large_literal(value)
    calls = {"n": 0}

    def cancelled():
        calls["n"] += 1
        return calls["n"] >= 2       # the first poll is before the only literal: the second is while describing it

    with pytest.raises(AnalysisCancelled):
        export(analysis, cancelled=cancelled)
    assert calls["n"] == 2
    seen = []
    data = export(analysis, cancelled=lambda: False, progress=seen.append)
    assert data["strings"]["items"][0]["value"] == describe_value(value)
    assert seen == ["Exporting string literals (1/1)"]


def test_export_polls_cancel_after_every_64_kib_of_literals():
    blob = b"".join(v2(bytes([0x61 + i % 26]) * 40000) for i in range(10))
    analysis = analyze(MemoryImage([Region(0, blob)]), (), RecoverOptions(symbols=False, rtti=False))
    assert len(analysis.strings.strings) == 10
    polls = []
    export(analysis, cancelled=lambda: polls.append(1) and False)
    assert len(polls) == 5                                   # literals 0, 2, 4, 6 and 8: 80,000 bytes each time


def test_export_reports_progress():
    blob = b"".join(v2(f"s{i}") for i in range(1500)) + v2(b"x" * 70000)
    analysis = analyze(MemoryImage([Region(0, blob)]), (), RecoverOptions(symbols=False, rtti=False))
    seen = []
    export(analysis, progress=seen.append)
    assert seen == ["Exporting string literals (1/1501)", "Exporting string literals (1025/1501)",
                    "Exporting string literals (1501/1501)"]


def test_metadata_summary_is_simple():
    summary = metadata_summary(_analysis())
    assert summary["format"] == METADATA_FORMAT == "nim-recover-state" and summary["version"] == METADATA_VERSION == 1
    assert summary["is_nim"] and summary["nim_version"] == "2.0.16" and summary["strings"] == 3
    assert summary["string_kind"] == KIND_V2 and summary["type_chains"] == 1
    for value in summary.values():
        assert isinstance(value, (str, int, float, bool, list))
    assert metadata_summary(_analysis(strings=False))["strings"] == 0


def test_read_state_reads_the_current_layout_unchanged():
    summary = metadata_summary(_analysis())
    assert read_state(summary) == summary
    assert read_state(json.loads(json.dumps(summary))) == summary         # as the metadata store returns it


def test_read_state_carries_the_unversioned_summary_of_version_1_0_0_over():
    summary = metadata_summary(_analysis())
    legacy = {key: value for key, value in summary.items() if key not in ("format", "version")}
    state = read_state(legacy)
    assert state == summary                                                # read as version 0, then upgraded
    assert read_state({}) == dict(read_state({"is_nim": "yes", "score": True, "decoded": ["x", 3, "x"]}),
                                  decoded=[])
    assert read_state({"decoded": ["b", "a", 1]})["decoded"] == ["a", "b"]


def test_read_state_keeps_the_version_of_a_later_layout():
    later = dict(metadata_summary(_analysis()), version=METADATA_VERSION + 5, extra={"new": 1})
    state = read_state(later)
    assert state["version"] == METADATA_VERSION + 5 and "extra" not in state and state["is_nim"] is True


@pytest.mark.parametrize("value", [
    None, 7, 2.5, True, ["x"], "corrupt", '{"is_nim": true}', b"\xff\xfe",
    {"format": "something else", "version": 1}, {"format": METADATA_FORMAT}, {"version": 1},
    {"format": METADATA_FORMAT, "version": "1"}, {"format": METADATA_FORMAT, "version": -1},
    {"format": METADATA_FORMAT, "version": True},
])
def test_read_state_rejects_what_this_plugin_did_not_write(value):
    assert read_state(value) is None


def test_read_state_field_types():
    state = read_state({"format": METADATA_FORMAT, "version": 1, "score": float("nan"), "symbols": -3,
                        "modules": 2.5, "nim_version": 7, "is_nim": 1})
    assert state["score"] == 0.0 and state["symbols"] == 0 and state["modules"] == 0
    assert state["nim_version"] == "" and state["is_nim"] is False
    assert read_state({"format": METADATA_FORMAT, "version": 1, "score": 12})["score"] == 12.0


def test_source_paths_are_code_spans_without_escapes():
    """Backslash escapes show literally inside a Markdown code span, so paths are not escaped there."""
    windows = rb"C:\work\a_b\app.nim"
    blob = (RUNTIME + b"/srv/my_proj/src/repr_v2.nim\0" + windows + b"\0").ljust(256, b"\0")
    md = markdown_report(analyze(MemoryImage([Region(0x8000, blob)])), "sample")
    assert "- `/srv/my_proj/src/repr_v2.nim`" in md and "- `" + windows.decode() + "`" in md
    assert r"my\_proj" not in md and r"a\_b" not in md and "\\\\" not in md


def test_code_spans_with_backticks():
    from nim_recover.core.report import _code
    assert _code("a_b") == "`a_b`" and _code("a`b") == "``a`b``" and _code("``x") == "``` ``x ```"
    assert _code("tab\there") == "`tab?here`"


def _letters(i):
    out = ""
    for _ in range(3):
        out += chr(ord("a") + i % 26)
        i //= 26
    return out


def test_reports_cap_nti_symbols_and_modules():
    from nim_recover.core.report import MAX_REPORT_MODULES

    nti = [SymbolInput(0x10000 + 16 * i, f"NTIfoo{i}__" + "a" * 20 + "_", False) for i in range(MAX_REPORT_TYPES + 50)]
    procs = [SymbolInput(0x80000 + 16 * i, f"greet__m{_letters(i)}_u1", True) for i in range(MAX_REPORT_MODULES + 40)]
    analysis = analyze(MemoryImage.from_bytes(b"\0" * 64, 0x1000), nti + procs, RecoverOptions(strings=False))
    assert len(analysis.modules) > MAX_REPORT_MODULES
    md = markdown_report(analysis, "t")
    assert md.count("refc NTI symbol |") == MAX_REPORT_TYPES
    assert "50 more type names are in the export." in md
    extra = len(analysis.modules) - MAX_REPORT_MODULES
    assert f"{extra} more modules are in the export." in md
    text = plaintext_report(analysis, "t")
    assert f"{extra} more modules are in the export." in text
    assert len(text.splitlines()) < 2 * MAX_REPORT_MODULES


def test_read_state_defaults_an_oversized_or_infinite_score():
    huge = json.loads('{"format": "%s", "version": 1, "score": 1%s, "symbols": 4}' % (METADATA_FORMAT, "0" * 400))
    state = read_state(huge)
    assert state is not None and state["score"] == 0.0 and state["symbols"] == 4
    state = read_state({"format": METADATA_FORMAT, "version": 1, "score": float("inf")})
    assert state is not None and state["score"] == 0.0


def test_merge_state_keeps_the_parts_only_an_earlier_run_decoded():
    from nim_recover.core.report import merge_state

    previous = {"format": METADATA_FORMAT, "version": 1, "symbols": 9, "modules": 3, "strings": 4,
                "type_chains": 2, "is_nim": True, "version_range": "2.0", "decoded": ["rtti", "strings", "symbols"]}
    current = {"format": METADATA_FORMAT, "version": 1, "symbols": 0, "modules": 0, "strings": 6,
               "type_chains": 5, "is_nim": False, "version_range": "", "decoded": ["rtti", "strings"]}
    merged = merge_state(previous, current)
    assert merged["symbols"] == 9 and merged["modules"] == 3 and merged["is_nim"] is True
    assert merged["version_range"] == "2.0" and merged["strings"] == 6 and merged["type_chains"] == 5
    assert merged["decoded"] == ["rtti", "strings", "symbols"]
    assert merge_state(None, current) is current
    fresh = merge_state({"decoded": ["strings"], "strings": 1}, dict(current, decoded=["strings", "symbols"]))
    assert fresh["strings"] == 6 and fresh["decoded"] == ["strings", "symbols"]


def test_reports_say_how_many_source_paths_and_literals_they_leave_out():
    """Both reports cut the source paths at 200 without a word, and the plain text one cut the literals too."""
    from nim_recover.core.report import MAX_REPORT_SOURCES
    paths = b"".join(f"/srv/proj/src/m{i}.nim".encode() + b"\0" for i in range(MAX_REPORT_SOURCES + 3))
    paths += b"\0" * (-len(paths) % 8)
    blob = b"".join(v2(f"s{i}") for i in range(MAX_REPORT_STRINGS + 5))
    analysis = analyze(MemoryImage([Region(0, RUNTIME + b"\0" * (-len(RUNTIME) % 8) + paths + blob)]), ())
    # fatal.nim of the runtime strings is a source path as well
    assert len(analysis.sources) == MAX_REPORT_SOURCES + 4 and len(analysis.strings.strings) >= MAX_REPORT_STRINGS + 5
    listed = [s.path for s in analysis.sources[:MAX_REPORT_SOURCES]]
    left_out = analysis.sources[MAX_REPORT_SOURCES].path
    more = len(analysis.strings.strings) - MAX_REPORT_STRINGS
    md = markdown_report(analysis, "t")
    lines = md.splitlines()
    assert all(f"- `{path}`" in lines for path in listed) and f"- `{left_out}`" not in lines
    assert "\n\n4 more source paths are in the export.\n" in md
    text = plaintext_report(analysis, "t")
    lines = text.splitlines()
    assert all(f"  {path}" in lines for path in listed) and f"  {left_out}" not in lines
    assert "\n  4 more source paths are in the export.\n" in text
    assert f"\n  {more} more literals are in the export.\n" in text
    assert len(export(analysis)["source_paths"]) == MAX_REPORT_SOURCES + 4


def test_plaintext_report_lists_the_nti_type_names():
    """The plain text report left out the refc NTI type names that the Markdown report lists."""
    text = plaintext_report(_analysis(), "t")
    assert "  0x9000  dog:objecttype  (refc NTI symbol)" in text
    only_nti = analyze(MemoryImage(), [SymbolInput(0x9000, "NTIdog58objecttype__zN9aj4N7MKAZ9ahJemRf7HsA_", False)])
    assert "Type information:" in plaintext_report(only_nti, "t")


def test_read_state_leaves_the_truncation_flags_of_older_summaries_unknown():
    """Summaries stored before the *_truncated keys existed do not say whether a cap cut their counts.

    Reading the missing flags as false made a capped count of 1.0.0 to 1.0.5 read as exact; they stay out
    (unknown).  Stored values are kept; a stored value of the wrong type reads as false.
    """
    summary = metadata_summary(_analysis())
    older = {k: v for k, v in summary.items() if not k.endswith("_truncated")}
    state = read_state(older)
    assert state == older
    assert not {"strings_truncated", "type_chains_truncated", "type_infos_truncated"} & set(state)
    assert read_state(state) == state
    legacy = {k: v for k, v in older.items() if k not in ("format", "version")}           # 1.0.0: no layout marker
    assert read_state(legacy) == older
    flagged = dict(summary, strings_truncated=True, type_chains_truncated=True, type_infos_truncated=True)
    assert read_state(flagged) == flagged
    assert read_state(dict(summary, strings_truncated="yes", type_infos_truncated=1))["strings_truncated"] is False
    assert read_state(dict(summary, type_infos_truncated=1))["type_infos_truncated"] is False


def test_merge_state_carries_the_truncation_flags_with_their_part():
    from nim_recover.core.report import merge_state

    previous = dict(metadata_summary(_analysis()), strings_truncated=True, type_chains_truncated=True,
                    type_infos_truncated=True, decoded=["rtti", "strings", "symbols"])
    current = dict(metadata_summary(_analysis()), decoded=["symbols"])
    merged = merge_state(previous, current)
    assert merged["strings_truncated"] is True and merged["type_chains_truncated"] is True
    assert merged["type_infos_truncated"] is True
    redone = dict(metadata_summary(_analysis()), decoded=["rtti", "strings"])
    merged = merge_state(previous, redone)
    assert merged["strings_truncated"] is False and merged["type_chains_truncated"] is False
    assert merged["type_infos_truncated"] is False


def test_merge_state_does_not_turn_an_unknown_truncation_flag_into_false():
    """A part carried over from a summary stored before the flags existed keeps them unknown (absent)."""
    from nim_recover.core.report import merge_state

    full = dict(metadata_summary(_analysis()), strings=200000, type_chains=50000)
    older = read_state({k: v for k, v in full.items() if not k.endswith("_truncated")})
    current = dict(metadata_summary(_analysis(strings=False, rtti=False)), decoded=["symbols"])
    assert current["strings_truncated"] is False                     # the part did not run in this summary
    merged = merge_state(older, current)
    assert merged["strings"] == 200000 and merged["type_chains"] == 50000
    assert not {"strings_truncated", "type_chains_truncated", "type_infos_truncated"} & set(merged)
    assert read_state(merged) == merged
    strings_redone = dict(metadata_summary(_analysis(rtti=False)), decoded=["strings"])
    merged = merge_state(older, strings_redone)
    assert merged["strings_truncated"] is False                      # known again: this run decoded the strings
    assert "type_chains_truncated" not in merged and "type_infos_truncated" not in merged


def _partial_analysis(**options):
    """:func:`_analysis` over an image the caller could not read in full (a size cap or a short read)."""
    whole = _analysis(**options)
    head = RUNTIME + b"|unknown.main.Dog:ObjectType|RootObj|\0/x/nim-2.0.16/lib/system.nim\0"
    head += b"\0" * (-len(head) % 8)
    image = MemoryImage([Region(0x8000, head + v2("Hello | *world*") + v2("tab\there") * 2)],
                        warnings=["read only the first 64 bytes of the view (cap reached)"])
    symbols = [SymbolInput(e.address, e.symbol.raw, e.is_function) for e in whole.entries]
    return whole, analyze(image, symbols, RecoverOptions(**options))


def test_a_partial_image_marks_its_counts_as_lower_bounds():
    """The *_truncated flags and the report counts ignored a cap on the bytes read into the image."""
    whole, partial = _partial_analysis()
    assert not whole.image_partial and partial.image_partial
    assert "read only the first 64 bytes of the view (cap reached)" in partial.warnings
    exact = metadata_summary(whole)
    assert exact["strings_truncated"] is False and exact["type_chains_truncated"] is False
    assert exact["type_infos_truncated"] is False
    summary = metadata_summary(partial)
    assert summary["strings"] == exact["strings"] and summary["type_chains"] == exact["type_chains"]
    assert summary["strings_truncated"] is True and summary["type_chains_truncated"] is True
    assert summary["type_infos_truncated"] is True
    assert read_state(summary) == summary
    md = markdown_report(partial, "t")
    count = len(partial.strings.strings)
    assert f"## String literals (at least {count})" in md
    assert f"| String literals | at least {count} (NimStringV2) |" in md
    assert f"| Source paths | at least {len(partial.sources)} |" in md and partial.sources
    assert "| Type names | at least 1 type chains, at least 0 named type information records" in md
    text = plaintext_report(partial, "t")
    assert f"String literals (at least {count}):" in text and "at least 1 type chains" in text
    assert "at least" not in markdown_report(whole, "t") and "at least" not in plaintext_report(whole, "t")


def test_a_partial_image_flags_only_the_parts_that_ran():
    """A part that did not run has no count to qualify: its flag stays false (merge_state fills it from before)."""
    _whole, strings_only = _partial_analysis(rtti=False)
    summary = metadata_summary(strings_only)
    assert summary["strings_truncated"] is True
    assert summary["type_chains_truncated"] is False and summary["type_infos_truncated"] is False
    _whole, rtti_only = _partial_analysis(strings=False)
    summary = metadata_summary(rtti_only)
    assert summary["strings_truncated"] is False and summary["type_chains_truncated"] is True
