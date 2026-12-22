"""bn_adapter.py against the fake API, with views built from the real-build fixtures."""

import json

import binaryninja as bn
import pytest

import nimfixtures as nf
from nim_recover import bn_adapter as adapter
from nim_recover.core.errors import AnalysisCancelled
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.recover import RecoverOptions, SymbolInput, analyze
from test_core_strings import v2


def _analyze(bv, **options):
    return analyze(adapter.image_from_view(bv), adapter.view_symbols(bv), RecoverOptions(**options))


# --------------------------------------------------------------------------- view -> core inputs


def test_view_arch():
    bv = bn.BinaryView(b"", arch=bn.Architecture("x86", 4, bn.Endianness.BigEndian))
    assert adapter.view_arch(bv) == (4, True)

    class Odd:
        address_size = 3
        arch = None
        endianness = None

    assert adapter.view_arch(Odd()) == (8, False)


def test_image_from_view_uses_data_sections_and_code_ranges():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    image = adapter.image_from_view(bv)
    names = [r.name for r in image.regions]
    assert names == [".rodata", ".data.rel.ro", ".data"] or set(names) == {".rodata", ".data.rel.ro", ".data"}
    assert ".bss" not in names and ".text" not in names
    assert image.code_ranges and image.is_code(min(lo for lo, _hi in image.code_ranges))
    assert image.ptrsize == 8 and not image.big_endian


def test_image_from_view_without_sections_or_segments():
    bv = nf.view("nim1.6.20-refc-c-linux32", with_sections=False)
    image = adapter.image_from_view(bv)
    assert image.ptrsize == 4 and image.regions and all(not image.is_code(r.start) for r in image.regions)
    bare = bn.BinaryView(b"abc", start=0x10, segments=[])
    image = adapter.image_from_view(bare)
    assert [(r.start, r.data) for r in image.regions] == [(0x10, b"abc")]


def test_zero_fill_memory_is_not_read():
    """Only the bytes a segment takes from the file are read (a section can be declared larger than that)."""
    data = bytes(range(256)) * 2
    segment = bn.Segment(0x4000, 0x200, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable,
                         data_length=0x40)
    bv = bn.BinaryView(data, start=0x4000, segments=[segment],
                       sections=[bn.Section(".data", 0x4000, 0x200, bn.SectionSemantics.ReadWriteDataSectionSemantics)])
    image = adapter.image_from_view(bv)
    assert [(r.start, r.data, r.name) for r in image.regions] == [(0x4000, data[:0x40], ".data")]
    assert any(level == "debug" and "0x1c0 bytes of zero-fill" in t for level, t, _g in bn.LOG)


@pytest.mark.parametrize("name", ["__bss", "__common", "__thread_bss", ".bss", ".tbss", ".sbss"])
def test_zero_fill_sections_are_skipped(name):
    bv = bn.BinaryView(b"\x01" * 0x100, start=0x4000,
                       segments=[bn.Segment(0x4000, 0x100, bn.SegmentFlag.SegmentReadable)],
                       sections=[bn.Section("__data", 0x4000, 0x80, bn.SectionSemantics.ReadWriteDataSectionSemantics),
                                 bn.Section(name, 0x4080, 0x80, bn.SectionSemantics.ReadWriteDataSectionSemantics)])
    assert [r.name for r in adapter.image_from_view(bv).regions] == ["__data"]


@pytest.mark.parametrize("name", nf.names())
def test_fixture_views_give_the_same_images_with_and_without_backing_information(name, monkeypatch):
    with_backing = adapter.image_from_view(nf.view(name))
    monkeypatch.delattr(bn.Segment, "data_length")             # an API that does not say what the file backs
    without = adapter.image_from_view(nf.view(name))
    assert [(r.start, r.data, r.name, r.writable) for r in with_backing.regions] == \
        [(r.start, r.data, r.name, r.writable) for r in without.regions]
    assert with_backing.code_ranges == without.code_ranges


def test_image_size_cap_logs():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    image = adapter.image_from_view(bv, max_bytes=16)
    assert image.regions == ()
    assert any("larger than" in text for level, text, _g in bn.LOG if level == "warn")


def test_image_size_cap_and_short_reads_reach_the_report_and_export(monkeypatch):
    """A section left out by the size cap was only logged, and a short read was not mentioned at all: the report
    and the export presented a partial analysis as a complete one."""
    from nim_recover.core.report import export, markdown_report, plaintext_report
    bv = nf.view("nim2.2.10-orc-c-linux64")
    capped = adapter.image_from_view(bv, max_bytes=16)
    assert capped.regions == () and capped.warnings
    assert all("is not analyzed, so the analysis is partial" in w for w in capped.warnings)
    analysis = analyze(capped, [])
    assert set(capped.warnings) <= set(analysis.warnings)
    assert capped.warnings[0] in export(analysis)["warnings"]
    assert "## Warnings" in markdown_report(analysis, "t") and capped.warnings[0] in plaintext_report(analysis, "t")
    whole = adapter.image_from_view(nf.view("nim2.2.10-orc-c-linux64"))
    assert whole.warnings == () and not [w for w in analyze(whole, []).warnings if "partial" in w]

    short = nf.view("nim2.2.10-orc-c-linux64")
    real_read = short.read
    monkeypatch.setattr(short, "read", lambda addr, length: real_read(addr, length)[:max(0, length - 8)])
    bn.LOG.clear()
    image = adapter.image_from_view(short)
    assert image.regions and len(image.warnings) == len(image.regions)
    assert all(w.startswith("only ") and "could be read" in w for w in image.warnings)
    assert [t for level, t, _g in bn.LOG if level == "warn"] == list(image.warnings)
    assert set(image.warnings) <= set(analyze(image, []).warnings)


def test_view_symbols():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    symbols = adapter.view_symbols(bv)
    names = {s.name for s in symbols}
    assert "greet_u0__main" in names and "NimMain" in names
    greet = next(s for s in symbols if s.name == "greet_u0__main")
    assert greet.is_function
    assert any(not s.is_function for s in symbols)
    assert len({(s.address, s.name) for s in symbols}) == len(symbols)
    bv.define_auto_symbol(bn.auto_symbol(bn.SymbolType.ImportedFunctionSymbol, 0x99999999, "puts"))
    assert "puts" not in {s.name for s in adapter.view_symbols(bv)}

    class NoSymbols:
        pass

    assert adapter.view_symbols(NoSymbols()) == []


# --------------------------------------------------------------------------- types


def test_type_source_parses_in_the_fake_parser():
    bv = bn.BinaryView(b"")
    for layout in ("", "1.6", "2", "2-names"):
        for ptrsize in (4, 8):
            parsed = bv.parse_types_from_string(adapter.type_source(ptrsize, layout))
            names = {str(n) for n in parsed.types}
            assert {"TGenericSeq", "NimStrPayload", "NimStringV2", "TNimType", "TNimNode"} <= names
            assert ("TNimTypeV2" in names) == bool(layout)
    parsed = bv.parse_types_from_string(adapter.type_source(8, "2-names"))
    info = parsed.types[bn.QualifiedName("TNimTypeV2")]
    assert [m[1] for m in info.members][:6] == ["destructor", "size", "align", "depth", "display", "name"]
    assert info.members[5][0] == 32 and info.width == 64


def test_type_info_layout():
    assert adapter.type_info_layout(_analyze(nf.view("nim1.6.20-orc-c-linux64"))) == "1.6"
    assert adapter.type_info_layout(_analyze(nf.view("nim2.2.10-orc-c-linux64-typenames"))) == "2-names"
    assert adapter.type_info_layout(_analyze(nf.view("nim2.0.16-orc-c-linux64"))) == "2"
    assert adapter.type_info_layout(_analyze(nf.view("nim1.6.20-refc-c-linux64"))) == "1.6"
    empty = analyze(adapter.image_from_view(bn.BinaryView(b"\0" * 16)), [])
    assert adapter.type_info_layout(empty) == ""


# --------------------------------------------------------------------------- applying


def test_apply_renames_strings_types_and_components():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions())
    assert summary.errors == 0 and not summary.cancelled
    assert summary.functions_renamed > 150 and summary.strings_defined == len(analysis.strings.strings)
    assert summary.string_refs_defined == len(analysis.strings.refs) and summary.components_created > 10
    greet = next(a for a, _k, raw in nf.raw_symbols("nim2.2.10-orc-c-linux64") if raw == "greet__main_u56")
    symbol = bv.get_symbol_at(greet)
    assert (symbol.short_name, symbol.full_name, symbol.raw_name) == ("greet", "main::greet", "greet__main_u56")
    assert not symbol.auto and bv.undo_groups == 1
    literal = analysis.strings.strings[0]
    assert str(bv.get_data_var_at(literal.address).type) == "struct NimStrPayload"
    assert str(bv.get_data_var_at(literal.data_address).type) == f"char[{literal.length + 1:#x}]"
    assert bv.get_symbol_at(literal.address).full_name.startswith("nimstr_")
    assert bv.get_symbol_at(literal.address).raw_name.startswith("TM__")   # the binary's name stays the raw name
    ref = analysis.strings.refs[0]
    assert str(bv.get_data_var_at(ref.address).type) == "struct NimStringV2"
    assert bv.get_symbol_at(ref.address).full_name.startswith("nimstrv2_")
    assert {"TGenericSeq", "NimStrPayload", "NimStringV2", "TNimType", "TNimNode"} <= {str(k) for k in bv.user_types}
    state = bv.query_metadata("nim_recover.state")
    assert state["is_nim"] is True and state["format"] == "nim-recover-state" and state["version"] == 1
    with pytest.raises(KeyError):
        bv.query_metadata("nim_recover")             # the unversioned key of earlier versions is not written
    root = bv.get_component_by_path("/Nim")
    assert {c.name for c in root.components} == {"Project", "Nimble packages", "Standard library", "Runtime"}
    main = bv.get_component_by_path("/Nim/Project/main")
    assert bv.get_function_at(greet) in main.functions
    assert bv.get_component_by_path("/Nim/Nimble packages/fakepkg/fakepkg").functions
    assert bv.get_component_by_path("/Nim/Runtime").functions


def test_apply_is_idempotent():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)
    first = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions())
    second = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions())
    assert first.functions_renamed > 0 and second.functions_renamed == 0
    assert second.names_unchanged == first.functions_renamed
    assert second.components_created == 0 and second.functions_grouped == 0
    assert second.types_defined == first.types_defined  # redefining the same types is harmless


def test_user_names_and_types_are_kept():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    greet = next(a for a, _k, raw in nf.raw_symbols("nim2.2.10-orc-c-linux64") if raw == "greet__main_u56")
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, greet, "my_greeting"))
    literal = analysis.strings.strings[1]
    bv.define_user_data_var(literal.address, bn.Type.int(8))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, literal.address, "my_string"))
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(components=False))
    assert bv.get_symbol_at(greet).name == "my_greeting" and summary.names_kept >= 1
    assert str(bv.get_data_var_at(literal.address).type) == "int64_t" and summary.data_kept >= 1
    assert bv.get_symbol_at(literal.address).name == "my_string"


def test_default_names_are_replaced():
    bv = bn.BinaryView(b"\0" * 64, start=0x1000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x1000, "sub_1000"))
    analysis = analyze(adapter.image_from_view(bv), [SymbolInput(0x1000, "greet__main_u56")])
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(strings=False, rtti=False, components=False))
    assert summary.functions_renamed == 1 and bv.get_symbol_at(0x1000).full_name == "main::greet"
    assert bv.get_symbol_at(0x1000).raw_name == "sub_1000"


def test_type_chains_and_refc_type_information():
    bv = nf.view("nim1.6.20-orc-c-linux64")
    analysis = _analyze(bv)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    dog = next(c for c in analysis.chains if c.type.qualified == "main.Dog")
    assert bv.get_symbol_at(dog.address).full_name == "nimrtti_main_Dog"
    assert bv.get_comment_at(dog.address) == "Nim type: main.Dog -> main.Animal -> RootObj"
    assert summary.rtti_named == len(analysis.chains)
    # NTIv2 symbols are typed with the Nim 1.6 TNimTypeV2
    assert summary.type_infos_typed >= 10
    assert str(bv.user_types[bn.QualifiedName("TNimTypeV2")].members[3][1]) == "name"
    refc = nf.view("nim1.6.20-refc-c-linux64")
    analysis = _analyze(refc)
    adapter.apply_analysis(refc, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    nti = next(e for e in analysis.entries if e.symbol.type_name == "dog:objecttype")
    assert str(refc.get_data_var_at(nti.address).type) == "struct TNimType"
    assert refc.get_comment_at(nti.address) == "Nim type information of dog:objecttype"


def test_nim_type_names_records():
    bv = nf.view("nim2.2.10-orc-c-linux64-typenames")
    analysis = _analyze(bv)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    dog = next(i for i in analysis.type_infos if i.name.text == "unknown.main.Dog:ObjectType")
    assert str(bv.get_data_var_at(dog.address).type) == "struct TNimTypeV2"
    assert bv.get_symbol_at(dog.address).full_name == "NTIv2_main_Dog"
    assert bv.get_symbol_at(dog.name.address).full_name == "nimrtti_main_Dog"
    assert summary.type_infos_typed >= len(analysis.type_infos)


def test_comments_can_be_switched_off_and_existing_text_is_kept():
    bv = nf.view("nim1.6.20-orc-c-linux64")
    analysis = _analyze(bv)
    dog = next(c for c in analysis.chains if c.type.qualified == "main.Dog")
    bv.set_comment_at(dog.address, "my note")
    adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    assert bv.get_comment_at(dog.address) == "my note\nNim type: main.Dog -> main.Animal -> RootObj"
    adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    assert bv.get_comment_at(dog.address).count("Nim type") == 1
    other = nf.view("nim1.6.20-orc-c-linux64")
    adapter.apply_analysis(other, analysis, adapter.ApplyOptions(rename_functions=False, components=False,
                                                                 comments=False))
    assert other.get_comment_at(dog.address) == ""


def test_cancel_reverts_the_undo_step():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    calls = {"n": 0}

    def cancel_soon():
        calls["n"] += 1
        return calls["n"] > 1

    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(), cancelled=cancel_soon)
    assert summary.cancelled and summary.reverted and bv.reverted == 1
    assert all(s.auto for s in bv.get_symbols()) and not bv.user_types
    assert any("every change of this run was undone" in t for _l, t, _g in bn.LOG)


def test_cancel_while_grouping_keeps_components():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    calls = {"n": 0}

    def cancel_in_grouping():
        calls["n"] += 1
        return calls["n"] > 2   # after the renames: the first check of the grouping

    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(strings=False, rtti=False),
                                     cancelled=cancel_in_grouping)
    assert summary.cancelled and not summary.reverted


def test_undo_without_transactions(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)
    monkeypatch.setattr(bn.BinaryView, "undoable_transaction", None)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(components=False))
    assert summary.functions_renamed > 0 and bv.undo_groups == 1
    summary = adapter.apply_analysis(nf.view("nim2.4.2-orc-c-linux64"), analysis, adapter.ApplyOptions(),
                                     cancelled=lambda: True)
    assert summary.cancelled and summary.reverted
    monkeypatch.setattr(bn.BinaryView, "revert_undo_actions", None)
    view = nf.view("nim2.4.2-orc-c-linux64")
    summary = adapter.apply_analysis(view, analysis, adapter.ApplyOptions(), cancelled=lambda: True)
    assert summary.cancelled and not summary.reverted
    assert any("Use Undo" in t or "use Undo" in t for _l, t, _g in bn.LOG)


def test_errors_are_counted_and_logged(monkeypatch):
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)

    def broken(self, sym):
        raise RuntimeError("no symbols today")

    monkeypatch.setattr(bn.BinaryView, "define_user_symbol", broken)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(components=False))
    assert summary.errors > adapter.MAX_LOGGED_ERRORS
    warnings = [t for level, t, _g in bn.LOG if level == "warn"]
    assert sum("no symbols today" in t for t in warnings) == adapter.MAX_LOGGED_ERRORS
    assert any("more errors follow" in t for t in warnings)


def test_type_parse_failures_are_reported(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)

    def boom(self, text, options=None, include_dirs=None, import_dependencies=True):
        raise SyntaxError("bad C")

    monkeypatch.setattr(bn.BinaryView, "parse_types_from_string", boom)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    assert summary.errors >= 1 and summary.types_defined == 0
    assert any("could not parse the Nim runtime types" in t for _l, t, _g in bn.LOG)
    # the data variables then have no type to use but the labels are still applied
    literal = analysis.strings.strings[0]
    assert bv.get_symbol_at(literal.address).full_name.startswith("nimstr_")


def test_define_user_type_failures(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)

    def refuse(self, name, type_obj):
        raise ValueError("refused")

    monkeypatch.setattr(bn.BinaryView, "define_user_type", refuse)
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    assert summary.types_defined == 0 and summary.errors >= 5


def test_metadata_failure_is_only_debug_logged(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)

    def refuse(self, key, md, flags=None, isAuto=None):
        raise ValueError("read-only")

    monkeypatch.setattr(bn.BinaryView, "store_metadata", refuse)
    adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(components=False))
    assert any(level == "debug" and "could not store metadata" in t for level, t, _g in bn.LOG)


# --------------------------------------------------------------------------- stored state


def test_state_of_a_run_is_loaded():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    assert adapter.load_state(bv) is None and not adapter.view_state_found(bv)
    adapter.apply_analysis(bv, _analyze(bv), adapter.ApplyOptions(components=False))
    state = adapter.load_state(bv)
    assert state == bv.query_metadata(adapter.METADATA_KEY) and state["version"] == 1 and state["is_nim"] is True
    assert adapter.view_state_found(bv)


def test_state_of_version_1_0_0_is_carried_over():
    """A database saved by version 1.0.0 (unversioned summary under "nim_recover") keeps its state."""
    bv = nf.view("nim2.4.2-orc-c-linux64")
    legacy = {"is_nim": True, "score": 88.0, "nim_version": "", "version_range": ">= 2.4", "memory": "ARC/ORC",
              "backend": "C", "symbols": 314, "modules": 17, "strings": 32, "string_kind": "v2", "type_chains": 0,
              "type_infos": 0, "decoded": ["rtti", "strings", "symbols"]}
    bv.store_metadata(adapter.LEGACY_METADATA_KEY, legacy)
    state = adapter.load_state(bv)
    assert state == dict(legacy, format="nim-recover-state", version=1, strings_truncated=False,
                         type_chains_truncated=False, type_infos_truncated=False)   # keys added later read as false
    assert adapter.view_state_found(bv)
    with pytest.raises(KeyError):
        bv.query_metadata(adapter.METADATA_KEY)              # reading changes nothing in the database
    adapter.apply_analysis(bv, _analyze(bv), adapter.ApplyOptions(components=False))
    assert bv.query_metadata(adapter.METADATA_KEY)["version"] == 1   # the next run stores the current layout
    assert adapter.load_state(bv) == bv.query_metadata(adapter.METADATA_KEY)


@pytest.mark.parametrize("value", ["corrupt", 7, ["x"], {"format": "other", "version": 1}])
def test_unreadable_state_is_tolerated(value):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    bv.store_metadata(adapter.METADATA_KEY, value)
    assert adapter.load_state(bv) is None and adapter.view_state_found(bv)
    bv.store_metadata(adapter.LEGACY_METADATA_KEY, {"is_nim": True})
    assert adapter.load_state(bv)["is_nim"] is True          # the readable summary of version 1.0.0 is used


def test_state_stored_as_json_text_is_read():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    summary = {"format": "nim-recover-state", "version": 1, "is_nim": True, "nim_version": "2.4.2"}
    bv.store_metadata(adapter.METADATA_KEY, json.dumps(summary))
    assert adapter.load_state(bv)["nim_version"] == "2.4.2"
    bv._metadata[adapter.METADATA_KEY] = json.dumps(summary).encode()   # raw data metadata (the fake's JSON
    assert adapter.load_state(bv)["is_nim"] is True                      # round trip has no bytes)


@pytest.mark.parametrize("text", ["corrupt", "[1, 2]", "[" * 100_000, "x" * (2 << 20), b"\xff\xfe"])
def test_state_text_that_is_not_a_summary_is_ignored(text):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    bv._metadata[adapter.METADATA_KEY] = text
    assert adapter.load_state(bv) is None and adapter.view_state_found(bv)


def test_state_of_a_later_version_is_read_for_the_known_fields():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    bv.store_metadata(adapter.METADATA_KEY, {"format": "nim-recover-state", "version": 9, "is_nim": True, "new": 1})
    state = adapter.load_state(bv)
    assert state["version"] == 9 and state["is_nim"] is True and "new" not in state


def test_state_query_failures_are_contained(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")

    def broken(self, key):
        raise RuntimeError("no metadata API")

    monkeypatch.setattr(bn.BinaryView, "query_metadata", broken)
    assert adapter.load_state(bv) is None and not adapter.view_state_found(bv)
    monkeypatch.setattr(adapter, "read_state", lambda value: 1 / 0)
    monkeypatch.setattr(bn.BinaryView, "query_metadata", lambda self, key: {"is_nim": True})
    assert adapter.load_state(bv) is None
    assert any(level == "debug" and "ignored the stored state" in t for level, t, _g in bn.LOG)


def test_components_need_the_api(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)
    monkeypatch.setattr(bn.BinaryView, "create_component", None)
    summary = adapter.ApplySummary()
    adapter.group_components(bv, analysis, summary)
    assert summary.components_created == 0
    assert any("no components" in t for _l, t, _g in bn.LOG)


def test_component_errors_are_counted(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)

    def refuse(self, func):
        raise RuntimeError("locked")

    monkeypatch.setattr(bn.Component, "add_function", refuse)
    summary = adapter.ApplySummary()
    adapter.group_components(bv, analysis, summary)
    assert summary.errors > 0 and summary.functions_grouped == 0


def test_remove_components():
    bv = nf.view("nim2.4.2-orc-c-linux64")
    adapter.apply_analysis(bv, _analyze(bv), adapter.ApplyOptions(strings=False, rtti=False))
    bv.create_component("Mine")
    assert adapter.remove_components(bv) == 1
    assert [c.name for c in bv.root_component.components] == ["Mine"]
    assert adapter.remove_components(bv) == 0

    class NoComponents:
        root_component = None

    assert adapter.remove_components(NoComponents()) == 0


def test_summary_rows():
    rows = adapter.ApplySummary(functions_renamed=3, strings_defined=2).rows(adapter.ApplyOptions(strings=False))
    labels = [label for label, _value in rows]
    assert ("Functions renamed", "3") in rows and "String literals defined" not in labels
    assert labels[-1].startswith("Errors")
    assert len(adapter.ApplySummary().rows()) == 12


# --------------------------------------------------------------------------- logging / UI


def test_log_message_and_report():
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    adapter.show_message("T", "text", warning=True)
    adapter.show_message("T", "bad", error=True)
    adapter.show_message("T", "ok")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.WarningIcon, bn.MessageBoxIcon.ErrorIcon,
                                           bn.MessageBoxIcon.InformationIcon]
    bv = bn.BinaryView(b"")
    adapter.show_report(bv, "title", "md", "text")
    adapter.show_report(None, "title2", "md2", "text2")
    assert bn.REPORTS == [(bv, "title", "md", "text"), (None, "title2", "md2", "text2")]
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True


def test_ui_probe_failure(monkeypatch):
    def broken():
        raise RuntimeError("no UI")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert adapter.ui_enabled() is False


# --------------------------------------------------------------------------- string recognizer


class _Function:
    def __init__(self, view):
        self.view = view


class _Instr:
    def __init__(self, view):
        self.function = _Function(view)


def test_string_table_and_recognizer():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    adapter.publish_strings(bv, analysis)
    table = adapter.table_for(bv)
    literal = analysis.strings.strings[0]
    ref = analysis.strings.refs[0]
    assert table.lookup(literal.address) is literal and table.lookup(literal.data_address) is literal
    assert table.lookup(ref.address).address == ref.payload and table.lookup(1) is None
    recognizer = adapter.register_string_recognizer()
    assert recognizer is not None and bn.StringRecognizer._registered_recognizers == [recognizer]
    instr = _Instr(bv)
    pointer = bn.Type("pointer", 8, "void*")
    assert recognizer.is_valid_for_type(None, pointer)
    assert not recognizer.is_valid_for_type(None, bn.Type("array", 8, "char[8]"))
    found = recognizer.recognize_constant_pointer(instr, pointer, literal.address)
    assert found.value == literal.value and found.custom_type.name == adapter.STRING_TYPE_NAME
    assert found.location.address == literal.data_address and found.location.length == literal.length
    assert found.location.location_type == bn.DerivedStringLocationType.DataBackedStringLocation
    assert recognizer.recognize_constant(instr, pointer, 12345) is None
    assert recognizer.recognize_constant_pointer(_Instr(nf.view("nim2.4.2-orc-c-linux64")), pointer,
                                                 literal.address) is None   # another view's table
    target = table.lookup(ref.address)
    pair = {0: target.length, 8: target.address}
    assert recognizer.recognize_struct_init(instr, None, pair).value == target.value
    assert recognizer.recognize_struct_init(instr, None, {0: target.length + 1, 8: target.address}) is None
    assert recognizer.recognize_struct_init(instr, None, {0: 1}) is None
    assert recognizer.recognize_struct_init(_Instr(bn.BinaryView(b"")), None, pair) is None
    adapter.forget_strings(bv)
    assert adapter.table_for(bv) is None


def test_recognizer_needs_the_api(monkeypatch):
    monkeypatch.delattr(bn, "StringRecognizer")
    assert adapter.register_string_recognizer() is None
    assert any("no string recognizer API" in t for _l, t, _g in bn.LOG)


def test_string_table_of_an_analysis_without_strings():
    empty = analyze(adapter.image_from_view(bn.BinaryView(b"\0" * 16)), [], RecoverOptions(strings=False))
    table = adapter.StringTable.from_analysis(empty)
    assert table.by_address == {} and table.by_ref == {} and table.ptrsize == 8


def test_view_key():
    bv = bn.BinaryView(b"")
    assert adapter.view_key(bv) == ("session", bv.file.session_id)

    class NoFile:
        pass

    thing = NoFile()
    assert adapter.view_key(thing) == ("object", id(thing))


def test_literal_struct_with_a_custom_image():
    blob = v2("hello") + v2("world")
    bv = bn.BinaryView(blob, start=0x4000, segments=[bn.Segment(0x4000, len(blob), bn.SegmentFlag.SegmentReadable)])
    analysis = analyze(adapter.image_from_view(bv), [])
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False))
    assert summary.strings_defined == 2
    assert bv.get_symbol_at(0x4000).name == "nimstr_hello"
    assert bv.get_symbol_at(0x4000 + len(v2("hello"))).name == "nimstr_world"


def test_cancel_inside_the_data_writer():
    bv = nf.view("nim2.2.10-orc-c-linux64")
    writer = adapter._DataWriter(bv, adapter.ApplySummary(), lambda: True, None)
    writer.calls = 2047
    with pytest.raises(AnalysisCancelled):
        writer.tick("x")
    seen = []
    writer = adapter._DataWriter(bv, adapter.ApplySummary(), None, seen.append)
    writer.calls = 2047
    writer.tick("Working")
    assert seen == ["Working (2048)"]
    assert writer.unique("a") == "a" and writer.unique("a") == "a_2"


@pytest.mark.parametrize("fixture, ptrsize", [("nim1.6.20-arc-c-linux64", 8), ("nim1.6.20-refc-c-linux32", 4)])
def test_of_check_caches_get_two_pointers_not_a_type_information_record(fixture, ptrsize):
    """Nim_OfCheck_CACHE<n> is "static TNimType* cache[2]": a record type would cover the caches after it."""
    bv = nf.view(fixture)
    analysis = _analyze(bv)
    caches = sorted(e.address for e in analysis.entries if e.symbol.name == "OfCheckCache")
    assert len(caches) >= 2 and caches[1] - caches[0] == 2 * ptrsize
    summary = adapter.apply_analysis(bv, analysis, adapter.ApplyOptions())
    assert summary.errors == 0
    for address in caches:
        var = bv.get_data_var_at(address)
        assert str(var.type) == "struct NimOfCheckCache" and var.type.width == 2 * ptrsize


def test_string_tables_are_bounded_and_forgotten():
    """No event says that a view was closed, so the recognizer keeps the tables of the last MAX_TABLES views."""
    analysis = analyze(MemoryImage([Region(0x1000, v2("hello"))]), [])
    views = [bn.BinaryView(b"") for _ in range(adapter.MAX_TABLES + 3)]
    adapter.publish_strings(views[0], analysis)
    adapter.publish_strings(views[1], analysis)
    adapter.publish_strings(views[0], analysis)            # analysed again: now the most recent
    for bv in views[2:adapter.MAX_TABLES + 1]:
        adapter.publish_strings(bv, analysis)
    assert adapter.table_for(views[1]) is None and adapter.table_for(views[0]) is not None
    assert isinstance(adapter._ALL_ADDRESSES, frozenset) and 0x1000 in adapter._ALL_ADDRESSES
    for bv in views:
        adapter.forget_strings(bv)
    assert adapter.table_for(views[0]) is None and 0x1000 not in adapter._ALL_ADDRESSES


def test_group_components_reads_each_parent_once(monkeypatch):
    bv = nf.view("nim2.4.2-orc-c-linux64")
    analysis = _analyze(bv)
    reads = []
    original = bn.Component.components

    def counting(self):
        reads.append(self.name)
        return original.fget(self)

    monkeypatch.setattr(bn.Component, "components", property(counting))
    summary = adapter.ApplySummary()
    adapter.group_components(bv, analysis, summary)
    paths = {m.component for m in analysis.modules} | {(adapter.COMPONENT_ROOT, adapter.RUNTIME_LABEL)}
    parents = {path[:i] for path in paths for i in range(1, len(path))}
    assert summary.components_created > len(parents) + 1
    # one read of the view root, then one per parent: creating a sibling no longer rescans the earlier ones
    assert len(reads) <= len(parents) + 1
    again = adapter.ApplySummary()
    adapter.group_components(bv, analysis, again)
    assert again.components_created == 0 and again.functions_grouped == 0


def test_type_info_layout_of_an_unversioned_nim_2_0_build():
    import dataclasses

    analysis = _analyze(nf.view("nim2.0.16-orc-c-linux64"))
    assert not analysis.chains and not analysis.type_infos
    # a distro or source install: the standard library path names no version, so only the range is known
    hints = dataclasses.replace(analysis.hints, nim_version=None, version_range="1.6.20 - 2.0")
    assert adapter.type_info_layout(dataclasses.replace(analysis, hints=hints)) == "2"
    hints = dataclasses.replace(analysis.hints, nim_version="1.6.20", version_range="1.6.20 - 2.0")
    assert adapter.type_info_layout(dataclasses.replace(analysis, hints=hints)) == "1.6"


def test_literal_labels_replace_underscore_prefixed_raw_names():
    # Mach-O and 32-bit Windows symbols carry a leading "_" in the raw name Symbol.name returns
    bv = nf.view("nim2.2.10-orc-c-linux64")
    analysis = _analyze(bv)
    first, second = analysis.strings.strings[0], analysis.strings.strings[1]
    bv.define_auto_symbol(bn.auto_symbol(bn.SymbolType.DataSymbol, first.address, "_TM__abc_3"))
    bv.define_auto_symbol(bn.auto_symbol(bn.SymbolType.DataSymbol, second.address, "_meaningful"))
    adapter.apply_analysis(bv, analysis, adapter.ApplyOptions(rename_functions=False, components=False, rtti=False))
    assert bv.get_symbol_at(first.address).full_name.startswith("nimstr_")
    assert bv.get_symbol_at(first.address).raw_name == "_TM__abc_3"
    assert bv.get_symbol_at(second.address).name == "_meaningful"
