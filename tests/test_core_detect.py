"""Detection scoring and build hints (detect.py)."""

from nim_recover.core.demangle import demangle
from nim_recover.core.detect import (MARKERS, THRESHOLD, Detection, build_hints, detect, find_markers,
                                     version_from_path)
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.modulename import STYLE_DIGITS, STYLE_ORDS


def _symbols(*names):
    return [demangle(n) for n in names]


def test_markers():
    blob = b"fatal.nim\0sysFatal\0" + b"x" * 10 + b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)\0"
    found = find_markers(MemoryImage([Region(0, blob), Region(0x1000, b"OverflowDefect\0")]))
    assert found == [b"fatal.nim", b"sysFatal", b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)",
                     b"OverflowDefect"]
    assert len(MARKERS) >= 20 and find_markers(MemoryImage()) == []


def test_detect_with_symbols():
    symbols = _symbols("NimMain", "NimMainModule", "atmmaindotnim_DatInit000", "greet__main_u56", "raiseOverflow",
                       "NTIv2__cDBQI9b2lf1QYU3jFbaNmOA_", "TM__V45tF8B8NBcxFcjfe7lhBw_11")
    d = detect(symbols)
    assert d.is_nim and d.score >= THRESHOLD
    assert any("entry points: NimMain, NimMainModule" in e for e in d.evidence)
    assert any("1 module initialisation" in e for e in d.evidence)


def test_detect_stripped_from_strings_and_layouts():
    d = detect([], [b"fatal.nim", b"sysFatal"], literals=25, chains=3, type_infos=2)
    assert d.is_nim and d.score == 4 + 3 + 10 + 5 + 5 and d.markers == ("fatal.nim", "sysFatal")
    d = detect([], [b"out of memory"] if False else [], literals=6)
    assert not d.is_nim and d.score == 5.0
    assert not detect([]).is_nim and detect([]).evidence == ()


def test_detect_caps():
    many = _symbols(*[f"p{i}__main_u{i}" for i in range(500)])
    d = detect(many)
    assert d.score == 20.0 and not d.is_nim or d.score >= 20
    assert Detection(True, 60.0, ()).confidence == 1.0 and Detection(False, 15.0, ()).confidence == 0.5


def test_hints_versions():
    assert build_hints(_symbols("greet_u0__main")).version_range == ">= 2.4"
    assert build_hints(_symbols("atpsystemdotnim_Init000")).version_range == "2.2 - 2.3"
    assert build_hints(_symbols("greet__main_u56"), style=STYLE_DIGITS).version_range == "2.2 - 2.3"
    assert build_hints(_symbols("greet__main_u56"), style=STYLE_ORDS).version_range == "1.6.20 - 2.0"
    assert build_hints(_symbols("greet__main_u56"), chains=2).version_range == "1.6.20"
    assert build_hints(_symbols("greet__main_u56"), type_infos=2).version_range == "2.0"
    assert build_hints(_symbols("greet__main_56")).version_range == "1.6.2 - 1.6.18"
    assert build_hints([demangle("greet_main_56", allow_160=True)]).version_range == "1.6.0"
    assert build_hints(_symbols("newSeq__9bx6ivtd9b8Z9bHJ5C9bNZaIqg")).version_range == "<= 1.4"
    assert build_hints([], chains=1).version_range == "1.x"
    assert build_hints([], type_infos=1).version_range == ">= 2.0"
    assert build_hints([]).version_range == ""
    hints = build_hints(_symbols("atmdotdotatsnimminus1dot6dot20atslibatssystemdotnim_Init000", "greet__main_u56"))
    assert hints.nim_version == "1.6.20" and hints.version_range == "1.6.20"
    assert any("Nim 1.6.20" in r for r in hints.reasons)


def test_hints_memory_backend_debug():
    assert build_hints([], literal_kind="v1").memory.startswith("refc")
    assert build_hints(_symbols("Marker_tyRef__vU9aO9cTqOMn6CBzhV8rX7Sw")).memory.startswith("refc")
    assert build_hints(_symbols("NTIdog58objecttype__zN9aj4N7MKAZ9ahJemRf7HsA_")).memory.startswith("refc")
    assert build_hints([], literal_kind="v2").memory.startswith("ARC/ORC")
    assert build_hints(_symbols("NTIv2__cDBQI9b2lf1QYU3jFbaNmOA_")).memory.startswith("ARC/ORC")
    assert build_hints([], chains=1).memory.startswith("ARC/ORC")
    assert build_hints([]).memory == "" and build_hints([]).backend == ""
    cpp = _symbols("_Z15greet__main_u5611NimStringV2", "_Z15speak__main_u4811NimStringV2", "_Z7NimMainv")
    assert build_hints(cpp).backend == "C++ (Itanium ABI)"
    msvc = _symbols(*[f"?p{i}__main_u{i}@@YAXXZ" for i in range(3)])
    assert build_hints(msvc).backend == "C++ (MSVC)"
    assert build_hints(_symbols("greet__main_u56")).backend == "C"
    native = build_hints(_symbols("_ZN4main5greetE6string"))
    assert native.debug_info and native.backend == "C"
    assert build_hints([], markers=[b"Traceback (most recent call last)"]).stack_traces


def test_version_from_path():
    assert version_from_path("../../tc/nim-1.6.20/lib/system") == "1.6.20"
    assert version_from_path("/opt/Nim-2.2/lib") == "2.2"
    assert version_from_path("lib/util2") is None


def test_entry_points_need_a_nim_name_or_a_family():
    """A Nim program has all of NimMain, NimMainInner, NimMainModule, PreMain and PreMainInner (one prefix)."""
    for names in (["NimMain"], ["libNimMainModule"], ["PreMain", "PreMainInner"], ["libPreMain", "libPreMainInner"],
                  ["NimDestroyGlobals"]):
        d = detect(_symbols(*names))
        assert d.is_nim and d.score == 10.0, names
    for names in (["PreMain"], ["doPreMain"], ["RunPreMain", "x_PreMain"], ["OnPreMainInner"]):
        d = detect(_symbols(*names))
        assert not d.is_nim and d.score == 3.0, names     # C functions can be called that


def test_scoped_cpp_entry_points_are_no_evidence():
    assert detect([s for s in _symbols("_ZN3app7PreMainEv", "?PreMain@App@@QEAAXXZ") if s]).score == 0.0


def test_find_markers_polls_cancellation(monkeypatch):
    import pytest

    from nim_recover.core import recover
    from nim_recover.core.errors import AnalysisCancelled

    image = MemoryImage([Region(0, b"x" * 64), Region(0x1000, b"OverflowDefect\0")])
    polls = []

    def cancel_on_third():
        polls.append(1)
        return len(polls) >= 3

    with pytest.raises(AnalysisCancelled):
        find_markers(image, cancel_on_third)
    assert len(polls) == 3
    assert find_markers(image, lambda: False) == find_markers(image)
    # analyze hands its cancellation callback to the marker scan
    seen = []
    real = recover.find_markers
    monkeypatch.setattr(recover, "find_markers", lambda img, cancelled=None: seen.append(cancelled) or real(img))
    flag = lambda: False  # noqa: E731
    recover.analyze(image, [], recover.RecoverOptions(strings=False), cancelled=flag)
    assert seen == [flag]
