"""Hostile and pathological inputs: bounded time and memory, and only the plugin's own errors.

Each case here was a defect: an Itanium symbol whose substitutions double the
demangled text every dozen characters (a few hundred characters asked for
gigabytes), and scans whose regular expressions backtracked through long
printable runs (an embedded text asset of a few megabytes took minutes).  The
linear rewrites are checked against the original expressions on random data.
The slow cases always run and check their results; their wall-clock bounds
(and the benchmark that a scan does not hold the interpreter) apply only with
``NIM_RECOVER_PERF=1``, since shared CI runners under coverage are several
times slower than a workstation.  Without it a case that loops forever is
stopped by the CI job's time limit instead.
"""

import ast
import os
import random
import re
import struct
import threading
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path

import pytest

import nimfixtures as nf
from nim_recover.core import image as image_module
from nim_recover.core import recover as recover_module
from nim_recover.core import rtti, strings
from nim_recover.core.cxxabi import MAX_OUTPUT, demangle_itanium, split_vendor_suffix
from nim_recover.core.demangle import demangle
from nim_recover.core.detect import find_markers
from nim_recover.core.errors import AnalysisCancelled, LimitError, ParseError
from nim_recover.core.image import MemoryImage, Region, find_bytes
from nim_recover.core.recover import RecoverOptions, SymbolInput, analyze
from nim_recover.core.report import MAX_REPORT_TYPES, export, markdown_report, plaintext_report
from nim_recover.core.rtti import TypeRef
from nim_recover.core.sources import find_source_paths, path_spans
from nim_recover.core.strings import (KIND_V1, KIND_V2, MAX_LITERAL, MAX_STRINGS, NimString, NimStringRef, StringScan,
                                      describe_value, is_text, scan_strings, strlit_flag)
from test_core_fuzz import random_string_images

#: Wall-clock bounds are checked only when this is set (``NIM_RECOVER_PERF=1``).
PERF = os.environ.get("NIM_RECOVER_PERF") == "1"

#: The expressions the linear scanners replaced: the oracle for the rewrites.
OLD_PATH = re.compile(rb"[\x20-\x7e\x80-\xff]{3,1024}?\.nim(?=[\x00(:])")
OLD_CSTRING = re.compile(rb"[\x21-\x7e\x80-\xff]{3,}\x00")
#: The clone-suffix expression of split_vendor_suffix, which backtracks exponentially ("f.a.1.a.1...!").
OLD_SUFFIX = re.compile(r"(\.[A-Za-z_][A-Za-z0-9_]*(?:\.\d+)*|\.\d+)+$")
#: The qualified type name expression, which backtracks quadratically when the text holds a "|".
OLD_QUALIFIED = re.compile(r"^(?P<package>[A-Za-z0-9_\x80-\U0010ffff.-]+?)\.(?P<module>[A-Za-z\x80-\U0010ffff]"
                           r"[A-Za-z0-9_\x80-\U0010ffff]*)\.(?P<name>[^|\x00]+)$")
PIECES = [b".nim", b".nim\x00", b".nim(", b".nim:", b"\x00", b"(", b":", b" ", b"/", b"a", b"ab", b"abc", b"\x1f",
          b"\x7f", "\u5b57".encode(), b"\xff", b"x" * 300, b"y" * 1100, b"..", b"lib/", b"|", b"@", b"\n", b"\t"]


def _seq_id(index):
    """The Itanium reference to substitution ``index`` (``S_``, ``S0_``, ``S1_``, ... in base 36)."""
    if index == 0:
        return "S_"
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    number, out = index - 1, ""
    while True:
        out = digits[number % 36] + out
        number //= 36
        if number == 0:
            return f"S{out}_"


def doubling_symbol(levels):
    """``f<a*, g<a*, a*>, g<g<a*, a*>, g<a*, a*>>, ...>``: every level names the previous one twice."""
    text, index = "_Z1fIP1a", 2                 # substitutions so far: "f", "a", "a*"
    for _ in range(levels):
        text += f"1gI{_seq_id(index)}{_seq_id(index)}E"   # adds "g" and "g<X, X>"
        index += 2
    return text + "E"


# --------------------------------------------------------------------------- Itanium output budget


def test_doubling_substitutions_are_demangled_while_small():
    name = demangle_itanium(doubling_symbol(2)).names[0]
    assert name == "f<a*, g<a*, a*>, g<g<a*, a*>, g<a*, a*>>>"


@pytest.mark.parametrize("levels", [14, 40, 300])
def test_doubling_substitutions_hit_the_budget(levels):
    symbol = doubling_symbol(levels)          # 2**levels characters without a budget
    with pytest.raises(LimitError):
        demangle_itanium(symbol)
    if len(symbol) <= 4096:
        assert demangle(symbol) is None


def test_the_budget_keeps_memory_small():
    tracemalloc.start()
    try:
        for levels in (16, 30, 60, 120):
            with pytest.raises(LimitError):
                demangle_itanium(doubling_symbol(levels))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024


@pytest.mark.parametrize("symbol", [
    "_Z1f" + "i" * 8000,                        # parameters
    "_Z1fI" + "i" * 8000 + "E",                 # template arguments
    "_ZN" + "1a" * 4000 + "E",                  # nested name components, each remembered as a substitution
    "_Z1fN" + "9abcdefghi" * 50 + "E" + "S_" * 3500,
])
def test_long_lists_hit_the_budget(symbol):
    with pytest.raises(LimitError):
        demangle_itanium(symbol)


def test_names_within_the_budget_are_untouched():
    symbol = "_Z1f" + "i" * (MAX_OUTPUT // 5 - 10)
    assert len(demangle_itanium(symbol).params) == MAX_OUTPUT // 5 - 10


def test_mutated_doubling_symbols_raise_only_parse_errors():
    rng = random.Random(31)
    for _ in range(500):
        chars = list(doubling_symbol(rng.randint(1, 60)))
        for _ in range(rng.randint(1, 4)):
            chars.insert(rng.randrange(len(chars) + 1), rng.choice("SIE_0123456789PKRN1aZ"))
        text = "".join(chars)
        try:
            demangle_itanium(text)
        except ParseError:
            pass
        demangle(text)


def _outcome_within(seconds, fn, *args):
    """``fn(*args)``: ``("ok", result)``, ``("raised", exc)`` or, with ``NIM_RECOVER_PERF=1``, ``("hung", None)``.

    With ``NIM_RECOVER_PERF=1`` the call runs in a daemon thread that gets ``seconds`` to finish, so a parser
    that loops forever fails its test instead of hanging the run.  By default it runs to completion with no
    clock limit (the CI job's own time limit stops a real hang): a fixed budget fails on slow shared runners.
    """
    outcome = ["hung", None]

    def run():
        try:
            outcome[:] = ["ok", fn(*args)]
        except Exception as exc:  # noqa: BLE001 - reported to the test
            outcome[:] = ["raised", exc]

    if not PERF:
        run()
        return tuple(outcome)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    return tuple(outcome)


def test_default_runs_apply_no_clock_limit(monkeypatch):
    """Without NIM_RECOVER_PERF a slow but correct call is never reported as hung (a zero budget would)."""
    monkeypatch.setitem(globals(), "PERF", False)
    assert _outcome_within(0, lambda: 42) == ("ok", 42)
    status, value = _outcome_within(0, demangle_itanium, "_ZN")
    assert status == "raised" and isinstance(value, ParseError)


_CLOCK_NAMES = frozenset({"elapsed", "started", "ticks"})
_CLOCK_CALLS = frozenset({"perf_counter", "monotonic", "process_time", "time", "perf_counter_ns", "monotonic_ns"})


def _reads_a_clock(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in _CLOCK_NAMES:
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in _CLOCK_CALLS and isinstance(sub.value, ast.Name) \
                and sub.value.id == "time":
            return True
    return False


def _mentions_perf(node):
    return any(isinstance(sub, ast.Name) and sub.id == "PERF" or
               isinstance(sub, ast.Constant) and sub.value == "NIM_RECOVER_PERF" for sub in ast.walk(node))


def test_wall_clock_comparisons_are_gated():
    """Every comparison of a clock reading in the tests runs only with NIM_RECOVER_PERF; by default no wall-clock bound applies."""
    ungated = []
    for path in sorted(Path(__file__).resolve().parent.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare) or not _reads_a_clock(node):
                continue
            gated = False
            current = node
            while current in parents and not gated:
                current = parents[current]
                if isinstance(current, ast.If) and _mentions_perf(current.test):
                    gated = True
                elif isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    gated = any(_mentions_perf(d) for d in current.decorator_list)
            if not gated:
                ungated.append(f"{path.name}:{node.lineno}")
    assert ungated == []


@pytest.mark.parametrize("symbol", ["_ZN", "_ZNK", "_ZNr", "_ZNV", "_ZNVK", "_ZNR", "_ZNO", "_ZNKR", "_ZL", "_Z1fP",
                                    "_Z1fK", "_Z1fNK", "_ZN1aC"])
def test_symbols_that_end_inside_a_rule_terminate(symbol):
    """``peek()`` is "" at the end and ``"" in "rVK"`` is true: "_ZN" used to loop forever (a hung analysis)."""
    status, value = _outcome_within(10, demangle_itanium, symbol)
    assert status == "raised" and isinstance(value, ParseError), (status, value)
    assert _outcome_within(10, demangle, symbol) == ("ok", None)


def test_grammar_shaped_symbols_terminate_with_parse_errors_only():
    """Token soup from the Itanium grammar reaches the rules' edge cases that random text almost never does."""
    tokens = ["N", "E", "I", "S_", "S0_", "S1_", "SZ_", "St", "Sa", "P", "K", "R", "O", "V", "r", "F", "Y", "A",
              "A5_", "A_", "L", "Z", "T_", "D", "Dn", "u", "C1", "D2", "C", "v", "i", "z", "1a", "3foo",
              "15greet__main_u56", "6string", "9", "E.cold", "Lb1E", "_", "2"]
    rng = random.Random(42)

    def run():
        for _ in range(20000):
            symbol = rng.choice(["_Z", "_ZN", "_ZL"]) + "".join(rng.choice(tokens) for _ in range(rng.randint(0, 24)))
            try:
                demangle_itanium(symbol)
            except ParseError:
                pass
            demangle(symbol)

    status, value = _outcome_within(60, run)
    assert status == "ok", (status, value)


@pytest.mark.parametrize("symbol", ["_Z²a", "_Z1fS²_", "_Z1fA²_i", "_Z1fS١_", "_ZN³aE"])
def test_non_ascii_digits_in_itanium_symbols(symbol):
    """str.isdigit accepts "²", which int() rejects: one such symbol made the whole analysis raise ValueError."""
    with pytest.raises(ParseError):
        demangle_itanium(symbol)
    assert demangle(symbol) is None
    assert analyze(MemoryImage(), [SymbolInput(0x1000, symbol)]).entries == ()


# --------------------------------------------------------------------------- non-ASCII text in every parser

#: Characters that str.isdigit/isupper/isalnum accept but int() or the ASCII grammars do not (a symbol "_Z²a"
#: made demangle, and with it the whole analysis, raise ValueError).
UNICODE = "²³¹٠١٢٣٤٥٦٧٨٩۵߃०१२३৩੩௧౩໓၃႓៣᠓᥇᧑᪃᭓᮳᱃꘠꣑꤁\ua9e1꩑꯰０１２①⑴⒈ÄÖÜßÆØÅĀŊǅᾈΣ\u0416\u5b57é😀\u200b\u00a0"
ASCII = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@?$.|:-/"
PREFIXES = ["", "_Z", "_ZN", "_ZL", "__Z", "?", "TM__", "NTI", "NTIv2__", "Marker_ty", "at", "atm", "stdlib_",
            "Nim_OfCheck_CACHE", "tyObject_", "|", "unknown.", "nim-"]


def _unicode_text(rng):
    body = "".join(rng.choice(UNICODE if rng.random() < 0.3 else ASCII) for _ in range(rng.randint(0, 24)))
    return rng.choice(PREFIXES) + body + rng.choice(["", "_", "E", "_u1", "__main_u1", "Init000", "@@YAXXZ", "|"])


def test_non_ascii_text_raises_only_parse_errors():
    from nim_recover.core.cxxabi import demangle_msvc
    from nim_recover.core.demangle import decode_type_to_c, nim_type_display
    from nim_recover.core.mangle import unmangle
    from nim_recover.core.modulename import (decode_init_path, decode_unique, decode_unique_digits,
                                             decode_unique_ords, simplify)
    from nim_recover.core.rtti import parse_type_chain, parse_type_name
    rng = random.Random(41)
    parsers = [demangle_itanium, demangle_msvc, unmangle, decode_unique, decode_unique_digits, decode_unique_ords,
               decode_init_path, simplify, parse_type_name, parse_type_chain]
    for _ in range(4000):
        text = _unicode_text(rng)
        assert demangle(text) is None or demangle(text).raw == text
        decode_type_to_c(text)
        nim_type_display(text)
        for parser in parsers:
            try:
                parser(text)
            except ParseError:
                pass
    symbols = [SymbolInput(index, _unicode_text(rng)) for index in range(500)]
    analyze(MemoryImage([Region(0x1000, "".join(_unicode_text(rng) for _ in range(200)).encode())]), symbols)


# --------------------------------------------------------------------------- linear scans


def _random_blobs(seed, count):
    rng = random.Random(seed)
    for _ in range(count):
        yield b"".join(rng.choice(PIECES) for _ in range(rng.randint(0, 40)))


@pytest.mark.parametrize("blob", [
    b"", b".nim\0", b"ab.nim\0", b"abc.nim\0", b"abc.nim", b"abc.nim.nim(1)", b"x" * 2000 + b".nim(",
    b"abc.nim(1) def.nim:2\0", b"\x00abc.nim\x00\x1fabcd.nim:\x7fa.nim(", "ünï.nim\0".encode(),
])
def test_path_spans_examples_match_the_original_expression(blob):
    assert list(path_spans(blob)) == [m.span() for m in OLD_PATH.finditer(blob)]


@pytest.mark.parametrize("window", [None, 1, 2, 3, 7])
def test_path_spans_match_the_original_expression(window, monkeypatch):
    """Also with tiny search windows, so that ".nim" and the paths cross and span several of them."""
    if window is not None:
        monkeypatch.setattr(image_module, "FIND_WINDOW", window)
    for blob in _random_blobs(21, 1000):
        assert list(path_spans(blob)) == [m.span() for m in OLD_PATH.finditer(blob)], blob


@pytest.mark.parametrize("window", [None, 1, 2, 3, 7])
def test_type_name_strings_match_the_original_expression(window, monkeypatch):
    """Also with tiny scan windows, so that the printable runs cross and span several of them."""
    if window is not None:
        monkeypatch.setattr(rtti, "_SCAN_WINDOW", window)
    for blob in _random_blobs(22, 1500):
        expected = []
        for match in OLD_CSTRING.finditer(blob):
            raw = match.group()[:-1]
            if len(raw) <= rtti.MAX_TYPE_NAME:
                try:
                    expected.append((0x4000 + match.start(), raw.decode("utf-8")))
                except UnicodeDecodeError:
                    pass
        assert list(rtti._cstrings(MemoryImage([Region(0x4000, blob)]), None)) == expected, blob


def _describe_bytewise(value, limit=0):
    """The byte-by-byte describe_value that the codec-based one replaced: the oracle for it."""
    simple = {0x5C: "\\\\", 0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t"}
    value = value[:limit] if limit and len(value) > limit else value
    out, i = [], 0
    while i < len(value):
        byte = value[i]
        if byte < 0x80:
            out.append(simple.get(byte) or (f"\\x{byte:02x}" if byte < 0x20 or byte == 0x7F else chr(byte)))
            i += 1
            continue
        for width in (2, 3, 4):
            try:
                out.append(value[i:i + width].decode("utf-8"))
            except UnicodeDecodeError:
                continue
            i += width
            break
        else:
            out.append(f"\\x{byte:02x}")
            i += 1
    return "".join(out)


@pytest.mark.parametrize("window", [None, 5])
def test_describe_value_matches_the_bytewise_reading(window, monkeypatch):
    """Also with a window of 5, so that the window cuts land inside multi-byte sequences."""
    if window is not None:
        monkeypatch.setattr(strings, "_DESCRIBE_WINDOW", window)
    rng = random.Random(23)
    pieces = [bytes([b]) for b in range(256)] + [
        "\u5b57é😀".encode(), "é".encode()[:1], "😀".encode()[:3], b"\xed\xa0\x80", b"\xc0\x80", b"\xf4\x90\x80\x80",
        b"\xe0\x80\x80", b"\xf0\x80\x80\x80", b"\\x41", b"\\\\"]
    for _ in range(20000):
        value = b"".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
        limit = rng.choice([0, 0, 3, 7])
        assert describe_value(value, limit) == _describe_bytewise(value, limit), value


def test_describe_value_of_a_large_binary_literal():
    value = random.Random(24).randbytes(1 << 18)
    started = time.perf_counter()
    text = describe_value(value)
    elapsed = time.perf_counter() - started
    assert text == _describe_bytewise(value)
    if PERF:
        assert elapsed < 30


def test_long_printable_runs_are_scanned_in_linear_time():
    """512 KiB of text without a NUL took minutes with the old type-name expression (it was quadratic)."""
    run = b"A" * (512 * 1024)
    blob = run + b"\0|unknown.main.Dog:ObjectType|RootObj|\0" + run + b"\0/x/main.nim\0" + run
    image = MemoryImage([Region(0x10000, blob)])
    started = time.perf_counter()
    chains = rtti.find_type_chains(image)
    paths = find_source_paths(image)
    analysis = analyze(image, [SymbolInput(0x1000, "NimMain")])
    elapsed = time.perf_counter() - started
    assert [c.text for c in chains] == ["|unknown.main.Dog:ObjectType|RootObj|"]
    assert [p.path for p in paths] == ["/x/main.nim"] and len(analysis.sources) == 1
    if PERF:
        assert elapsed < 30   # catches only an algorithmic regression: the scans take milliseconds


def test_find_bytes_matches_bytes_find():
    rng = random.Random(26)
    alphabet = b"ab.nim\x00\x40"
    for _ in range(5000):
        blob = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        if blob and rng.random() < 0.5:
            at = rng.randrange(len(blob))
            needle = blob[at:at + rng.randint(1, 5)]                 # one that occurs
        else:
            needle = rng.choice([b"", b"a", b"ab", b".nim", b"\x00\x00\x00\x40", b"\x40", b"aaa", b"zz"])
        start = rng.randint(-3, len(blob) + 2)
        window = rng.choice((1, 2, 5))
        assert find_bytes(blob, needle, start, window) == blob.find(needle, start), (blob, needle, start, window)
    assert find_bytes(b"x" * 3000, b"xy") == -1 and find_bytes(b"x" * 3000 + b"y", b"xy") == 2999
    with pytest.raises(ValueError):
        find_bytes(b"abc", b"b", 0, 0)


@pytest.mark.skipif(not PERF, reason="wall-clock benchmark: set NIM_RECOVER_PERF=1 to run it")
def test_whole_region_scans_do_not_hold_the_interpreter():
    """A ticker thread must keep running while a 64 MiB zero-filled region is scanned."""
    image = MemoryImage([Region(0x100000, bytes(64 << 20))])
    ticks = [time.perf_counter()]
    done = threading.Event()

    def ticker():
        while not done.is_set():
            ticks.append(time.perf_counter())
            time.sleep(0.005)

    thread = threading.Thread(target=ticker, daemon=True)
    thread.start()
    try:
        assert rtti.find_type_chains(image) == [] and find_markers(image) == []
    finally:
        done.set()
        thread.join()
    ticks.append(time.perf_counter())
    assert max(b - a for a, b in zip(ticks, ticks[1:])) < 0.25


# --------------------------------------------------------------------------- clone suffixes


def _old_split_vendor_suffix(symbol):
    match = OLD_SUFFIX.search(symbol)
    if match is None or match.start() == 0:
        return symbol, ""
    return symbol[:match.start()], symbol[match.start():]


@pytest.mark.parametrize("symbol", [
    "f" + ".a.1" * 1000 + "!", "f" + ".a.1" * 1000, "_Z1f" + ".a.1" * 1000 + "!", "f" + ".1" * 2000 + "!",
    "f" + ".a" * 2000 + "!",
])
def test_long_clone_suffixes_are_split_in_linear_time(symbol):
    """Each ".a.1" doubled the work of the old expression: 40 of them (162 characters) ran for days."""
    assert _outcome_within(10, split_vendor_suffix, symbol)[0] == "ok"
    assert _outcome_within(10, demangle, symbol)[0] == "ok"
    assert _outcome_within(30, analyze, MemoryImage(), [SymbolInput(0x1000, symbol)])[0] == "ok"


def test_clone_suffix_split_matches_the_original_expression():
    rng = random.Random(25)
    alphabet = ".a1_!Z١é"
    for _ in range(20000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
        assert split_vendor_suffix(text) == _old_split_vendor_suffix(text), text


# --------------------------------------------------------------------------- describe_value


@pytest.mark.parametrize("byte", [b"\xff", b"\x00"])
def test_describe_value_is_linear(byte):
    """Translating with multi-character escapes is superlinear: 1 MiB took 0.8 s, tens of MiB took hours."""
    value = byte * (8 << 20)
    status, text = _outcome_within(30, describe_value, value)
    assert status == "ok", status
    expected = _describe_bytewise(value[:1 << 16])
    assert text[:len(expected)] == expected and len(text) == 4 * len(value)


# --------------------------------------------------------------------------- string literal scan


@dataclass(frozen=True)
class _OldCandidate:
    word: int
    length: int
    v1: bool


def _old_words(image, region):
    p = image.ptrsize
    head = (-region.start) % p
    usable = (len(region.data) - head) // p * p
    if usable <= 0:
        return ()
    code = (">" if image.big_endian else "<") + str(usable // p) + ("Q" if p == 8 else "I")
    return struct.unpack(code, region.data[head:head + usable])


def _old_candidates(image, region, max_length):
    p = image.ptrsize
    if p == 8:
        marker, offset = (b"\x40\x00\x00\x00", 0) if image.big_endian else (b"\x00\x00\x00\x40", 4)
    else:
        marker, offset = (b"\x40", 0) if image.big_endian else (b"\x40", 3)
    flag = strlit_flag(p)
    data = region.data
    order = "big" if image.big_endian else "little"
    found = []
    pos = data.find(marker, offset)
    while pos >= 0:
        start = pos - offset
        if start >= 0 and (region.start + start) % p == 0 and start + p <= len(data):
            value = int.from_bytes(data[start:start + p], order)
            length = value & ~flag
            if value & flag and length <= max_length:
                nul = start + p + length
                if nul < len(data) and data[nul] == 0:
                    v1 = start >= p and int.from_bytes(data[start - p:start], order) == length
                    found.append(_OldCandidate(region.start + start, length, v1))
        pos = data.find(marker, pos + 1)
    return found


def _old_is_text_literal(item):
    return item.length >= 3 and is_text(item.value)


def _old_scan_strings(image, kind=None, max_length=MAX_LITERAL, max_strings=MAX_STRINGS, min_length=1):
    """scan_strings as it was when it read every candidate before resolving overlaps: the oracle for the rewrite."""
    candidates = []
    for region in image.regions:
        candidates.extend(_old_candidates(image, region, max_length))
    v1_count = sum(1 for c in candidates if c.v1 and c.length > 0)
    nonempty = sum(1 for c in candidates if c.length > 0)
    if kind is None:
        if not nonempty:
            kind = ""
        else:
            kind = KIND_V1 if v1_count >= 3 and v1_count >= 0.5 * nonempty else KIND_V2
    p = image.ptrsize
    items = []
    for candidate in candidates:
        if kind == KIND_V1:
            if not candidate.v1:
                continue
            address = candidate.word - p
        else:
            address = candidate.word
        value = image.try_read(candidate.word + p, candidate.length)
        if value is None:
            continue
        items.append(NimString(kind or KIND_V2, address, candidate.length, value, p))
    kept = []
    for item in sorted(items, key=lambda s: s.address):
        if kept and item.address < kept[-1].end:
            if _old_is_text_literal(kept[-1]) or not _old_is_text_literal(item):
                continue
            kept.pop()
        kept.append(item)
    refs = {}
    if kind == KIND_V2:
        payloads = {s.address: s for s in kept}
        for region in image.regions:
            words = _old_words(image, region)
            base = region.start + (-region.start) % p
            for index, value in enumerate(words):
                if value in payloads and index > 0 and words[index - 1] == payloads[value].length:
                    refs.setdefault(value, []).append(base + (index - 1) * p)
    result, all_refs, truncated = [], [], False
    for item in kept:
        found = tuple(sorted(refs.get(item.address, ())))
        if item.length < min_length and not found:
            continue
        if len(result) >= max_strings:
            truncated = True
            break
        if found:
            item = NimString(item.kind, item.address, item.length, item.value, item.ptrsize, found)
            all_refs.extend(NimStringRef(ref, item.length, item.address) for ref in found)
        result.append(item)
    return StringScan(kind, tuple(result), tuple(sorted(all_refs, key=lambda r: r.address)), nonempty, v1_count,
                      truncated)


def test_string_scan_matches_the_original_on_random_images():
    for image, kind, min_length in random_string_images():
        assert scan_strings(image, kind=kind, min_length=min_length) == \
            _old_scan_strings(image, kind=kind, min_length=min_length)


@pytest.mark.parametrize("name", nf.names())
def test_string_scan_matches_the_original_on_the_fixtures(name):
    image = nf.image(name)
    assert scan_strings(image) == _old_scan_strings(image)


def _claiming_headers(size=1 << 20, step=16):
    """A zero-filled region with a 64-bit literal header every ``step`` bytes, each claiming up to its end."""
    blob = bytearray(size)
    for offset in range(0, size - 16, step):
        length = size - 1 - (offset + 8)              # the NUL is the region's last byte
        blob[offset:offset + 8] = (length | strlit_flag(8)).to_bytes(8, "little")
    return bytes(blob)


def test_headers_that_claim_a_whole_region_take_bounded_time_and_memory():
    """Every candidate's characters were read before the overlaps were resolved: 64 KiB took 130 MiB, 1 MiB
    would have needed about 32 GiB."""
    image = MemoryImage([Region(0x100000, _claiming_headers())])
    tracemalloc.start()
    try:
        status, value = _outcome_within(30, scan_strings, image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert status != "hung"
    assert status == "ok" or isinstance(value, (LimitError, ParseError)), value
    assert peak < 64 * 1024 * 1024


def test_a_region_of_empty_literal_headers_is_capped():
    """Every word 0x4000000000000000 (an empty literal header, or the double 2.0) is a candidate."""
    image = MemoryImage([Region(0x100000, (1 << 62).to_bytes(8, "little") * (1 << 17))])
    tracemalloc.start()
    try:
        scan = scan_strings(image, max_strings=10)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert scan.truncated and scan.strings == ()
    assert peak < 32 * 1024 * 1024


# --------------------------------------------------------------------------- type names


def _old_parse_type_name(text):
    if not text or len(text) > rtti.MAX_TYPE_NAME or not rtti._PRINTABLE.match(text):
        raise ParseError("not a type name")
    match = OLD_QUALIFIED.match(text)
    if match is not None:
        return TypeRef(match.group("name"), match.group("module"), match.group("package"))
    if rtti._HASH.match(text) and any(c.isdigit() for c in text) and any(c.isupper() for c in text):
        return TypeRef(text, hashed=True)
    if rtti._TYPE.match(text):
        return TypeRef(text)
    raise ParseError("not a type name")


def _parse_outcome(parser, text):
    try:
        return parser(text)
    except ParseError:
        return "ParseError"


def test_type_name_parsing_matches_the_original_expression():
    rng = random.Random(27)
    alphabet = "a.|-1_:Zé"
    for _ in range(20000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16)))
        assert _parse_outcome(rtti.parse_type_name, text) == _parse_outcome(_old_parse_type_name, text), text


def test_type_names_with_a_bar_parse_in_linear_time():
    """With a "|" the qualified-name expression backtracked quadratically: 38 ms for one 4 KiB name."""
    text = ("a." * 2047)[:-1] + "|"

    def run():
        for _ in range(1000):
            try:
                rtti.parse_type_name(text)
            except ParseError:
                continue
            raise AssertionError("a name with a bar was parsed")

    status, value = _outcome_within(10, run)
    assert status == "ok", (status, value)


def test_type_info_scan_of_pointers_into_long_names():
    """262,144 pointers to distinct offsets of 4 KiB "a.a...|" names (tens of minutes before the fix)."""
    names = ((("a." * 2047)[:-1] + "|").encode() + b"\0") * 64
    base = 0x100000
    count = 1 << 18
    pointers = struct.pack("<%dQ" % count, *range(base, base + count))
    image = MemoryImage([Region(base, names), Region(0x800000, pointers)])
    status, value = _outcome_within(60, rtti.find_type_infos, image)
    assert status == "ok" and value == [], (status, value)


def test_type_info_scan_polls_cancel_every_4096_words(monkeypatch):
    calls = {"names": 0}
    real = rtti._name_at

    def counting(image, address, cache):
        calls["names"] += 1
        return real(image, address, cache)

    monkeypatch.setattr(rtti, "_name_at", counting)
    base = 0x100000
    pointers = struct.pack("<%dQ" % (1 << 16), *([base] * (1 << 16)))
    image = MemoryImage([Region(base, bytes(64)), Region(0x800000, pointers)])
    with pytest.raises(AnalysisCancelled):
        rtti.find_type_infos(image, cancelled=lambda: calls["names"] > 0)
    assert 0 < calls["names"] <= 4096


def test_type_info_name_cache_is_bounded():
    """One memo entry per distinct pointer target grew without bound (1M pointers: tens of MiB)."""
    base = 0x1000000
    count = 1 << 20
    image = MemoryImage([Region(base, bytes(count)),
                         Region(0x10000000, struct.pack("<%dQ" % count, *range(base, base + count)))])
    tracemalloc.start()
    try:
        found = rtti.find_type_infos(image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert found == [] and peak < 32 * 1024 * 1024


def _minimal_chains(count):
    """``count`` copies of the shortest type chain the scan accepts, ``|a.b.c|`` (8 bytes with its NUL)."""
    return b"|a.b.c|\0" * count


def test_type_chain_count_is_bounded():
    """Every 8 bytes of a crafted section were one chain of a few hundred bytes of objects, kept for the session
    (8 MiB of ``|a.b.c|`` strings held 378 MB)."""
    base = 0x10000000
    image = MemoryImage([Region(base, _minimal_chains(rtti.MAX_TYPE_CHAINS + 4096))])
    tracemalloc.start()
    try:
        found = rtti.find_type_chains(image)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(found) == rtti.MAX_TYPE_CHAINS
    assert found[0].address == base and found[-1].address == base + 8 * (rtti.MAX_TYPE_CHAINS - 1)
    assert peak < 128 * 1024 * 1024


def test_type_chain_memory_follows_the_limit_not_the_section():
    """With a small limit an 8 MiB section of chains (a million of them) costs next to nothing."""
    image = MemoryImage([Region(0x10000000, _minimal_chains(1 << 20))])
    tracemalloc.start()
    try:
        found = rtti.find_type_chains(image, max_chains=1000)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(found) == 1000 and peak < 4 * 1024 * 1024


def test_type_chain_limit_counts_the_chains_of_every_region():
    image = MemoryImage([Region(0x1000, _minimal_chains(6)), Region(0x2000, _minimal_chains(6))])
    found = rtti.find_type_chains(image, max_chains=10)
    assert [n.address for n in found] == [0x1000 + 8 * i for i in range(6)] + [0x2000 + 8 * i for i in range(4)]
    assert len(rtti.find_type_chains(image)) == 12
    assert rtti.find_type_chains(image, max_chains=12) == rtti.find_type_chains(image)


def test_analysis_reports_that_the_type_chains_were_cut():
    image = MemoryImage([Region(0x10000000, _minimal_chains(rtti.MAX_TYPE_CHAINS + 4096))])
    analysis = analyze(image)
    assert len(analysis.chains) == rtti.MAX_TYPE_CHAINS
    assert (f"at least {rtti.MAX_TYPE_CHAINS} type chains (cap reached); only the first {rtti.MAX_TYPE_CHAINS} "
            "type chains are reported") in analysis.warnings
    md = markdown_report(analysis, "t")
    rows = [line for line in md.splitlines() if line.startswith("| 0x") and line.endswith("| b.c | b.c |")]
    assert len(rows) == MAX_REPORT_TYPES
    assert f"{rtti.MAX_TYPE_CHAINS - MAX_REPORT_TYPES} more type names are in the export." in md
    text = plaintext_report(analysis, "t")
    assert sum(line.endswith("  b.c") for line in text.splitlines()) == MAX_REPORT_TYPES
    assert len(export(analysis)["type_chains"]) == rtti.MAX_TYPE_CHAINS


def test_analysis_reports_that_the_type_information_records_were_cut(monkeypatch):
    """find_type_infos stopped at its limit without a word in the analysis."""
    layout = rtti.type_info_layout(8)
    record = bytearray(layout["end"])
    record[layout["size"]:layout["size"] + 8] = (64).to_bytes(8, "little")
    record[layout["align"]:layout["align"] + 2] = (8).to_bytes(2, "little")
    record[layout["name"]:layout["name"] + 8] = (0x900).to_bytes(8, "little")
    image = MemoryImage([Region(0x100, bytes(record) * 3), Region(0x900, b"RootObj\0")])
    whole = analyze(image, options=RecoverOptions(strings=False))
    assert len(whole.type_infos) == 3 and not [w for w in whole.warnings if "type information" in w]
    monkeypatch.setattr(recover_module, "MAX_TYPE_INFOS", 2)
    cut = analyze(image, options=RecoverOptions(strings=False))
    assert [info.address for info in cut.type_infos] == [0x100, 0x100 + layout["end"]]
    assert ("at least 2 type information records (cap reached); only the first 2 type information records "
            "are reported") in cut.warnings


def test_type_chain_and_info_caps_warn_only_when_records_were_left_out(monkeypatch):
    """A binary with exactly the cap's number of chains or records got a false 'only the first N' warning."""
    chains = MemoryImage([Region(0x1000, _minimal_chains(3))])
    monkeypatch.setattr(recover_module, "MAX_TYPE_CHAINS", 3)
    exact = analyze(chains, options=RecoverOptions(strings=False))
    assert len(exact.chains) == 3 and not exact.chains_truncated
    assert not [w for w in exact.warnings if "type chains" in w]
    md = markdown_report(exact, "t")
    assert "| Type names | 3 type chains, 0 named type information records" in md
    assert export(exact)["type_chains_truncated"] is False
    monkeypatch.setattr(recover_module, "MAX_TYPE_CHAINS", 2)
    cut = analyze(chains, options=RecoverOptions(strings=False))
    assert [n.address for n in cut.chains] == [0x1000, 0x1008] and cut.chains_truncated
    assert "| Type names | at least 2 type chains, 0 named type information records" in markdown_report(cut, "t")
    assert "at least 2 type chains" in plaintext_report(cut, "t")
    assert export(cut)["type_chains_truncated"] is True and len(export(cut)["type_chains"]) == 2

    layout = rtti.type_info_layout(8)
    record = bytearray(layout["end"])
    record[layout["size"]:layout["size"] + 8] = (64).to_bytes(8, "little")
    record[layout["align"]:layout["align"] + 2] = (8).to_bytes(2, "little")
    record[layout["name"]:layout["name"] + 8] = (0x900).to_bytes(8, "little")
    infos = MemoryImage([Region(0x100, bytes(record) * 3), Region(0x900, b"RootObj\0")])
    monkeypatch.setattr(recover_module, "MAX_TYPE_INFOS", 3)
    exact = analyze(infos, options=RecoverOptions(strings=False))
    assert len(exact.type_infos) == 3 and not exact.type_infos_truncated
    assert not [w for w in exact.warnings if "type information" in w]
    assert export(exact)["type_infos_truncated"] is False
    monkeypatch.setattr(recover_module, "MAX_TYPE_INFOS", 2)
    cut = analyze(infos, options=RecoverOptions(strings=False))
    assert cut.type_infos_truncated and "at least 2 named type information records" in markdown_report(cut, "t")
    assert export(cut)["type_infos_truncated"] is True and len(export(cut)["type_infos"]) == 2


def test_capped_string_counts_say_at_least():
    """A string scan cut by max_strings printed its count as exact."""
    from test_core_strings import v2
    blob = b"".join(v2(f"text {i}") for i in range(6))
    image = MemoryImage([Region(0x1000, blob)])
    cut = analyze(image, (), RecoverOptions(max_strings=2))
    assert cut.strings.truncated and len(cut.strings.strings) == 2
    assert "at least 2 string literals (cap reached); only the first 2 string literals are reported" in cut.warnings
    assert "| String literals | at least 2 (NimStringV2)" in markdown_report(cut, "t")
    whole = analyze(image, (), RecoverOptions(max_strings=6))
    assert not whole.strings.truncated and "| String literals | 6 (NimStringV2)" in markdown_report(whole, "t")


def test_capped_string_literal_headings_say_at_least():
    """The summary row said "at least N" but the String literals heading printed the exact-looking N."""
    from test_core_strings import v2
    blob = b"".join(v2(f"text {i}") for i in range(6))
    image = MemoryImage([Region(0x1000, blob)])
    cut = analyze(image, (), RecoverOptions(max_strings=2))
    assert "## String literals (at least 2)" in markdown_report(cut, "t")
    assert "\nString literals (at least 2):\n" in plaintext_report(cut, "t")
    whole = analyze(image, (), RecoverOptions(max_strings=6))
    assert "## String literals (6)" in markdown_report(whole, "t")
    assert "\nString literals (6):\n" in plaintext_report(whole, "t")
    assert "at least" not in markdown_report(whole, "t") and "at least" not in plaintext_report(whole, "t")


def test_metadata_summary_flags_counts_a_cap_cut(monkeypatch):
    """The stored summary gave capped counts that looked exact."""
    from nim_recover.core.report import metadata_summary, read_state
    from test_core_strings import v2
    strings = MemoryImage([Region(0x1000, b"".join(v2(f"text {i}") for i in range(6)))])
    cut = metadata_summary(analyze(strings, (), RecoverOptions(max_strings=2)))
    assert cut["strings"] == 2 and cut["strings_truncated"] is True
    whole = metadata_summary(analyze(strings, (), RecoverOptions(max_strings=6)))
    assert whole["strings"] == 6 and whole["strings_truncated"] is False
    assert metadata_summary(analyze(strings, (), RecoverOptions(strings=False)))["strings_truncated"] is False
    assert read_state(cut) == cut and read_state(whole) == whole

    chains = MemoryImage([Region(0x1000, _minimal_chains(3))])
    monkeypatch.setattr(recover_module, "MAX_TYPE_CHAINS", 3)
    exact = metadata_summary(analyze(chains, options=RecoverOptions(strings=False)))
    assert exact["type_chains"] == 3 and exact["type_chains_truncated"] is False
    monkeypatch.setattr(recover_module, "MAX_TYPE_CHAINS", 2)
    capped = metadata_summary(analyze(chains, options=RecoverOptions(strings=False)))
    assert capped["type_chains"] == 2 and capped["type_chains_truncated"] is True

    layout = rtti.type_info_layout(8)
    record = bytearray(layout["end"])
    record[layout["size"]:layout["size"] + 8] = (64).to_bytes(8, "little")
    record[layout["align"]:layout["align"] + 2] = (8).to_bytes(2, "little")
    record[layout["name"]:layout["name"] + 8] = (0x900).to_bytes(8, "little")
    infos = MemoryImage([Region(0x100, bytes(record) * 3), Region(0x900, b"RootObj\0")])
    monkeypatch.setattr(recover_module, "MAX_TYPE_INFOS", 3)
    exact = metadata_summary(analyze(infos, options=RecoverOptions(strings=False)))
    assert exact["type_infos"] == 3 and exact["type_infos_truncated"] is False
    monkeypatch.setattr(recover_module, "MAX_TYPE_INFOS", 2)
    capped = metadata_summary(analyze(infos, options=RecoverOptions(strings=False)))
    assert capped["type_infos"] == 2 and capped["type_infos_truncated"] is True
    for value in capped.values():
        assert isinstance(value, (str, int, float, bool, list))
