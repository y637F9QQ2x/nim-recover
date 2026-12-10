"""Hostile and pathological inputs: bounded time and memory, and only the plugin's own errors.

Each case here was a defect: an Itanium symbol whose substitutions double the
demangled text every dozen characters (a few hundred characters asked for
gigabytes), and scans whose regular expressions backtracked through long
printable runs (an embedded text asset of a few megabytes took minutes).  The
linear rewrites are checked against the original expressions on random data;
the slow cases run with a bound wide enough to catch only an algorithmic
regression.
"""

import random
import re
import threading
import time
import tracemalloc

import pytest

from nim_recover.core import rtti
from nim_recover.core.cxxabi import MAX_OUTPUT, demangle_itanium
from nim_recover.core.demangle import demangle
from nim_recover.core.errors import LimitError, ParseError
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.recover import SymbolInput, analyze
from nim_recover.core.sources import find_source_paths, path_spans
from nim_recover.core.strings import describe_value

#: The expressions the linear scanners replaced: the oracle for the rewrites.
OLD_PATH = re.compile(rb"[\x20-\x7e\x80-\xff]{3,1024}?\.nim(?=[\x00(:])")
OLD_CSTRING = re.compile(rb"[\x21-\x7e\x80-\xff]{3,}\x00")
PIECES = [b".nim", b".nim\x00", b".nim(", b".nim:", b"\x00", b"(", b":", b" ", b"/", b"a", b"ab", b"abc", b"\x1f",
          b"\x7f", "字".encode(), b"\xff", b"x" * 300, b"y" * 1100, b"..", b"lib/", b"|", b"@", b"\n", b"\t"]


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
    """``fn(*args)`` run in a daemon thread: ``("ok", result)``, ``("raised", exc)`` or ``("hung", None)``.

    A parser that loops forever must fail its test, not hang the test run (and CI) with it.
    """
    outcome = ["hung", None]

    def run():
        try:
            outcome[:] = ["ok", fn(*args)]
        except Exception as exc:  # noqa: BLE001 - reported to the test
            outcome[:] = ["raised", exc]

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    return tuple(outcome)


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
UNICODE = "²³¹٠١٢٣٤٥٦٧٨٩۵߃०१२३৩੩௧౩໓၃႓៣᠓᥇᧑᪃᭓᮳᱃꘠꣑꤁ꧡ꩑꯰０１２①⑴⒈ÄÖÜßÆØÅĀŊǅᾈΣЖ字é😀\u200b\u00a0"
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


def test_path_spans_match_the_original_expression():
    for blob in _random_blobs(21, 1000):
        assert list(path_spans(blob)) == [m.span() for m in OLD_PATH.finditer(blob)], blob


def test_type_name_strings_match_the_original_expression():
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


def test_describe_value_matches_the_bytewise_reading():
    rng = random.Random(23)
    pieces = [bytes([b]) for b in range(256)] + [
        "字é😀".encode(), "é".encode()[:1], "😀".encode()[:3], b"\xed\xa0\x80", b"\xc0\x80", b"\xf4\x90\x80\x80",
        b"\xe0\x80\x80", b"\xf0\x80\x80\x80", b"\\x41", b"\\\\"]
    for _ in range(20000):
        value = b"".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
        limit = rng.choice([0, 0, 3, 7])
        assert describe_value(value, limit) == _describe_bytewise(value, limit), value


def test_describe_value_of_a_large_binary_literal():
    value = random.Random(24).randbytes(1 << 18)
    started = time.perf_counter()
    text = describe_value(value)
    assert time.perf_counter() - started < 30 and text == _describe_bytewise(value)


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
    assert elapsed < 30   # catches only an algorithmic regression: the scans take milliseconds
