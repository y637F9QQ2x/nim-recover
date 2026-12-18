"""NimStringV1 / NimStringV2 literal recognizers (strings.py) on synthetic layouts."""

import struct

import pytest

from nim_recover.core.errors import AnalysisCancelled, LimitError
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.strings import (KIND_V1, KIND_V2, NimString, describe_value, is_text, scan_strings, strings_in,
                                      strlit_flag)


def _word(value, ptrsize, big):
    return value.to_bytes(ptrsize, "big" if big else "little")


def v1(text, ptrsize=8, big=False):
    """A NimStringV1 literal: {len, len | NIM_STRLIT_FLAG} + characters + NUL, padded to the pointer size."""
    raw = text if isinstance(text, bytes) else text.encode()
    blob = _word(len(raw), ptrsize, big) + _word(len(raw) | strlit_flag(ptrsize), ptrsize, big) + raw + b"\0"
    return blob + b"\0" * (-len(blob) % ptrsize)


def v2(text, ptrsize=8, big=False):
    """A NimStringV2 payload: {len | NIM_STRLIT_FLAG} + characters + NUL, padded."""
    raw = text if isinstance(text, bytes) else text.encode()
    blob = _word(len(raw) | strlit_flag(ptrsize), ptrsize, big) + raw + b"\0"
    return blob + b"\0" * (-len(blob) % ptrsize)


def _image(blob, base=0x1000, ptrsize=8, big=False, extra=()):
    return MemoryImage([Region(base, blob, ".rodata")] + list(extra), ptrsize=ptrsize, big_endian=big)


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_v1_literals(ptrsize, big):
    texts = ["Hello, ", "cannot parse: ", "x", "embedded\0NUL", "kanji 字"]
    blob = b"".join(v1(t, ptrsize, big) for t in texts)
    scan = scan_strings(_image(blob, ptrsize=ptrsize, big=big))
    assert scan.kind == KIND_V1 and scan.v1_candidates == len(texts) and scan.candidates == len(texts)
    assert [s.value.decode() for s in scan.strings] == texts
    first = scan.strings[0]
    assert first.address == 0x1000 and first.header_size == 2 * ptrsize and first.data_address == 0x1000 + 2 * ptrsize
    assert first.end == first.data_address + 8 and first.kind == KIND_V1 and first.text == "Hello, "
    assert scan.refs == () and not scan.truncated


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_v2_payloads_and_constants(ptrsize, big):
    texts = ["Woof from ", "helper-", "fake says hi to ", "a"]
    blob = b"".join(v2(t, ptrsize, big) for t in texts)
    # NimStringV2 constants {len, p} in a second region point at the first and third payload
    payloads = []
    offset = 0
    for t in texts:
        payloads.append(0x1000 + offset)
        offset += len(v2(t, ptrsize, big))
    consts = (_word(len(texts[0]), ptrsize, big) + _word(payloads[0], ptrsize, big) +
              _word(len(texts[2]), ptrsize, big) + _word(payloads[2], ptrsize, big) +
              _word(99, ptrsize, big) + _word(payloads[1], ptrsize, big))   # wrong length: not a constant
    scan = scan_strings(_image(blob, ptrsize=ptrsize, big=big, extra=[Region(0x8000, consts, ".data.rel.ro")]))
    assert scan.kind == KIND_V2 and scan.v1_candidates == 0
    assert [s.value.decode() for s in scan.strings] == texts
    assert scan.strings[0].refs == (0x8000,) and scan.strings[2].refs == (0x8000 + 2 * ptrsize,)
    assert scan.strings[1].refs == ()
    assert [(r.address, r.length, r.payload) for r in scan.refs] == [(0x8000, len(texts[0]), payloads[0]),
                                                                      (0x8000 + 2 * ptrsize, 16, payloads[2])]
    assert scan.strings[0].header_size == ptrsize and scan.by_address()[payloads[3]].value == b"a"
    assert strings_in(scan, [payloads[2], 0x1, payloads[0]]) == [scan.strings[2], scan.strings[0]]


def test_empty_literals_need_a_reference():
    blob = v2("") + v2("ok") + v2("")
    consts = _word(0, 8, False) + _word(0x1000 + len(v2("")) + len(v2("ok")), 8, False)
    scan = scan_strings(_image(blob, extra=[Region(0x9000, consts)]), kind=KIND_V2)
    assert [s.value for s in scan.strings] == [b"ok", b""]
    assert scan.strings[1].refs == (0x9000,)
    scan = scan_strings(_image(blob), kind=KIND_V2, min_length=0)
    assert [s.value for s in scan.strings] == [b"", b"ok", b""]


def test_candidates_need_alignment_terminator_and_room():
    flag = strlit_flag(8)
    blob = bytearray(v2("good"))
    blob += b"\x00" * 4 + _word(5 | flag, 8, False)[:8] + b"abcde\0"           # misaligned: ignored
    blob += b"\x00" * (-len(blob) % 8)
    blob += _word(3 | flag, 8, False) + b"abcX"                                 # no NUL after the characters
    blob += b"\x00" * (-len(blob) % 8)
    blob += _word(1000 | flag, 8, False) + b"short\0"                           # runs past the region
    blob += b"\x00" * (-len(blob) % 8)
    blob += _word((1 << 40) | flag, 8, False)                                   # length beyond the marker
    blob += b"\x00" * 8
    scan = scan_strings(_image(bytes(blob)))
    assert [s.value for s in scan.strings] == [b"good"]
    scan = scan_strings(_image(v2("toolong")), max_length=3)
    assert scan.strings == () and scan.kind == ""


def test_layout_choice_follows_the_majority():
    blob = v1("one") + v1("two") + v1("three") + v2("four")
    scan = scan_strings(_image(blob))
    assert scan.kind == KIND_V1 and [s.value for s in scan.strings] == [b"one", b"two", b"three"]
    # forcing V2 reads the V1 literals' second word as a payload header
    forced = scan_strings(_image(blob), kind=KIND_V2)
    assert [s.value for s in forced.strings] == [b"one", b"two", b"three", b"four"]
    assert all(s.kind == KIND_V2 for s in forced.strings)


def test_overlapping_candidates_keep_the_outer_literal():
    inner = v2("in")
    outer_text = b"x" * 3 + b"\0" * 5 + inner + b"tail"
    blob = v2(outer_text)
    scan = scan_strings(_image(blob))
    assert [s.value for s in scan.strings] == [outer_text]


def test_limits_and_cancellation():
    blob = b"".join(v2(f"s{i}") for i in range(10))
    scan = scan_strings(_image(blob), max_strings=4)
    assert len(scan.strings) == 4 and scan.truncated
    with pytest.raises(LimitError):
        scan_strings(_image(blob), max_length=-1)
    seen = []
    scan_strings(_image(blob), progress=seen.append)
    assert seen and "regions" in seen[0] and "Linking" in seen[-1]
    big = (b"\x00\x00\x00\x40" + b"\x00" * 4) * 70000
    with pytest.raises(AnalysisCancelled):
        scan_strings(_image(big), cancelled=lambda: True)
    payload = v2("p")
    consts = (_word(1, 8, False) + _word(0x1000, 8, False)) * 140000
    with pytest.raises(AnalysisCancelled):   # while linking the constants (the payload region is tiny)
        scan_strings(_image(payload, extra=[Region(0x100000, consts)]), cancelled=lambda: True)


def test_cancel_while_resolving_overlaps_and_reading_literals():
    blob = b"".join(v2(f"t{i:05d}") for i in range(10000))
    with pytest.raises(AnalysisCancelled):          # at literal 4096 of the overlap resolution
        scan_strings(_image(blob), cancelled=lambda: True)
    calls = []

    def from_the_third_poll():
        calls.append(1)
        return len(calls) >= 3

    with pytest.raises(AnalysisCancelled):          # polls 1 and 2 resolve the overlaps, poll 3 reads the literals
        scan_strings(_image(blob), cancelled=from_the_third_poll)
    assert len(calls) == 3


def test_empty_image():
    scan = scan_strings(MemoryImage())
    assert scan.kind == "" and scan.strings == () and scan.candidates == 0


def test_describe_value():
    assert describe_value(b"plain") == "plain"
    assert describe_value(b"tab\there\nnl\r\\x") == "tab\\there\\nnl\\r\\\\x"
    assert describe_value(b"\x00\x7f\x1b") == "\\x00\\x7f\\x1b"
    assert describe_value("字é".encode()) == "字é"
    assert describe_value(b"\xff\xc3") == "\\xff\\xc3"
    assert describe_value(b"abcdef", limit=3) == "abc"


@pytest.mark.parametrize("value", [
    "字é text ".encode() * 40000,                       # UTF-8: the str.translate slices
    b"\xc3\xa9\xff" * 100000,                            # not UTF-8: the loop over the UTF-8 sequences
    b"\xff" * 300000,                                    # not UTF-8, no sequence at all
])
def test_describe_value_polls_cancel_while_it_works(value):
    """A literal can be 64 MiB (30 s to describe): Cancel is polled about every 64 KiB of it."""
    polls = []
    assert describe_value(value, cancelled=lambda: polls.append(1) and False) == describe_value(value)
    assert 2 <= len(polls) <= 2 * len(value) // (1 << 16) + 2
    calls = {"n": 0}

    def third():
        calls["n"] += 1
        return calls["n"] >= 3

    with pytest.raises(AnalysisCancelled):
        describe_value(value, cancelled=third)
    assert calls["n"] == 3


def test_describe_value_of_a_short_literal_does_not_poll():
    def never():
        raise AssertionError("polled")

    assert describe_value(b"short\xff", cancelled=never) == "short\\xff"
    assert describe_value(b"x" * 1000, cancelled=never) == "x" * 1000


def test_nim_string_is_frozen():
    item = NimString(KIND_V2, 0x10, 2, b"hi", 8)
    with pytest.raises(Exception):
        item.length = 3  # type: ignore[misc]
    assert struct.calcsize("<Q") == 8


def test_a_binary_match_does_not_hide_the_text_literals_it_covers():
    """A size word that merely looks like a literal header can claim a long span; text literals inside it win."""
    texts = ["Hello, world", "cannot parse: ", "kanji 字 ok", "x,y,z"]
    real = b"".join(v2(t) for t in texts)
    span = 8 + len(real) + 16
    junk = _word(span | strlit_flag(8), 8, False) + (bytes(range(1, 9)) + real + b"\x09" * 16)[:span] + b"\0"
    scan = scan_strings(_image(junk + b"\0" * (-len(junk) % 8)))
    assert [item.value for item in scan.strings] == [t.encode() for t in texts]
    # a binary literal with nothing but binary candidates inside it stays (a staticRead payload, say)
    payload = v2(bytes(range(1, 9)) + _word(3 | strlit_flag(8), 8, False) + b"\x01\x02\x03\0" + b"\x05" * 8)
    scan = scan_strings(_image(payload))
    assert [item.address for item in scan.strings] == [0x1000]


@pytest.mark.parametrize("big", [False, True])
def test_32_bit_literals_are_at_most_16_mib_minus_one(big):
    """A 32-bit header word is found by its top byte 0x40, which leaves 24 bits for the length."""
    longest = (1 << 24) - 1
    scan = scan_strings(_image(v2(b"a" * longest, 4, big), ptrsize=4, big=big))
    assert [item.length for item in scan.strings] == [longest]
    scan = scan_strings(_image(v2(b"a" * (longest + 1), 4, big), ptrsize=4, big=big))
    assert scan.strings == () and scan.candidates == 0


@pytest.mark.parametrize("value, text", [
    (b"hello", True), ("kanji 字".encode(), True), (b"a\tb\nc\r", True), (b"embedded\x00NUL", True),
    (b"", False), (b"\xff\xfe", False), (b"\x01\x02abc", False), (b"\x00" * 100, False), (b"\x7f" * 3, False),
])
def test_is_text(value, text):
    assert is_text(value) is text


def test_plausible_literals_are_text_or_referenced():
    """The layout also matches binary data in other programs; only text (3+ characters) or referenced literals count."""
    binary = [bytes([1, 2, 3, 0, 5, 6, 7, 8]) * k for k in range(1, 6)]
    blob = b"".join(v2(b) for b in binary) + v2("x") + v2("ok!") + v2("\x01\x02\x03\x04")
    scan = scan_strings(_image(blob))
    assert len(scan.strings) == 8 and scan.plausible() == 1               # only "ok!"
    payload = v2(b"\x01\x02\x03")
    pair = (3).to_bytes(8, "little") + (0x1000).to_bytes(8, "little")    # a NimStringV2 constant pointing at it
    scan = scan_strings(_image(payload + pair))
    assert scan.refs and scan.plausible() == 1


def test_v2_constant_links_are_capped_and_marked_truncated():
    # One payload followed by more {len, p} constants than the link cap allows.
    base = 0x100000
    pairs = 5000
    blob = v2("hello") + struct.pack("<QQ", 5, base) * pairs
    scan = scan_strings(_image(blob, base=base), kind=KIND_V2, max_strings=10)
    assert [s.value for s in scan.strings] == [b"hello"]
    assert len(scan.refs) == 4 * 10 + 4096 < pairs
    assert scan.truncated
    # Below the cap every constant is still linked and nothing is truncated.
    small = scan_strings(_image(v2("hello") + struct.pack("<QQ", 5, base) * 100, base=base), kind=KIND_V2)
    assert len(small.refs) == 100 and not small.truncated
