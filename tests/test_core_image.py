"""MemoryImage: regions, code ranges and bounds-checked reads."""

import struct
import tracemalloc

import pytest

from nim_recover.core.errors import ParseError
from nim_recover.core.image import _HOST_BIG_ENDIAN, MemoryImage, Region


def test_regions_are_sorted_and_trimmed():
    image = MemoryImage([Region(0x2000, b"B" * 16, "b"), Region(0x1000, b"A" * 16, "a", True),
                         Region(0x1008, b"C" * 4), Region(0x100C, b"D" * 12), Region(0x3000, b"")])
    starts = [(r.start, len(r), r.name) for r in image.regions]
    assert starts == [(0x1000, 16, "a"), (0x1010, 8, ""), (0x2000, 16, "b")]
    assert image.size == 40 and image.regions[0].writable
    assert len(image.regions[0]) == 16 and image.regions[0].end == 0x1010


def test_negative_start_and_bad_pointer_size():
    assert MemoryImage([Region(-4, b"xx")]).regions == ()
    with pytest.raises(ValueError):
        MemoryImage(ptrsize=2)


def test_reads():
    image = MemoryImage.from_bytes(bytes(range(32)), 0x400, ptrsize=4, name="r")
    assert image.read(0x400, 4) == b"\x00\x01\x02\x03"
    assert image.unsigned(0x401, 2) == 0x0201 and image.word(0x404) == 0x07060504
    assert image.try_word(0x41E) is None and image.try_read(0x41F, 2) is None
    with pytest.raises(ParseError):
        image.read(0x3FF, 2)
    with pytest.raises(ParseError):
        image.read(0x400, -1)
    with pytest.raises(ValueError):
        image.unsigned(0x400, 3)
    assert image.contains(0x400, 32) and not image.contains(0x400, 33) and not image.contains(0x500)
    assert image.region_at(0x41F).name == "r" and image.region_at(0x420) is None


def test_big_endian_words():
    image = MemoryImage.from_bytes(bytes(range(16)), 0, ptrsize=8, big_endian=True)
    assert image.word(0) == 0x0001020304050607
    assert tuple(image.words(image.regions[0])) == (0x0001020304050607, 0x08090A0B0C0D0E0F)


def test_words_skip_the_unaligned_head():
    image = MemoryImage.from_bytes(bytes(range(14)), 0x1002, ptrsize=4)
    assert tuple(image.words(image.regions[0])) == (0x05040302, 0x09080706, 0x0D0C0B0A)
    tiny = MemoryImage.from_bytes(b"\x01\x02", 0x1001, ptrsize=4)
    assert tuple(tiny.words(tiny.regions[0])) == ()


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_words_in_either_byte_order_index_and_iterate_alike(ptrsize, big):
    """The words are a view of the bytes when the byte order is the host's, a tuple otherwise."""
    data = bytes(range(1, 8 * ptrsize + 4))
    image = MemoryImage.from_bytes(data, 0x2001, ptrsize=ptrsize, big_endian=big)
    head = -0x2001 % ptrsize
    words = image.words(image.regions[0])
    expected = [image.word(0x2001 + head + i * ptrsize) for i in range((len(data) - head) // ptrsize)]
    assert len(words) == len(expected) >= 7
    assert list(words) == expected and [words[i] for i in range(len(words))] == expected


def _unpacked(image, region):
    """Every aligned word as one tuple: how words() read a region in the other byte order before."""
    p = image.ptrsize
    head = -region.start % p
    usable = (len(region.data) - head) // p * p
    code = (">" if image.big_endian else "<") + str(usable // p) + ("Q" if p == 8 else "I")
    return struct.unpack(code, region.data[head:head + usable])


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_words_equal_the_unpacked_tuple(ptrsize, big):
    data = bytes((i * 37 + 11) % 256 for i in range(5000))
    image = MemoryImage.from_bytes(data, 0x3003, ptrsize=ptrsize, big_endian=big)
    region = image.regions[0]
    words = image.words(region)
    expected = _unpacked(image, region)
    assert list(words) == list(expected) and len(words) == len(expected)
    assert words[0] == expected[0] and words[-1] == expected[-1] and words[len(words) // 2] == expected[len(words) // 2]
    with pytest.raises(IndexError):
        words[len(words)]
    with pytest.raises(IndexError):
        words[-len(words) - 1]


def test_swapped_words_are_a_sequence():
    """In the other byte order the words are unpacked on demand (iterated in slices of about 1 MiB)."""
    image = MemoryImage.from_bytes(bytes(range(64)), 0, ptrsize=8, big_endian=not _HOST_BIG_ENDIAN)
    words = image.words(image.regions[0])
    expected = _unpacked(image, image.regions[0])
    assert tuple(words[1:7:2]) == expected[1:7:2] and words[::-1] == expected[::-1]
    assert expected[3] in words and words.index(expected[3]) == 3 and list(reversed(words)) == list(expected[::-1])
    with pytest.raises(TypeError):
        words["1"]


def test_iterating_a_large_swapped_region_takes_little_memory():
    image = MemoryImage.from_bytes(bytes(16 << 20), 0, ptrsize=8, big_endian=not _HOST_BIG_ENDIAN)
    words = image.words(image.regions[0])
    tracemalloc.start()
    try:
        count = sum(1 for _value in words)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count == 2 << 20 and peak < 8 * 1024 * 1024


def test_cstring():
    image = MemoryImage.from_bytes(b"abc\x00def", 0x10)
    assert image.cstring(0x10) == b"abc" and image.cstring(0x13) == b""
    with pytest.raises(ParseError, match="not terminated"):
        image.cstring(0x14)
    with pytest.raises(ParseError, match="not terminated"):
        image.cstring(0x10, max_len=2)
    with pytest.raises(ParseError, match="not mapped"):
        image.cstring(0x100)


def test_code_ranges_are_merged():
    image = MemoryImage(code=[(0x100, 0x200), (0x180, 0x300), (0x400, 0x500), (0x50, 0x40)])
    assert image.code_ranges == ((0x100, 0x300), (0x400, 0x500))
    assert image.is_code(0x2FF) and not image.is_code(0x300) and not image.is_code(0x10)
    assert image.is_mapped(0x450) and not image.is_mapped(0x350)
