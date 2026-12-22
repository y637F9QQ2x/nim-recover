"""Nim source file paths (sources.py)."""

import random

import pytest

from nim_recover.core.errors import AnalysisCancelled
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.modulename import CATEGORY_PROJECT, CATEGORY_STDLIB
from nim_recover.core.recover import analyze
from nim_recover.core.sources import MAX_HEADER_LENGTH, SourcePath, find_source_paths, path_spans, stdlib_version
from nim_recover.core.strings import MAX_LITERAL, strlit_flag
from test_core_strings import v1, v2


def test_find_source_paths():
    blob = (b"/opt/tc/nim-2.2.10/lib/pure/strutils.nim\0"
            b"\x07\x00\x00\x00\x00\x00\x00\x40main.nim\0"            # the "@" byte of a string header
            b"main.nim(42, 3) `x > 0` \0"                            # an assertion message
            b"C:\\work\\proj\\src\\app.nim\0"
            b"tables.nim\0"
            b"../shared/tools.nim:12\0"
            b"./x.nim\0"
            b".hidden.nim\0"
            b"a.nim\0"                                               # too short
            b"bad\xffname.nim\0"
            b"/opt/tc/nim-2.2.10/lib/pure/strutils.nim\0")           # a duplicate
    found = find_source_paths(MemoryImage([Region(0x100, blob)]))
    paths = [s.path for s in found]
    assert paths == ["/opt/tc/nim-2.2.10/lib/pure/strutils.nim", "main.nim", "C:\\work\\proj\\src\\app.nim",
                     "tables.nim", "../shared/tools.nim", "./x.nim"]
    first = found[0]
    assert first.address == 0x100 and first.absolute and first.nim_version == "2.2.10"
    assert first.module.category == CATEGORY_STDLIB and first.module.path == "pure/strutils"
    assert found[1].module.category == CATEGORY_PROJECT and not found[1].absolute
    assert found[2].absolute and found[3].module.category == CATEGORY_STDLIB
    assert stdlib_version(found) == "2.2.10"


def test_extra_strings_and_limit():
    found = find_source_paths(MemoryImage(), extra=[(0x10, b"fatal.nim"), (0x20, b"not a path")])
    assert [(s.address, s.path) for s in found] == [(0x10, "fatal.nim")]
    blob = b"".join(f"m{i:04d}.nim\0".encode() for i in range(30))
    assert len(find_source_paths(MemoryImage([Region(0, blob)]), limit=5)) == 5


def test_stdlib_version_picks_the_most_common():
    paths = [SourcePath(0, "x", None, "1.6.20"), SourcePath(0, "y", None, None)]
    assert stdlib_version(paths) is None


def test_cancel():
    blob = b"abc.nim\0" * 20000
    with pytest.raises(AnalysisCancelled):
        find_source_paths(MemoryImage([Region(0, blob)]), cancelled=lambda: True)


class _Counter:
    """A cancel callback that counts its polls and turns true from the ``after``-th one on."""

    def __init__(self, after=1):
        self.after = after
        self.polls = 0

    def __call__(self):
        self.polls += 1
        return self.polls >= self.after


@pytest.mark.parametrize("filler", [b".nim.", b".nim", b"ab.nimx", b"\x01.nim("])
def test_path_spans_poll_cancel_when_no_hit_is_a_path(filler):
    """".nim" not followed by a NUL, "(" or ":" (or with too few path bytes before it) never reached the caller's
    poll: 16 MiB of ".nim." took 0.77 s with Cancel pressed, a 2 GiB section about two minutes."""
    data = filler * 300_000
    cancel = _Counter()
    with pytest.raises(AnalysisCancelled):
        list(path_spans(data, cancelled=cancel))
    assert cancel.polls == 1
    cancel = _Counter()
    with pytest.raises(AnalysisCancelled):
        find_source_paths(MemoryImage([Region(0x1000, data)]), cancelled=cancel)
    assert cancel.polls == 1


def test_path_spans_poll_cancel_every_65536_hits():
    data = b".nim." * 200_000
    polls = []
    assert list(path_spans(data, cancelled=lambda: polls.append(1) and False)) == []
    assert len(polls) == 200_000 // 0x10000
    assert list(path_spans(b"abc.nim\0" * 3, cancelled=lambda: True)) == [(0, 7), (8, 15), (16, 23)]


PAYLOAD = b"/srv/ci/proj/src/main.nim(12, 3) `x > 0` assertion failed"


def _literal_image(make, payload, ptrsize, big, lead=b""):
    head = lead + b"\0" * 16
    head += b"\0" * (-len(head) % ptrsize)
    return MemoryImage([Region(0x1000, head + make(payload, ptrsize, big) + b"\0" * 8)], ptrsize=ptrsize,
                       big_endian=big)


@pytest.mark.parametrize("big", [False, True])
@pytest.mark.parametrize("ptrsize", [4, 8])
@pytest.mark.parametrize("make", [v1, v2])
@pytest.mark.parametrize("length", [len(PAYLOAD), 0x85, 0xE9, 0x2129, 0x202020])
def test_paths_at_the_start_of_a_literal_lose_its_header(length, make, ptrsize, big):
    """On a big-endian image the byte before the characters is the length's low byte: a literal of 57 characters
    gave the path "9/srv/...", one whose low byte is a UTF-8 byte (0x85) lost its path."""
    payload = (PAYLOAD + b" " * length)[:length]
    image = _literal_image(make, payload, ptrsize, big)
    literal = 0x1000 + 16 + (2 * ptrsize if make is v1 else ptrsize)
    found = find_source_paths(image)
    assert [(s.address, s.path) for s in found] == [(literal, "/srv/ci/proj/src/main.nim")]
    analysis = analyze(image)
    assert [s.path for s in analysis.sources] == ["/srv/ci/proj/src/main.nim"]


@pytest.mark.parametrize("big", [False, True])
def test_a_header_lookalike_without_its_nul_is_kept(big):
    """Only a header whose characters end in a NUL right after the claimed length is stripped."""
    order = "big" if big else "little"
    word = (0x39 | strlit_flag(8)).to_bytes(8, order)          # claims 57 characters, but no NUL follows them
    blob = b"\0" * 8 + word + b"/x/main.nim\0" + b"a" * 80 + b"\0" * 8
    found = find_source_paths(MemoryImage([Region(0x1000, blob)], big_endian=big))
    expected = "/x/main.nim" if not big else "9/x/main.nim"
    assert [s.path for s in found] == [expected]


def _claims_a_literal(data, start, end, big, ptrsize=4, max_length=MAX_LITERAL, nul_free=False):
    """Whether an aligned word ending within the first two words of the span ``(start, end)`` has the flag set and
    claims at most ``max_length`` characters that end, NUL-terminated, at or past the span's end (and, with
    ``nul_free``, hold no other NUL from the span's end on: every check ``find_source_paths`` makes)."""
    order = "big" if big else "little"
    flag = strlit_flag(ptrsize)
    for chars in range(start + 1, min(start + 2 * ptrsize, end - 4) + 1):
        word = chars - ptrsize
        if word < 0 or word % ptrsize:
            continue
        value = int.from_bytes(data[word:chars], order)
        length = value & ~flag
        nul = chars + length
        if value & flag and length <= max_length and end <= nul < len(data) and data[nul] == 0:
            if not nul_free or data.find(b"\0", end, nul) < 0:
                return True
    return False


@pytest.mark.parametrize("big, offset, path, size", [
    (False, 0x100, b"C:\\Apps\\proj\\main.nim", 24 << 20),       # the word "C:\A" claims 0x015C3A43 characters
    (False, 0x103, b"Build/main.nim", 40 << 20),                # the zeros before "B" and "B": 0x02000000
    (True, 0x100, b"Abcd/srv/proj/main.nim", 24 << 20),         # the word "Abcd" claims 0x01626364
])
def test_a_32_bit_c_string_path_is_not_read_as_a_literal_header(big, offset, path, size):
    """A plain C string path on a 32-bit image whose flag byte is "@" to "C" (bit 30 set) and whose claimed length
    lands on a zero byte of a large region (an embedded payload) lost its first characters to header stripping
    ("pps\\proj\\main.nim", "uild/main.nim", "/srv/proj/main.nim"); it is kept whole."""
    data = bytearray(size)
    data[offset:offset + len(path) + 1] = path + b"\0"
    end = offset + len(path)
    # a word of the path's first bytes passes the flag and terminator checks; the length cap rejects it (and here
    # also the NUL check, since the path's own terminator lies inside the claimed characters)
    assert _claims_a_literal(data, offset, end, big)
    assert not _claims_a_literal(data, offset, end, big, max_length=MAX_HEADER_LENGTH)
    assert not _claims_a_literal(data, offset, end, big, nul_free=True)
    image = MemoryImage([Region(0x1000, bytes(data))], ptrsize=4, big_endian=big)
    assert [(s.address, s.path) for s in find_source_paths(image)] == [(0x1000 + offset, path.decode())]


def test_the_length_cap_rejects_a_header_lookalike_whose_tail_holds_no_nul():
    """The NUL check alone does not reject a path word in printable data: "C:\\A" claims 0x015C3A43 characters, and
    in a large text payload they hold no NUL up to the claimed terminator.  The length cap keeps the path whole (and
    bounds the NUL search to MAX_HEADER_LENGTH bytes)."""
    path = b"C:\\Apps\\proj\\main.nim"
    offset = 0x100
    data = bytearray(b"a" * (24 << 20))
    data[:offset] = bytes(offset)
    data[offset:offset + len(path) + 1] = path + b"("
    end = offset + len(path)
    nul = offset + 4 + (int.from_bytes(path[:4], "little") & ~strlit_flag(4))
    data[nul] = 0
    assert _claims_a_literal(data, offset, end, False, nul_free=True)
    assert not _claims_a_literal(data, offset, end, False, max_length=MAX_HEADER_LENGTH, nul_free=True)
    image = MemoryImage([Region(0x1000, bytes(data))], ptrsize=4)
    assert [(s.address, s.path) for s in find_source_paths(image)] == [(0x1000 + offset, path.decode())]


#: A packed C string table (the standalone "@" string is in almost every Nim binary) and a "@" string padded to
#: eight bytes, each right before a plain C string path.
AT_TABLE = b"greet\0x\0@\0/hosted/ci/.choosenim/toolchains/nim-1.6.0/lib/system.nim\0newSeq\0"
AT_TABLE_PATH = b"/hosted/ci/.choosenim/toolchains/nim-1.6.0/lib/system.nim"
AT_PADDED = b"@" + b"\0" * 6 + b"/srv/proj/main.nim\0"
AT_PADDED_PATH = b"/srv/proj/main.nim"


@pytest.mark.parametrize("big", [True, False])
@pytest.mark.parametrize("ptrsize, blob, path, triggers", [
    (4, AT_TABLE, AT_TABLE_PATH, {0, 4}),           # "@" at 0x108 or 0x10C: the word "@", NUL, "/h" claims 12136
    (8, AT_PADDED, AT_PADDED_PATH, {0}),            # "@" at 0x100: the word "@", 6 NULs, "/" claims 47
    (8, AT_TABLE, AT_TABLE_PATH, set()),
    (4, AT_PADDED, AT_PADDED_PATH, set()),
], ids=["table-32", "padded-64", "table-64", "padded-32"])
@pytest.mark.parametrize("shift", range(8))
def test_a_c_string_path_after_an_at_string_is_kept_whole(ptrsize, blob, path, triggers, shift, big):
    """On a big-endian image an aligned word of a C string ending in "@", NUL bytes and the first bytes of the C
    string path after it has the flag set and claims a length within the cap; in a mostly zero region the claimed
    terminator is a NUL, so the path lost one or two characters ("osted/ci/...", "srv/proj/main.nim", an absolute
    path turned relative at an address 1 or 2 bytes off).  The path's own NUL lies inside the claimed characters,
    which a literal's never do, so the path is kept whole at its own address."""
    data = bytearray(0x10000)
    offset = 0x100 + shift
    data[offset:offset + len(blob)] = blob
    start = offset + blob.index(path)
    end = start + len(path)
    image = MemoryImage([Region(0x10000, bytes(data))], ptrsize=ptrsize, big_endian=big)
    assert [(s.address, s.path) for s in find_source_paths(image)] == [(0x10000 + start, path.decode())]
    # the scenario is exercised: every check but the NUL check passes exactly at the "@" alignments above
    assert _claims_a_literal(data, start, end, big, ptrsize, MAX_HEADER_LENGTH) == (big and shift in triggers)
    assert not _claims_a_literal(data, start, end, big, ptrsize, MAX_HEADER_LENGTH, nul_free=True)
    assert [s.path for s in analyze(image).sources] == [path.decode()]


def _c_string_table(rng):
    """A table of C strings (some ending in "@", some padded with NULs) holding distinct ``.nim`` paths that do not
    start with "@" and are not a byte sequence a NimStringV2 header could claim exactly (length == first byte + 1:
    that layout is a literal of the path without its first byte, byte for byte)."""
    words = ["@", "x", "greet", "newSeq", "a@", "@@", "key@", "#@", "Abcd", "C:\\A", "/h"]
    dirs = ["/hosted/ci/.choosenim/toolchains/nim-1.6.0/lib", "/srv/proj", "C:\\work\\proj\\src", "src", "/opt/tc",
            "build/x", "Abcd/e", "/usr/lib/nim/pure"]
    blob = bytearray()
    paths = []
    for index in range(rng.randint(2, 30)):
        if rng.random() < 0.4:
            path = f"{rng.choice(dirs)}/m{index}{rng.choice(['', 'x', 'abc', 'longer_name'])}.nim".encode()
            if path[0] == 0x40 or len(path) == path[0] + 1:
                continue
            paths.append((len(blob), path))
            blob += path
        else:
            word = rng.choice(words) if rng.random() < 0.7 else "".join(
                rng.choice("abcdefgh@ABC/:") for _ in range(rng.randint(1, 12)))
            blob += word.encode()
        blob += b"\0" * (1 + (rng.randrange(8) if rng.random() < 0.3 else 0))
    return bytes(blob), paths


def test_c_string_tables_keep_every_path_whole():
    """Seeded tables of plain C strings in mostly zero regions, both byte orders and pointer sizes, every alignment:
    each path is found whole at its own address (no header is stripped where there is no literal)."""
    rng = random.Random(23)
    images = 0
    for _ in range(300):
        ptrsize = rng.choice([4, 8])
        big = rng.random() < 0.6
        blob, paths = _c_string_table(rng)
        if not paths:
            continue
        offset = 0x100 + rng.randrange(16)
        data = bytearray(0x10000)
        data[offset:offset + len(blob)] = blob
        image = MemoryImage([Region(0x10000, bytes(data))], ptrsize=ptrsize, big_endian=big)
        expected = [(0x10000 + offset + at, path.decode()) for at, path in paths]
        assert [(s.address, s.path) for s in find_source_paths(image)] == expected
        images += 1
    assert images > 250


@pytest.mark.parametrize("big", [False, True])
@pytest.mark.parametrize("ptrsize", [4, 8])
@pytest.mark.parametrize("make", [v1, v2])
@pytest.mark.parametrize("length", [MAX_HEADER_LENGTH - 1, MAX_HEADER_LENGTH])
def test_the_longest_literal_whose_header_is_stripped(length, make, ptrsize, big):
    """Up to MAX_HEADER_LENGTH characters the header is stripped even where its last bytes are path bytes that do
    not decode (the length 0xFFFF ends in 0xFF 0xFF on a big-endian image)."""
    payload = (PAYLOAD + b" " * length)[:length]
    image = _literal_image(make, payload, ptrsize, big)
    literal = 0x1000 + 16 + (2 * ptrsize if make is v1 else ptrsize)
    assert [(s.address, s.path) for s in find_source_paths(image)] == [(literal, "/srv/ci/proj/src/main.nim")]


def test_paths_with_spaces_are_kept_whole():
    data = b"\0D:\\Users\\John Doe\\proj\\main.nim\0/work/jane doe/src/app.nim\0failed in /opt/my app/x.nim(3)\0"
    found = find_source_paths(MemoryImage.from_bytes(data, 0x1000))
    assert [(s.address, s.path) for s in found] == [
        (0x1001, "D:\\Users\\John Doe\\proj\\main.nim"),
        (0x1001 + 32, "/work/jane doe/src/app.nim"),
        (0x1001 + 32 + 27 + 10, "/opt/my app/x.nim"),
    ]
    # message words without a path separator before a bare file name are still cut off
    bare = find_source_paths(MemoryImage.from_bytes(b"\0error in tables.nim\0", 0x1000))
    assert [(s.address, s.path) for s in bare] == [(0x100a, "tables.nim")]


def _many_paths(count):
    return b"".join(f"/srv/proj/src/m{i}.nim".encode() + b"\0" for i in range(count))


def test_source_path_scan_stops_at_its_limit(monkeypatch):
    """The scan went on through every region after the limit was reached, only to throw the paths away."""
    from nim_recover.core import sources
    calls = {"n": 0}
    real = sources._literal_characters

    def counting(*args):
        calls["n"] += 1
        return real(*args)

    monkeypatch.setattr(sources, "_literal_characters", counting)
    image = MemoryImage([Region(0x1000, _many_paths(50)), Region(0x100000, _many_paths(50))])
    found = find_source_paths(image, limit=3)
    assert [s.path for s in found] == [f"/srv/proj/src/m{i}.nim" for i in range(3)] and calls["n"] == 3
    assert find_source_paths(image, limit=0) == []
    extra = find_source_paths(MemoryImage(), extra=[(1, b"one.nim"), (2, b"two.nim"), (3, b"three.nim")], limit=2)
    assert [s.path for s in extra] == ["one.nim", "two.nim"]


def test_analysis_says_when_source_paths_were_cut(monkeypatch):
    """Paths past the cap were dropped without a warning, and the report gave the count as exact."""
    from nim_recover.core import recover as recover_module
    from nim_recover.core.report import export, markdown_report, metadata_summary, plaintext_report
    image = MemoryImage([Region(0x1000, _many_paths(5))])
    monkeypatch.setattr(recover_module, "MAX_SOURCE_PATHS", 5)
    exact = analyze(image, ())
    assert len(exact.sources) == 5 and not exact.sources_truncated
    assert not [w for w in exact.warnings if "source paths" in w]
    assert "| Source paths | 5 |" in markdown_report(exact, "t") and export(exact)["source_paths_truncated"] is False
    monkeypatch.setattr(recover_module, "MAX_SOURCE_PATHS", 4)
    cut = analyze(image, ())
    assert [s.path for s in cut.sources] == [f"/srv/proj/src/m{i}.nim" for i in range(4)] and cut.sources_truncated
    assert "at least 4 source paths (cap reached); only the first 4 source paths are reported" in cut.warnings
    assert "| Source paths | at least 4 |" in markdown_report(cut, "t")
    assert "at least 4" in plaintext_report(cut, "t")
    data = export(cut)
    assert data["source_paths_truncated"] is True and len(data["source_paths"]) == 4
    assert metadata_summary(cut)["format"]                                   # the stored summary is unchanged
