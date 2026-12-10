"""Nim source file paths (sources.py)."""

import pytest

from nim_recover.core.errors import AnalysisCancelled
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.modulename import CATEGORY_PROJECT, CATEGORY_STDLIB
from nim_recover.core.sources import SourcePath, find_source_paths, stdlib_version


def test_find_source_paths():
    blob = (b"/home/u/tc/nim-2.2.10/lib/pure/strutils.nim\0"
            b"\x07\x00\x00\x00\x00\x00\x00\x40main.nim\0"            # the "@" byte of a string header
            b"main.nim(42, 3) `x > 0` \0"                            # an assertion message
            b"C:\\Users\\a\\proj\\src\\app.nim\0"
            b"tables.nim\0"
            b"../shared/tools.nim:12\0"
            b"./x.nim\0"
            b".hidden.nim\0"
            b"a.nim\0"                                               # too short
            b"bad\xffname.nim\0"
            b"/home/u/tc/nim-2.2.10/lib/pure/strutils.nim\0")        # a duplicate
    found = find_source_paths(MemoryImage([Region(0x100, blob)]))
    paths = [s.path for s in found]
    assert paths == ["/home/u/tc/nim-2.2.10/lib/pure/strutils.nim", "main.nim", "C:\\Users\\a\\proj\\src\\app.nim",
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
