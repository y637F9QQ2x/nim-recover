"""A sparse, read-only address space built from byte regions.

The string and type-information scanners work on addresses: a
:class:`MemoryImage` maps them to the bytes of the data sections (taken from
a Binary Ninja view, or from a test fixture) with bounds-checked reads.
Code is not needed as bytes; its address ranges are kept so that a pointer
can be checked to point into code.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .errors import ParseError

__all__ = ["FIND_WINDOW", "MAX_CSTRING", "MemoryImage", "Region", "find_bytes"]

#: Default upper bound for NUL-terminated strings read with :meth:`MemoryImage.cstring`.
MAX_CSTRING = 1 << 16
#: Start positions one ``bytes.find`` call of :func:`find_bytes` covers.  A search over a whole region runs to the
#: next hit in one call that holds the GIL (about 1.4 s for 2 GiB without a hit).
FIND_WINDOW = 1 << 20

_UNSIGNED = MappingProxyType({1: "B", 2: "H", 4: "I", 8: "Q"})
#: The byte order of this machine (``memoryview.cast`` reads words in it).
_HOST_BIG_ENDIAN = struct.pack("=H", 1) == b"\x00\x01"


def find_bytes(data: bytes, needle: bytes, start: int = 0, window: Optional[int] = None) -> int:
    """``data.find(needle, start)``, from searches that each cover ``window`` start positions.

    Each search also sees the ``len(needle) - 1`` bytes after its window, so
    a match that starts in the window is found whole: the result is exactly
    the one of a single search over the whole buffer.  ``window`` defaults
    to :data:`FIND_WINDOW`.
    """
    if window is None:
        window = FIND_WINDOW
    if window < 1:
        raise ValueError("the search window must be at least one byte")
    size = len(data)
    if not needle:
        return data.find(needle, start)
    if start < 0:
        start = max(0, size + start)
    overlap = len(needle) - 1
    position = start
    while position < size:
        end = min(size, position + window + overlap)
        hit = data.find(needle, position, end)
        if hit >= 0:
            return hit
        if end >= size:
            break
        position += window
    return -1


class _SwappedWords(Sequence[int]):
    """The words of a region whose byte order is not this machine's, unpacked when they are read.

    A tuple of every word would take about 40 bytes of memory per word and
    one long call to build; this keeps the region's bytes and unpacks a
    word on indexing, and slices of about 1 MiB while iterating.
    """

    _CHUNK = 1 << 20

    def __init__(self, view: memoryview, unpacker: struct.Struct, count: int) -> None:
        self._view = view
        self._unpacker = unpacker
        self._count = count

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, index: Union[int, slice]):  # type: ignore[override]
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(self._count)))
        if not isinstance(index, int):
            raise TypeError("word indices must be integers or slices")
        i = index
        if i < 0:
            i += self._count
        if not 0 <= i < self._count:
            raise IndexError("word index out of range")
        return self._unpacker.unpack_from(self._view, i * self._unpacker.size)[0]

    def __iter__(self) -> Iterator[int]:
        size = self._unpacker.size
        chunk = max(size, self._CHUNK // size * size)
        total = self._count * size
        for offset in range(0, total, chunk):
            for (value,) in self._unpacker.iter_unpack(self._view[offset:offset + chunk]):
                yield value


@dataclass(frozen=True)
class Region:
    """``data`` is mapped at ``start``; the flags describe the memory protection."""

    start: int
    data: bytes = field(repr=False)
    name: str = ""
    writable: bool = False

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    def __len__(self) -> int:
        return len(self.data)

    def contains(self, addr: int, size: int = 1) -> bool:
        return self.start <= addr and addr + size <= self.end


class MemoryImage:
    """Non-overlapping byte regions sorted by address, plus the address ranges of code.

    Regions are taken in address order (longer first for equal starts); the
    bytes of a region that an earlier-starting region already covers are
    dropped.  ``code`` holds ``(start, end)`` ranges of executable memory.
    ``warnings`` says what the caller could not read into the image (a size
    cap, a short read); the analysis repeats it, so its report and export
    say that the analysis is partial.
    """

    def __init__(self, regions: Iterable[Region] = (), *, ptrsize: int = 8, big_endian: bool = False,
                 code: Iterable[Tuple[int, int]] = (), warnings: Iterable[str] = ()) -> None:
        if ptrsize not in (4, 8):
            raise ValueError(f"pointer size must be 4 or 8, not {ptrsize!r}")
        self.warnings: Tuple[str, ...] = tuple(str(w) for w in warnings)
        self.ptrsize = ptrsize
        self.big_endian = bool(big_endian)
        prefix = ">" if big_endian else "<"
        self._formats = {size: struct.Struct(prefix + code_) for size, code_ in _UNSIGNED.items()}
        cleaned: List[Region] = []
        for region in sorted((r for r in regions if len(r.data)), key=lambda r: (r.start, -len(r.data))):
            if region.start < 0:
                continue
            data = bytes(region.data)
            start = region.start
            if cleaned and start < cleaned[-1].end:
                if start + len(data) <= cleaned[-1].end:
                    continue
                cut = cleaned[-1].end - start
                data = data[cut:]
                start = cleaned[-1].end
            cleaned.append(Region(start, data, region.name, region.writable))
        self._regions: Tuple[Region, ...] = tuple(cleaned)
        self._starts = [r.start for r in cleaned]
        spans = sorted((int(lo), int(hi)) for lo, hi in code if hi > lo >= 0)
        merged: List[Tuple[int, int]] = []
        for lo, hi in spans:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        self._code: Tuple[Tuple[int, int], ...] = tuple(merged)
        self._code_starts = [lo for lo, _hi in merged]

    @classmethod
    def from_bytes(cls, data: bytes, base: int = 0, *, ptrsize: int = 8, big_endian: bool = False,
                   name: str = "") -> "MemoryImage":
        return cls([Region(base, bytes(data), name)], ptrsize=ptrsize, big_endian=big_endian)

    # ------------------------------------------------------------------ queries

    @property
    def regions(self) -> Tuple[Region, ...]:
        return self._regions

    @property
    def code_ranges(self) -> Tuple[Tuple[int, int], ...]:
        return self._code

    @property
    def size(self) -> int:
        return sum(len(r.data) for r in self._regions)

    def region_at(self, addr: int) -> Optional[Region]:
        index = bisect.bisect_right(self._starts, addr) - 1
        if index >= 0 and self._regions[index].contains(addr):
            return self._regions[index]
        return None

    def contains(self, addr: int, size: int = 1) -> bool:
        """True if ``[addr, addr + size)`` lies inside one region."""
        region = self.region_at(addr)
        return region is not None and size >= 0 and region.contains(addr, size)

    def is_code(self, addr: int) -> bool:
        index = bisect.bisect_right(self._code_starts, addr) - 1
        return index >= 0 and self._code[index][0] <= addr < self._code[index][1]

    def is_mapped(self, addr: int) -> bool:
        return self.region_at(addr) is not None or self.is_code(addr)

    # ------------------------------------------------------------------ reads

    def read(self, addr: int, size: int) -> bytes:
        """``size`` bytes at ``addr``; raises :class:`ParseError` unless all of them lie in one region."""
        region = self.region_at(addr)
        if region is None or size < 0 or not region.contains(addr, size):
            raise ParseError(f"cannot read {size} bytes", addr)
        offset = addr - region.start
        return region.data[offset:offset + size]

    def try_read(self, addr: int, size: int) -> Optional[bytes]:
        try:
            return self.read(addr, size)
        except ParseError:
            return None

    def unsigned(self, addr: int, size: int) -> int:
        if size not in self._formats:
            raise ValueError(f"unsupported integer size {size!r}")
        return self._formats[size].unpack(self.read(addr, size))[0]

    def word(self, addr: int) -> int:
        """The pointer-sized unsigned integer at ``addr``."""
        return self.unsigned(addr, self.ptrsize)

    def try_word(self, addr: int) -> Optional[int]:
        try:
            return self.word(addr)
        except ParseError:
            return None

    def cstring(self, addr: int, max_len: int = MAX_CSTRING) -> bytes:
        """The NUL-terminated bytes at ``addr`` (without the NUL).

        Raises :class:`ParseError` if no NUL follows within ``max_len`` bytes
        of the same region.
        """
        region = self.region_at(addr)
        if region is None:
            raise ParseError("string is not mapped", addr)
        offset = addr - region.start
        end = region.data.find(b"\0", offset, offset + max(0, max_len) + 1)
        if end < 0:
            raise ParseError("string is not terminated", addr)
        return region.data[offset:end]

    def words(self, region: Region) -> Sequence[int]:
        """Every aligned pointer-sized word of ``region``, in order (the region's unaligned head is skipped).

        When the image has the byte order of this machine the words are a
        view of the region's bytes, otherwise a sequence that unpacks them
        when read, so a large region does not become a tuple of millions of
        integers (about 40 bytes of memory per word).
        """
        p = self.ptrsize
        head = (-region.start) % p
        usable = (len(region.data) - head) // p * p
        if usable <= 0:
            return ()
        view = memoryview(region.data)[head:head + usable]
        code = "Q" if p == 8 else "I"
        if self.big_endian == _HOST_BIG_ENDIAN and struct.calcsize(code) == p:
            return view.cast(code)
        return _SwappedWords(view, struct.Struct((">" if self.big_endian else "<") + code), usable // p)
