"""Nim source file paths left in a binary.

A build with stack traces (the default without ``-d:release``) passes the
full path of every module to ``nimFrame``, assertions and ``raise``
statements quote ``file.nim(line, col)``, and exception messages name the
file.  These paths reveal the build machine's directory layout, the
packages used and, through the location of the standard library
(``.../nim-2.2.10/lib/...``), the exact compiler version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .errors import AnalysisCancelled, ParseError
from .image import MemoryImage, find_bytes
from .modulename import CATEGORY_STDLIB, ModulePath, simplify
from .strings import strlit_flag

__all__ = ["MAX_HEADER_LENGTH", "MAX_PATH", "MAX_SOURCE_PATHS", "SourcePath", "find_source_paths", "path_spans"]

#: Longest path accepted.
MAX_PATH = 1024
#: Most distinct source paths the analysis keeps (:func:`~.recover.analyze` warns when there are more).
MAX_SOURCE_PATHS = 10_000
#: Longest string literal whose header word is stripped from a path at its start (a literal that starts with a
#: source path, such as an assertion message, is short).  The cap keeps the byte of bits 16 to 23 of such a
#: header word at 0 or 1, neither of them a path byte, so a word made of path bytes alone (``C:\A`` or ``Abcd``
#: on a 32-bit image, whose flag byte is ``@`` to ``C``) never passes for a header.
MAX_HEADER_LENGTH = 1 << 16
#: ``.nim`` hits :func:`path_spans` examines between two polls of ``cancelled`` (whether or not they are paths).
_POLL_HITS = 0x10000

#: Bytes a path may consist of (printable ASCII, space and every byte of a UTF-8 sequence).
_PATH_BYTES = frozenset(range(0x20, 0x7F)) | frozenset(range(0x80, 0x100))
#: Bytes that may follow ``.nim``: the end of a C string, ``(line, col)`` or ``:line``.
_PATH_END = frozenset(b"\x00(:")
_VERSION = re.compile(r"(?:^|[/\\])[Nn]im-(\d+\.\d+(?:\.\d+)?)[/\\]lib[/\\]")
_SAFE = re.compile(r"^[A-Za-z0-9_./\\:~@#+\- \x80-\U0010ffff]+$")

Cancelled = Optional[Callable[[], bool]]


@dataclass(frozen=True)
class SourcePath:
    """A ``.nim`` path at ``address``; ``module`` is its classification, ``nim_version`` from the library path."""

    address: int
    path: str
    module: Optional[ModulePath] = None
    nim_version: Optional[str] = None

    @property
    def absolute(self) -> bool:
        return self.path.startswith(("/", "\\")) or (len(self.path) > 2 and self.path[1] == ":")


def path_spans(data: bytes, max_prefix: int = MAX_PATH, cancelled: Cancelled = None) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of each candidate path in ``data``: 3 to ``max_prefix`` path bytes, then ``.nim``.

    ``.nim`` must be followed by a NUL, ``(`` or ``:``.  The spans are the
    ones the regular expression ``[\\x20-\\x7e\\x80-\\xff]{3,1024}?\\.nim(?=[\\x00(:])``
    finds, leftmost first and without overlap, but in linear time: each
    ``.nim`` is located with a substring search and its path is read
    backwards, instead of trying up to 1024 bytes from every position of a
    long printable run.  ``cancelled`` is polled every :data:`_POLL_HITS`
    occurrences of ``.nim``, also when none of them is a path, and stops the
    scan with :class:`~.errors.AnalysisCancelled`.
    """
    size = len(data)
    floor = 0  # the end of the previous span: spans never overlap
    hits = 0
    k = find_bytes(data, b".nim")  # windowed: one search over a whole region would hold the GIL to the next hit
    while k >= 0:
        hits += 1
        if hits % _POLL_HITS == 0 and cancelled is not None and cancelled():
            raise AnalysisCancelled("source path scan cancelled")
        after = k + 4
        if after < size and data[after] in _PATH_END:
            low = max(floor, k - max_prefix)
            start = k
            while start > low and data[start - 1] in _PATH_BYTES:
                start -= 1
            if k - start >= 3:
                yield start, after
                floor = after
                k = find_bytes(data, b".nim", after)
                continue
        k = find_bytes(data, b".nim", k + 1)


def _path_start(text: str) -> int:
    """Where the path in ``text`` (which ends in ``.nim``) starts, past any message words before it.

    Paths may contain spaces (``D:\\Work\\John Doe\\...``), so the path
    starts at the first space-separated word that contains a path separator
    and keeps every space after it; without such a word only the last word
    is the path (``in tables.nim``).
    """
    offset = 0
    for word in text.split(" "):
        if "/" in word or "\\" in word:
            return offset
        offset += len(word) + 1
    return text.rfind(" ") + 1


def _literal_characters(image: MemoryImage, data: bytes, base: int, start: int, end: int) -> int:
    """Where the path of the span ``(start, end)`` of ``data`` (mapped at ``base``) starts: past the header
    word of a string literal when the span begins inside one, else ``start``.

    The bytes right before a literal's characters are its header word,
    ``len | NIM_STRLIT_FLAG``, and its last bytes can be path bytes: on a
    big-endian image they are the low bytes of the length (``9`` for a
    literal of 57 characters), on a little-endian one the flag byte ``@``.
    The span begins inside a header (of one word, or two for NimStringV1)
    when an aligned word that ends within its first two words' worth of
    bytes has the flag set and a length of at most
    :data:`MAX_HEADER_LENGTH` whose characters cover the whole span, end in
    a NUL right after the claimed length and hold no other NUL from the
    span's end on.  At most two positions are checked per span.

    Without the length cap the first word of a plain C string path on a
    32-bit image (``C:\\A`` claims ``0x015C3A43`` characters) passed in a
    region large enough to hold that many bytes.  Without the NUL check a
    plain C string path right after a C string that ends in ``@`` passed on
    a big-endian image: the word ``@``, its NUL and ``/h`` claims 12136
    characters, the claimed terminator of a mostly zero region is a NUL,
    and the path lost ``/h``.  A literal's characters are NUL-free text (an
    assertion message that starts with a path, or the path alone), while a
    C string path's own terminator lies inside the claimed range.  The NUL
    search covers at most :data:`MAX_HEADER_LENGTH` bytes and stops at the
    first NUL; a word within the cap holds a NUL byte (its length bits from
    bit 17 up are zero), which lies before the span and after the previous
    one, so the searches of different spans do not overlap and the scan
    stays linear.
    """
    p = image.ptrsize
    flag = strlit_flag(p)
    order = "big" if image.big_endian else "little"
    size = len(data)
    for chars in range(start + 1, min(start + 2 * p, end - 4) + 1):
        word = chars - p
        if word < 0 or (base + word) % p:
            continue
        value = int.from_bytes(data[word:chars], order)
        length = value & ~flag
        nul = chars + length
        if (value & flag and length <= MAX_HEADER_LENGTH and end <= nul < size and data[nul] == 0
                and data.find(b"\0", end, nul) < 0):
            return chars
    return start


def find_source_paths(image: MemoryImage, extra: Iterable[Tuple[int, bytes]] = (), cancelled: Cancelled = None,
                      limit: int = MAX_SOURCE_PATHS) -> List[SourcePath]:
    """The first ``limit`` distinct ``.nim`` paths in the data regions (and in ``extra`` ``(address, bytes)``
    strings); the scan stops as soon as it has ``limit`` of them.

    A caller that must tell whether paths were left out asks for one more
    than it keeps (see :func:`~.recover.analyze`).  A path at the start of a
    string literal is read from the literal's first character on, whatever
    byte order the header word has (see :func:`_literal_characters`).
    """
    seen: Set[str] = set()
    found: List[SourcePath] = []
    if limit <= 0:
        return found

    def take(address: int, raw: bytes) -> None:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return
        text = text[max(text.rfind("'"), text.rfind('"'), text.rfind("\t")) + 1:]
        text = text[_path_start(text):]
        # a NimStringV2/V1 header of a little-endian image ends in the byte 0x40 ("@") right before the
        # characters (also where the header is not aligned, so _literal_characters does not see it)
        text = text.lstrip("@")
        if text in seen or len(text) < 5 or not _SAFE.match(text):
            return
        if text.startswith(".") and not text.startswith(("../", "..\\", "./", ".\\")):
            return
        seen.add(text)
        version_match = _VERSION.search(text)
        module = None
        normalized = text.replace("\\", "/")
        try:
            # a bare file name of a library module ("tables.nim") is looked up like a search-path name
            module = simplify(normalized, prefix="@p" if "/" not in normalized else None)
        except ParseError:
            module = None
        found.append(SourcePath(address + len(raw) - len(text.encode("utf-8")), text, module,
                                version_match.group(1) if version_match else None))

    for region in image.regions:
        data = region.data
        for count, (start, end) in enumerate(path_spans(data, cancelled=cancelled)):
            if count & 0x3FFF == 0 and cancelled is not None and cancelled():
                raise AnalysisCancelled("source path scan cancelled")
            start = _literal_characters(image, data, region.start, start, end)
            take(region.start + start, data[start:end])
            if len(found) >= limit:
                return found
    for address, raw in extra:
        if raw.endswith(b".nim"):
            take(address, raw)
            if len(found) >= limit:
                return found
    return found


def stdlib_version(paths: Sequence[SourcePath]) -> Optional[str]:
    """The compiler version the paths of the standard library reveal (the most frequent one)."""
    counts = {}
    for path in paths:
        if path.nim_version and path.module is not None and path.module.category == CATEGORY_STDLIB:
            counts[path.nim_version] = counts.get(path.nim_version, 0) + 1
    if not counts:
        return None
    return max(sorted(counts), key=lambda v: counts[v])
