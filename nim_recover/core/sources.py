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

__all__ = ["MAX_PATH", "SourcePath", "find_source_paths", "path_spans"]

#: Longest path accepted.
MAX_PATH = 1024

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


def path_spans(data: bytes, max_prefix: int = MAX_PATH) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of each candidate path in ``data``: 3 to ``max_prefix`` path bytes, then ``.nim``.

    ``.nim`` must be followed by a NUL, ``(`` or ``:``.  The spans are the
    ones the regular expression ``[\\x20-\\x7e\\x80-\\xff]{3,1024}?\\.nim(?=[\\x00(:])``
    finds, leftmost first and without overlap, but in linear time: each
    ``.nim`` is located with a substring search and its path is read
    backwards, instead of trying up to 1024 bytes from every position of a
    long printable run.
    """
    size = len(data)
    floor = 0  # the end of the previous span: spans never overlap
    k = find_bytes(data, b".nim")  # windowed: one search over a whole region would hold the GIL to the next hit
    while k >= 0:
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


def find_source_paths(image: MemoryImage, extra: Iterable[Tuple[int, bytes]] = (), cancelled: Cancelled = None,
                      limit: int = 10_000) -> List[SourcePath]:
    """The distinct ``.nim`` paths in the data regions (and in ``extra`` ``(address, bytes)`` strings)."""
    seen: Set[str] = set()
    found: List[SourcePath] = []

    def take(address: int, raw: bytes) -> None:
        if len(found) >= limit:
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return
        text = text[max(text.rfind("'"), text.rfind('"'), text.rfind("\t")) + 1:]
        text = text[_path_start(text):]
        # a NimStringV2/V1 header ends in the byte 0x40 ("@") right before the characters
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
        for count, (start, end) in enumerate(path_spans(region.data)):
            if count & 0x3FFF == 0 and cancelled is not None and cancelled():
                raise AnalysisCancelled("source path scan cancelled")
            take(region.start + start, region.data[start:end])
    for address, raw in extra:
        if raw.endswith(b".nim"):
            take(address, raw)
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
