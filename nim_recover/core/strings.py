"""Recognizers for Nim string literals in data sections.

Nim lays a string literal out in one of two ways, depending on the memory
management (``nimbase.h`` and ``ccgliterals.nim``):

* **NimStringV1** (``--mm:refc``, the default up to Nim 1.6):
  ``struct { TGenericSeq Sup; NIM_CHAR data[len + 1]; }`` where
  ``TGenericSeq`` is ``{NI len; NI reserved;}`` and ``reserved`` is
  ``len | NIM_STRLIT_FLAG``.  Code refers to the literal through a
  ``NimStringDesc*``.
* **NimStringV2** (``--mm:arc``/``orc``, the default from Nim 2.0):
  a payload ``struct { NI cap; NIM_CHAR data[len + 1]; }`` with ``cap`` =
  ``len | NIM_STRLIT_FLAG``, and a ``NimStringV2`` value ``{NI len;
  NimStrPayload* p;}`` that points at it (a constant in data, or built in
  registers by the code).

``NIM_STRLIT_FLAG`` is bit 62 of a 64-bit ``NI`` and bit 30 of a 32-bit one,
so a literal's header word is the length with exactly that bit added, and the
characters end with a NUL right after ``len`` bytes.  :func:`scan_strings`
finds every aligned header word of that shape whose NUL is in place, decides
which layout the binary uses (all literals of a program use the same one),
and links ``NimStringV2`` constants to their payloads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .errors import AnalysisCancelled, LimitError
from .image import MemoryImage, Region

__all__ = [
    "KIND_V1", "KIND_V2", "MAX_LITERAL", "MAX_STRINGS", "NimString", "NimStringRef", "StringScan", "describe_value",
    "is_text", "scan_strings", "strlit_flag",
]

KIND_V1 = "v1"
KIND_V2 = "v2"
#: Longest literal accepted (a ``staticRead`` payload can be large).
MAX_LITERAL = 1 << 26
#: Hard cap on the literals one scan reports.
MAX_STRINGS = 1_000_000
#: A binary is taken to use NimStringV1 when at least this share of the candidates has a V1 header.
_V1_SHARE = 0.5

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


def strlit_flag(ptrsize: int) -> int:
    """``NIM_STRLIT_FLAG`` for a pointer (``NI``) size of 4 or 8 bytes."""
    return 1 << (8 * ptrsize - 2)


@dataclass(frozen=True)
class NimString:
    """One string literal.

    ``address`` is where the literal object starts: the ``TGenericSeq``
    header of a NimStringV1 literal or the ``cap`` word of a NimStringV2
    payload.  ``value`` holds the ``length`` characters (without the
    terminating NUL).  ``refs`` are the addresses of ``NimStringV2``
    constants that point at a V2 payload.
    """

    kind: str
    address: int
    length: int
    value: bytes
    ptrsize: int
    refs: Tuple[int, ...] = ()

    @property
    def header_size(self) -> int:
        return 2 * self.ptrsize if self.kind == KIND_V1 else self.ptrsize

    @property
    def data_address(self) -> int:
        return self.address + self.header_size

    @property
    def end(self) -> int:
        """One past the terminating NUL."""
        return self.data_address + self.length + 1

    @property
    def text(self) -> str:
        return describe_value(self.value)


@dataclass(frozen=True)
class NimStringRef:
    """A ``NimStringV2`` constant ``{len, p}`` at ``address`` whose ``p`` is ``payload``."""

    address: int
    length: int
    payload: int


@dataclass(frozen=True)
class StringScan:
    """The outcome of :func:`scan_strings`.

    ``kind`` is :data:`KIND_V1`, :data:`KIND_V2` or ``""`` when no literal
    was found; ``v1_candidates`` and ``candidates`` are the evidence the
    layout was chosen from; ``truncated`` is set when a cap was hit.
    """

    kind: str
    strings: Tuple[NimString, ...]
    refs: Tuple[NimStringRef, ...]
    candidates: int
    v1_candidates: int
    truncated: bool = False

    def by_address(self) -> Dict[int, NimString]:
        return {s.address: s for s in self.strings}

    def plausible(self) -> int:
        """The literals of 3 or more characters that are text (:func:`is_text`), plus those a ``NimStringV2``
        constant points at.

        These are the evidence for a Nim binary: almost every literal of a
        Nim program is text, while the layout matches by chance in the data
        of other programs (a size word that happens to carry bit 62 or 30 and
        a zero byte at the right distance) hold binary data or a single
        character.
        """
        return sum(1 for item in self.strings if item.refs or _is_text_literal(item))


_CONTROL_BYTES = bytes(b for b in range(0x20) if b not in (0x09, 0x0A, 0x0D)) + b"\x7f"
_CONTINUATION_BYTES = bytes(range(0x80, 0xC0))


def is_text(value: bytes) -> bool:
    """True if ``value`` is UTF-8 with at most one control character per eight (tab, CR and LF are text)."""
    if not value:
        return False
    try:
        value.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # control characters are ASCII, so they can be counted on the bytes; continuation bytes are not characters
    controls = len(value) - len(value.translate(None, _CONTROL_BYTES))
    characters = len(value.translate(None, _CONTINUATION_BYTES))
    return controls * 8 <= characters


#: How :func:`describe_value` writes the ASCII control characters and the backslash.
_TEXT_ESCAPES = {**{code: f"\\x{code:02x}" for code in [*range(0x20), 0x7F]},
                 0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t", 0x5C: "\\\\"}
#: ... and every byte outside a UTF-8 sequence, applied to the bytes read as Latin-1.
_BYTE_ESCAPES = {**_TEXT_ESCAPES, **{code: f"\\x{code:02x}" for code in range(0x80, 0x100)}}
#: One well-formed UTF-8 sequence of two to four bytes (the table of well-formed sequences in the Unicode standard).
_UTF8_SEQUENCE = re.compile(rb"[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
                            rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}"
                            rb"|\xf4[\x80-\x8f][\x80-\xbf]{2}")


def describe_value(value: bytes, limit: int = 0) -> str:
    """``value`` as text: UTF-8 where valid, other bytes as escapes (``\\n``, ``\\xNN``); cut at ``limit`` if set.

    A backslash is written ``\\\\``, so every escape can be told from the
    text.  The work is done by the codecs, ``str.translate`` and a regular
    expression rather than byte by byte in Python: a literal can be tens of
    megabytes (``staticRead``).
    """
    if limit and len(value) > limit:
        value = value[:limit]
    value = bytes(value)
    try:
        return value.decode("utf-8").translate(_TEXT_ESCAPES)
    except UnicodeDecodeError:
        pass
    out: List[str] = []
    pos = 0
    for match in _UTF8_SEQUENCE.finditer(value):
        if match.start() > pos:
            out.append(value[pos:match.start()].decode("latin-1").translate(_BYTE_ESCAPES))
        out.append(match.group().decode("utf-8"))
        pos = match.end()
    out.append(value[pos:].decode("latin-1").translate(_BYTE_ESCAPES))
    return "".join(out)


@dataclass(frozen=True)
class _Candidate:
    word: int          # address of the word holding len | NIM_STRLIT_FLAG
    length: int
    v1: bool           # the word before it holds len (a TGenericSeq header)


def _markers(image: MemoryImage) -> Tuple[bytes, int]:
    """The byte pattern of a flagged word with a small length, and its offset inside the word."""
    if image.ptrsize == 8:
        return (b"\x40\x00\x00\x00", 0) if image.big_endian else (b"\x00\x00\x00\x40", 4)
    return (b"\x40", 0) if image.big_endian else (b"\x40", 3)


def _candidates(image: MemoryImage, region: Region, max_length: int, cancelled: Cancelled) -> List[_Candidate]:
    p = image.ptrsize
    marker, offset = _markers(image)
    flag = strlit_flag(p)
    data = region.data
    found: List[_Candidate] = []
    pos = data.find(marker, offset)
    count = 0
    while pos >= 0:
        count += 1
        if count & 0xFFFF == 0 and cancelled is not None and cancelled():
            raise AnalysisCancelled("string scan cancelled")
        start = pos - offset
        if start >= 0 and (region.start + start) % p == 0 and start + p <= len(data):
            value = int.from_bytes(data[start:start + p], "big" if image.big_endian else "little")
            length = value & ~flag
            if value & flag and length <= max_length:
                data_start = start + p
                nul = data_start + length
                if nul < len(data) and data[nul] == 0:
                    v1 = start >= p and int.from_bytes(data[start - p:start], "big" if image.big_endian
                                                       else "little") == length
                    found.append(_Candidate(region.start + start, length, v1))
        pos = data.find(marker, pos + 1)
    return found


def _is_text_literal(item: NimString) -> bool:
    return item.length >= 3 and is_text(item.value)


def _resolve_overlaps(strings: List[NimString]) -> List[NimString]:
    """Drop literals that start inside the characters of an earlier one.

    The earlier one loses instead when it holds binary data and the later
    one is text: a size word that merely looks like a literal header can
    claim megabytes, and would otherwise hide every genuine literal there.
    """
    kept: List[NimString] = []
    for item in sorted(strings, key=lambda s: s.address):
        if kept and item.address < kept[-1].end:
            if _is_text_literal(kept[-1]) or not _is_text_literal(item):
                continue
            kept.pop()  # what ended before the binary "literal" started cannot overlap the text literal
        kept.append(item)
    return kept


def _find_refs(image: MemoryImage, payloads: Dict[int, NimString], cancelled: Cancelled) -> Dict[int, List[int]]:
    """``payload address -> [addresses of NimStringV2 {len, p} constants]`` found in the data regions."""
    refs: Dict[int, List[int]] = {}
    if not payloads:
        return refs
    p = image.ptrsize
    targets: Set[int] = set(payloads)
    for region in image.regions:
        words = image.words(region)
        base = region.start + (-region.start) % p
        for index, value in enumerate(words):
            if value in targets and index > 0 and words[index - 1] == payloads[value].length:
                refs.setdefault(value, []).append(base + (index - 1) * p)
            if index & 0x3FFFF == 0 and index and cancelled is not None and cancelled():
                raise AnalysisCancelled("string scan cancelled")
    return refs


def scan_strings(image: MemoryImage, *, kind: Optional[str] = None, max_length: int = MAX_LITERAL,
                 max_strings: int = MAX_STRINGS, min_length: int = 1, progress: Progress = None,
                 cancelled: Cancelled = None) -> StringScan:
    """Find the Nim string literals in the regions of ``image``.

    ``kind`` forces the layout (:data:`KIND_V1` or :data:`KIND_V2`); by
    default it is chosen from the candidates.  Literals shorter than
    ``min_length`` are only reported when a ``NimStringV2`` constant refers
    to them (an empty literal is indistinguishable from a stray ``2.0``).
    Raises :class:`LimitError` for nonsensical limits.
    """
    if max_length < 0 or max_strings < 0 or min_length < 0:
        raise LimitError("limits must not be negative")
    candidates: List[_Candidate] = []
    for index, region in enumerate(image.regions):
        if progress is not None:
            progress(f"Scanning for string literals ({index + 1}/{len(image.regions)} regions)")
        candidates.extend(_candidates(image, region, max_length, cancelled))
    v1_count = sum(1 for c in candidates if c.v1 and c.length > 0)
    nonempty = sum(1 for c in candidates if c.length > 0)
    if kind is None:
        if not nonempty:
            kind = ""
        else:
            kind = KIND_V1 if v1_count >= 3 and v1_count >= _V1_SHARE * nonempty else KIND_V2
    p = image.ptrsize
    strings: List[NimString] = []
    truncated = False
    for candidate in candidates:
        if kind == KIND_V1:
            if not candidate.v1:
                continue
            address = candidate.word - p
        else:
            address = candidate.word
        data_address = candidate.word + p
        value = image.try_read(data_address, candidate.length)
        if value is None:
            continue
        strings.append(NimString(kind or KIND_V2, address, candidate.length, value, p))
    strings = _resolve_overlaps(strings)
    refs: Dict[int, List[int]] = {}
    if kind == KIND_V2:
        if progress is not None:
            progress("Linking NimStringV2 constants to their payloads")
        refs = _find_refs(image, {s.address: s for s in strings}, cancelled)
    result: List[NimString] = []
    all_refs: List[NimStringRef] = []
    for item in strings:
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


def strings_in(scan: StringScan, addresses: Sequence[int]) -> List[NimString]:
    """The literals of ``scan`` that start at one of ``addresses`` (in that order, unknown ones skipped)."""
    table = scan.by_address()
    return [table[a] for a in addresses if a in table]
