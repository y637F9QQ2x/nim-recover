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
from types import MappingProxyType
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .errors import AnalysisCancelled, LimitError
from .image import MemoryImage, Region, find_bytes

__all__ = [
    "KIND_V1", "KIND_V2", "MAX_CANDIDATES", "MAX_LITERAL", "MAX_OVERLAP_CHECK_BYTES", "MAX_STRINGS", "NimString",
    "NimStringRef", "StringScan", "describe_value", "is_text", "scan_strings", "strlit_flag",
]

KIND_V1 = "v1"
KIND_V2 = "v2"
#: Longest literal accepted (a ``staticRead`` payload can be large): 64 MiB; 16 MiB - 1 for 32-bit builds, whose
#: header words are found by their top byte ``0x40`` (a length of up to 24 bits).
MAX_LITERAL = 1 << 26
#: Longest literal of a 32-bit build.
_MAX_LITERAL_32 = (1 << 24) - 1
#: Hard cap on the literals one scan reports.
MAX_STRINGS = 1_000_000
#: Hard cap on the header-word candidates one scan collects (a region of ``2.0`` doubles makes every word one);
#: a scan also stops at ``4 * max_strings + 4096`` of them.
MAX_CANDIDATES = 4_000_000
#: Bytes the overlap resolution of one scan may examine with :func:`is_text` (each literal is examined at most
#: once; the bytes are read for the check and dropped).
MAX_OVERLAP_CHECK_BYTES = 1 << 28
#: Characters one ``str.translate`` call, and bytes one regular-expression call, of :func:`describe_value` covers:
#: translating with multi-character replacements gets slower than linear on long text.
_DESCRIBE_WINDOW = 1 << 16
#: Longest well-formed UTF-8 sequence.
_UTF8_LONGEST = 4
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
_TEXT_ESCAPES = MappingProxyType({**{code: f"\\x{code:02x}" for code in [*range(0x20), 0x7F]},
                                  0x0A: "\\n", 0x0D: "\\r", 0x09: "\\t", 0x5C: "\\\\"})
#: ... and every byte outside a UTF-8 sequence, applied to the bytes read as Latin-1.
_BYTE_ESCAPES = MappingProxyType({**_TEXT_ESCAPES, **{code: f"\\x{code:02x}" for code in range(0x80, 0x100)}})
#: One well-formed UTF-8 sequence of two to four bytes (the table of well-formed sequences in the Unicode standard).
_UTF8_SEQUENCE = re.compile(rb"[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
                            rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}"
                            rb"|\xf4[\x80-\x8f][\x80-\xbf]{2}")


def _poll(cancelled: Cancelled) -> None:
    if cancelled is not None and cancelled():
        raise AnalysisCancelled("describing a string literal was cancelled")


def _translate(text: str, table, cancelled: Cancelled = None) -> str:
    """``text.translate(table)`` in slices of :data:`_DESCRIBE_WINDOW` characters (linear in the length).

    The tables map single code points, so a slice may end anywhere.
    ``cancelled`` is polled before every slice after the first.
    """
    window = _DESCRIBE_WINDOW
    pieces = []
    for i in range(0, len(text), window):
        if i:
            _poll(cancelled)
        pieces.append(text[i:i + window].translate(table))
    return "".join(pieces)


def _utf8_sequences(value: bytes) -> Iterator["re.Match[bytes]"]:
    """``_UTF8_SEQUENCE.finditer(value)``, from searches that each cover :data:`_DESCRIBE_WINDOW` start positions.

    Each search also sees the three bytes after its window (the longest
    sequence is four bytes), so a sequence that starts in the window is
    found whole, exactly as one search over the whole buffer finds it.
    """
    size = len(value)
    window = _DESCRIBE_WINDOW
    position = 0
    while position < size:
        end = position + window
        if end >= size:
            yield from _UTF8_SEQUENCE.finditer(value, position)
            return
        resume = end
        for match in _UTF8_SEQUENCE.finditer(value, position, min(size, end + _UTF8_LONGEST - 1)):
            if match.start() >= end:
                break  # found again, whole, by the next window
            yield match
            resume = max(end, match.end())
        position = resume


def describe_value(value: bytes, limit: int = 0, *, cancelled: Cancelled = None) -> str:
    """``value`` as text: UTF-8 where valid, other bytes as escapes (``\\n``, ``\\xNN``); cut at ``limit`` if set.

    A backslash is written ``\\\\``, so every escape can be told from the
    text.  The work is done by the codecs, ``str.translate`` and a regular
    expression rather than byte by byte in Python: a literal can be tens of
    megabytes (``staticRead``).  Both run on slices of a bounded length, so
    the time grows linearly with the literal and no single call holds the
    interpreter for long.  ``cancelled`` is polled after about every
    :data:`_DESCRIBE_WINDOW` bytes and stops the work with
    :class:`~.errors.AnalysisCancelled` (a short literal is never polled).
    """
    if limit and len(value) > limit:
        value = value[:limit]
    value = bytes(value)
    try:
        return _translate(value.decode("utf-8"), _TEXT_ESCAPES, cancelled)
    except UnicodeDecodeError:
        pass
    out: List[str] = []
    pos = 0
    poll_at = _DESCRIBE_WINDOW  # the Python loop over the sequences is the slow part: poll as it advances
    for match in _utf8_sequences(value):
        start = match.start()
        if start > pos:
            out.append(_translate(value[pos:start].decode("latin-1"), _BYTE_ESCAPES, cancelled))
        out.append(match.group().decode("utf-8"))
        pos = match.end()
        if pos >= poll_at:
            _poll(cancelled)
            poll_at = pos + _DESCRIBE_WINDOW
    out.append(_translate(value[pos:].decode("latin-1"), _BYTE_ESCAPES, cancelled))
    return "".join(out)


#: A header-word candidate: ``(address of the word holding len | NIM_STRLIT_FLAG, len, v1)`` where ``v1`` says
#: that the word before it holds ``len`` (a ``TGenericSeq`` header).
_Candidate = Tuple[int, int, bool]
#: A literal before its characters are read: ``(address, length)``.
_Span = Tuple[int, int]


def _markers(image: MemoryImage) -> Tuple[bytes, int]:
    """The byte pattern of a flagged word with a small length, and its offset inside the word."""
    if image.ptrsize == 8:
        return (b"\x40\x00\x00\x00", 0) if image.big_endian else (b"\x00\x00\x00\x40", 4)
    return (b"\x40", 0) if image.big_endian else (b"\x40", 3)


def _candidates(image: MemoryImage, region: Region, max_length: int, cancelled: Cancelled,
                limit: int) -> Tuple[List[_Candidate], bool]:
    """The candidates of ``region`` (at most ``limit``), and whether more were left out."""
    p = image.ptrsize
    marker, offset = _markers(image)
    flag = strlit_flag(p)
    data = region.data
    order = "big" if image.big_endian else "little"
    found: List[_Candidate] = []
    pos = find_bytes(data, marker, offset)
    count = 0
    while pos >= 0:
        count += 1
        if count & 0xFFFF == 0 and cancelled is not None and cancelled():
            raise AnalysisCancelled("string scan cancelled")
        start = pos - offset
        if start >= 0 and (region.start + start) % p == 0 and start + p <= len(data):
            value = int.from_bytes(data[start:start + p], order)
            length = value & ~flag
            if value & flag and length <= max_length:
                data_start = start + p
                nul = data_start + length
                if nul < len(data) and data[nul] == 0:
                    if len(found) >= limit:
                        return found, True
                    v1 = start >= p and int.from_bytes(data[start - p:start], order) == length
                    found.append((region.start + start, length, v1))
        pos = find_bytes(data, marker, pos + 1)
    return found, False


def _is_text_literal(item: NimString) -> bool:
    return item.length >= 3 and is_text(item.value)


class _OverlapState:
    """The text verdicts of one overlap resolution: each literal is examined at most once, within a budget."""

    def __init__(self, image: MemoryImage, header_size: int) -> None:
        self.image = image
        self.header_size = header_size
        self.verdicts: Dict[int, bool] = {}
        self.spent = 0
        self.exhausted = False

    def is_text(self, span: _Span) -> Optional[bool]:
        """Whether the literal ``span`` is text of 3 or more characters; ``None`` when the budget does not allow
        the check."""
        address, length = span
        if length < 3:
            return False
        verdict = self.verdicts.get(address)
        if verdict is None:
            if self.spent + length > MAX_OVERLAP_CHECK_BYTES:
                self.exhausted = True
                return None
            self.spent += length
            verdict = is_text(self.image.read(address + self.header_size, length))
            self.verdicts[address] = verdict
        return verdict


def _resolve_overlaps(image: MemoryImage, spans: List[_Span], header_size: int,
                      cancelled: Cancelled) -> Tuple[List[_Span], bool]:
    """Drop literals that start inside the characters of an earlier one; returns the rest and whether the
    budget of :data:`MAX_OVERLAP_CHECK_BYTES` ran out.

    The earlier one loses instead when it holds binary data and the later
    one is text: a size word that merely looks like a literal header can
    claim megabytes, and would otherwise hide every genuine literal there.
    Only the literals that overlap are read, each once; when the budget
    does not allow a check, the earlier literal stays and the later one is
    dropped.
    """
    state = _OverlapState(image, header_size)
    kept: List[_Span] = []
    for index, span in enumerate(sorted(spans)):
        if index and index & 0xFFF == 0 and cancelled is not None and cancelled():
            raise AnalysisCancelled("string scan cancelled")
        if kept:
            last_address, last_length = kept[-1]
            if span[0] < last_address + header_size + last_length + 1:
                if state.is_text(kept[-1]) is not False:
                    continue  # text (or not checked): the earlier literal stays
                if state.is_text(span) is not True:
                    continue
                kept.pop()  # what ended before the binary "literal" started cannot overlap the text literal
        kept.append(span)
    return kept, state.exhausted


def _find_refs(image: MemoryImage, payloads: Dict[int, int], cancelled: Cancelled,
               limit: int) -> Tuple[Dict[int, List[int]], bool]:
    """``payload address -> [addresses of NimStringV2 {len, p} constants]`` found in the data regions.

    ``payloads`` maps the address of each payload to its length.  At most
    ``limit`` constants are collected; the flag is set when that cap was hit.
    """
    refs: Dict[int, List[int]] = {}
    if not payloads:
        return refs, False
    p = image.ptrsize
    targets: Set[int] = set(payloads)
    count = 0
    for region in image.regions:
        words = image.words(region)
        base = region.start + (-region.start) % p
        for index, value in enumerate(words):
            if value in targets and index > 0 and words[index - 1] == payloads[value]:
                if count >= limit:
                    return refs, True
                refs.setdefault(value, []).append(base + (index - 1) * p)
                count += 1
            if index & 0x3FFFF == 0 and index and cancelled is not None and cancelled():
                raise AnalysisCancelled("string scan cancelled")
    return refs, False


def scan_strings(image: MemoryImage, *, kind: Optional[str] = None, max_length: int = MAX_LITERAL,
                 max_strings: int = MAX_STRINGS, min_length: int = 1, progress: Progress = None,
                 cancelled: Cancelled = None) -> StringScan:
    """Find the Nim string literals in the regions of ``image``.

    ``kind`` forces the layout (:data:`KIND_V1` or :data:`KIND_V2`); by
    default it is chosen from the candidates.  Literals shorter than
    ``min_length`` are only reported when a ``NimStringV2`` constant refers
    to them (an empty literal is indistinguishable from a stray ``2.0``).
    The literals of a 32-bit build are at most 16 MiB - 1 bytes long.
    Raises :class:`LimitError` for nonsensical limits.

    The scan collects at most ``min(MAX_CANDIDATES, 4 * max_strings + 4096)``
    header words and resolves overlapping literals before it reads any
    characters, and links at most as many ``NimStringV2`` constants;
    ``truncated`` is set when one of its caps was reached.
    """
    if max_length < 0 or max_strings < 0 or min_length < 0:
        raise LimitError("limits must not be negative")
    if image.ptrsize == 4:
        max_length = min(max_length, _MAX_LITERAL_32)
    limit = min(MAX_CANDIDATES, 4 * max_strings + 4096)
    truncated = False
    candidates: List[_Candidate] = []
    for index, region in enumerate(image.regions):
        if progress is not None:
            progress(f"Scanning for string literals ({index + 1}/{len(image.regions)} regions)")
        found, full = _candidates(image, region, max_length, cancelled, limit - len(candidates))
        candidates.extend(found)
        if full:
            truncated = True
            break
    v1_count = sum(1 for _word, length, v1 in candidates if v1 and length > 0)
    nonempty = sum(1 for _word, length, _v1 in candidates if length > 0)
    if kind is None:
        if not nonempty:
            kind = ""
        else:
            kind = KIND_V1 if v1_count >= 3 and v1_count >= _V1_SHARE * nonempty else KIND_V2
    p = image.ptrsize
    header_size = 2 * p if kind == KIND_V1 else p
    spans: List[_Span] = []
    for word, length, v1 in candidates:
        if kind == KIND_V1 and not v1:
            continue
        address = word - p if kind == KIND_V1 else word
        if image.contains(word + p, length):
            spans.append((address, length))
    del candidates
    kept, exhausted = _resolve_overlaps(image, spans, header_size, cancelled)
    truncated = truncated or exhausted
    refs: Dict[int, List[int]] = {}
    if kind == KIND_V2:
        if progress is not None:
            progress("Linking NimStringV2 constants to their payloads")
        refs, refs_full = _find_refs(image, dict(kept), cancelled, limit)
        truncated = truncated or refs_full
    result: List[NimString] = []
    all_refs: List[NimStringRef] = []
    for index, (address, length) in enumerate(kept):
        if index and index & 0xFFF == 0 and cancelled is not None and cancelled():
            raise AnalysisCancelled("string scan cancelled")
        found_refs = tuple(sorted(refs.get(address, ())))
        if length < min_length and not found_refs:
            continue
        if len(result) >= max_strings:
            truncated = True
            break
        value = image.read(address + header_size, length)
        result.append(NimString(kind or KIND_V2, address, length, value, p, found_refs))
        all_refs.extend(NimStringRef(ref, length, address) for ref in found_refs)
    return StringScan(kind, tuple(result), tuple(sorted(all_refs, key=lambda r: r.address)), nonempty, v1_count,
                      truncated)


def strings_in(scan: StringScan, addresses: Sequence[int]) -> List[NimString]:
    """The literals of ``scan`` that start at one of ``addresses`` (in that order, unknown ones skipped)."""
    table = scan.by_address()
    return [table[a] for a in addresses if a in table]
