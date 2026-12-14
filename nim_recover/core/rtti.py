"""Run-time type information names.

Where Nim leaves type names in a binary (``ccgtypes.nim``,
``genTypeInfo2Name``):

* **Nim 1.6 with ARC/ORC**: every object type's ``TNimTypeV2.name`` is the
  whole inheritance chain, most derived first, as one C string:
  ``|unknown.main.Dog:ObjectType|unknown.main.Animal:ObjectType|RootObj|``
  (``package.module.Type`` for user types, the bare name for ``system``
  types, a signature hash for generic instances).  ``of`` checks search
  these strings, so they are always present; the ``TNimTypeV2`` itself is
  filled in at run time.
* **Nim 2.x with ``-d:nimTypeNames``**: ``TNimTypeV2.name`` holds just the
  type, ``unknown.main.Dog:ObjectType``, in a statically initialised
  structure (destructor, size, align, depth, display, name, traceImpl,
  typeInfoV1, flags).
* **refc**: the ``TNimType`` has no name, but the symbol of the type
  information spells the type (``NTIdog58objecttype__...``; see
  :func:`~.demangle.decode_type_to_c`).

:func:`find_type_chains` finds the first kind, :func:`find_type_infos` the
second.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .errors import AnalysisCancelled, ParseError
from .image import MemoryImage

__all__ = [
    "KIND_CHAIN", "KIND_NAME", "MAX_TYPE_CHAINS", "MAX_TYPE_INFOS", "MAX_TYPE_NAME", "RttiName", "TypeInfo",
    "TypeRef", "find_type_chains", "find_type_infos", "parse_type_chain", "parse_type_name", "type_info_layout",
]

KIND_CHAIN = "chain"
KIND_NAME = "name"
#: Longest type name or chain accepted.
MAX_TYPE_NAME = 4096
#: Deepest inheritance chain accepted.
MAX_CHAIN = 64
#: Most type chains :func:`find_type_chains` returns.  Each one costs a few hundred bytes of Python objects, and a
#: crafted data section of 8-byte ``|a.b.c|`` strings would otherwise hold one for every 8 bytes it has.
MAX_TYPE_CHAINS = 200_000
#: Most type information records :func:`find_type_infos` returns.
MAX_TYPE_INFOS = 200_000

_HASH = re.compile(r"^(?:[A-Za-z0-8]|9[abc]){20,24}$")
_IDENT = r"[A-Za-z\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*"
_TYPE = re.compile(r"^" + _IDENT + r"(?::ObjectType)?$")
_QUALIFIED = re.compile(r"^(?P<package>[A-Za-z0-9_\x80-\U0010ffff.-]+?)\.(?P<module>" + _IDENT + r")\."
                        r"(?P<name>[^|\x00]+)$")
_PRINTABLE = re.compile(r"^[\x21-\x7e\x80-\U0010ffff]+$")

Cancelled = Optional[Callable[[], bool]]


@dataclass(frozen=True)
class TypeRef:
    """A type named in run-time type information.

    ``package`` and ``module`` are empty for types of the ``system`` module;
    ``hashed`` marks a generic instance the compiler only names by a hash.
    """

    name: str
    module: str = ""
    package: str = ""
    hashed: bool = False

    @property
    def is_object_type(self) -> bool:
        """The object type behind a ``ref object`` declaration (``Dog:ObjectType``)."""
        return self.name.endswith(":ObjectType")

    @property
    def short(self) -> str:
        """The name a programmer wrote (``Dog`` for ``Dog:ObjectType``)."""
        return self.name[:-len(":ObjectType")] if self.is_object_type else self.name

    @property
    def qualified(self) -> str:
        """``module.Type`` (``Type`` for system types and hashes)."""
        return f"{self.module}.{self.short}" if self.module else self.short


@dataclass(frozen=True)
class RttiName:
    """A type name string at ``address``; ``chain`` lists the types, most derived first.

    ``kind`` is :data:`KIND_CHAIN` (Nim 1.6 ``|...|`` strings) or
    :data:`KIND_NAME` (Nim 2 ``nimTypeNames``).  ``type_info`` is the address
    of the ``TNimTypeV2`` that points at it, when known.
    """

    address: int
    text: str
    chain: Tuple[TypeRef, ...]
    kind: str
    type_info: Optional[int] = None

    @property
    def type(self) -> TypeRef:
        return self.chain[0]


@dataclass(frozen=True)
class TypeInfo:
    """A statically initialised Nim 2 ``TNimTypeV2`` with a name (``-d:nimTypeNames``)."""

    address: int
    size: int
    align: int
    depth: int
    name: RttiName
    destructor: int
    trace: int
    display: int


def parse_type_name(text: str) -> TypeRef:
    """Parse one entry: ``pkg.module.Type``, a ``system`` type name, or a hash.

    Raises :class:`ParseError` if ``text`` is none of these.
    """
    if not text or len(text) > MAX_TYPE_NAME or not _PRINTABLE.match(text):
        raise ParseError(f"not a type name: {text[:40]!r}")
    # no group of the qualified form admits "|"; ruling it out first keeps the match linear (with a "|" in the
    # text the lazy package group and the greedy name group backtrack quadratically)
    match = _QUALIFIED.match(text) if "|" not in text else None
    if match is not None:
        return TypeRef(match.group("name"), match.group("module"), match.group("package"))
    if _HASH.match(text) and any(c.isdigit() for c in text) and any(c.isupper() for c in text):
        return TypeRef(text, hashed=True)
    if _TYPE.match(text):
        return TypeRef(text)
    raise ParseError(f"not a type name: {text[:40]!r}")


def parse_type_chain(text: str) -> Tuple[TypeRef, ...]:
    """Parse a Nim 1.6 ``|A|B|...|RootObj|`` chain; raises :class:`ParseError` if malformed."""
    if len(text) < 3 or len(text) > MAX_TYPE_NAME or not text.startswith("|") or not text.endswith("|"):
        raise ParseError("not a type chain")
    entries = text[1:-1].split("|")
    if len(entries) > MAX_CHAIN or any(not entry for entry in entries):
        raise ParseError("malformed type chain")
    return tuple(parse_type_name(entry) for entry in entries)


#: A maximal run of printable bytes.  Runs are matched whole and the NUL after them is checked separately: a
#: pattern ending in ``\x00`` would backtrack through a long run without a NUL from every start position.
_PRINTABLE_RUN = re.compile(rb"[\x21-\x7e\x80-\xff]+")
#: The rest of a printable run that reaches the end of a scan window.
_PRINTABLE_TAIL = re.compile(rb"[\x21-\x7e\x80-\xff]*")
#: Bytes one regular-expression call of :func:`_runs` examines.  One call over a whole region holds the GIL for
#: as long as it takes (0.67 s for 64 MiB of zeros).
_SCAN_WINDOW = 1 << 20
#: Most entries of the per-scan cache of type names (it is cleared when full).
_NAME_CACHE = 1 << 16


def _runs(data: bytes, cancelled: Cancelled) -> Iterator[Tuple[int, int]]:
    """``(start, end)`` of every match of ``_PRINTABLE_RUN.finditer(data)``, from calls that each examine about
    :data:`_SCAN_WINDOW` bytes.

    A run that reaches the end of a window is followed window by window
    with ``_PRINTABLE_TAIL`` and reported whole; the next window starts
    where it ends.  Anything else is exactly what one call over the whole
    buffer finds.  ``cancelled`` is polled once per window.
    """
    window = _SCAN_WINDOW
    size = len(data)
    position = 0
    while position < size:
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("type information scan cancelled")
        end = position + window
        if end >= size:
            for found in _PRINTABLE_RUN.finditer(data, position):
                yield found.span()
            return
        resume = end
        for found in _PRINTABLE_RUN.finditer(data, position, end):
            start, stop = found.span()
            if stop >= end:
                while True:  # the run reaches the end of the window: follow it
                    limit = min(size, stop + window)
                    stop = _PRINTABLE_TAIL.match(data, stop, limit).end()  # type: ignore[union-attr]
                    if stop < limit or limit >= size:
                        break
                yield start, stop
                resume = stop
                break
            yield start, stop
        position = resume


def _cstrings(image: MemoryImage, cancelled: Cancelled):
    """``(address, text)`` of every NUL-terminated run of 3 or more printable UTF-8 bytes in the data regions."""
    for region in image.regions:
        data = region.data
        for count, (start, end) in enumerate(_runs(data, cancelled)):
            if count & 0xFFFF == 0 and cancelled is not None and cancelled():
                raise AnalysisCancelled("type information scan cancelled")
            if not 3 <= end - start <= MAX_TYPE_NAME or end >= len(data) or data[end] != 0:
                continue
            try:
                yield region.start + start, data[start:end].decode("utf-8")
            except UnicodeDecodeError:
                continue


def find_type_chains(image: MemoryImage, cancelled: Cancelled = None,
                     max_chains: int = MAX_TYPE_CHAINS) -> List[RttiName]:
    """The Nim 1.6 ``|...|`` type chains in the data regions of ``image``, at most ``max_chains`` of them.

    The chain must be a whole C string.  Its last type is ``RootObj`` or the
    qualified (or hashed) root of the hierarchy; a chain of one type (an
    object without a base) must be qualified.  The limit counts the chains of
    all regions together.
    """
    found: List[RttiName] = []
    for address, text in _cstrings(image, cancelled):
        if not (text.startswith("|") and text.endswith("|")) or text.count("|") < 2:
            continue
        try:
            chain = parse_type_chain(text)
        except ParseError:
            continue
        root = chain[-1]
        if not (root.name == "RootObj" and len(chain) > 1 or root.module or root.hashed):
            continue
        found.append(RttiName(address, text, chain, KIND_CHAIN))
        if len(found) >= max_chains:
            return found
    return found


def type_info_layout(ptrsize: int) -> Dict[str, int]:
    """Field offsets of a Nim 2 ``TNimTypeV2`` with the ``name`` field (``nimTypeNames``)."""
    p = ptrsize
    return {"destructor": 0, "size": p, "align": 2 * p, "depth": 2 * p + 2, "display": 3 * p, "name": 4 * p,
            "traceImpl": 5 * p, "typeInfoV1": 6 * p, "flags": 7 * p, "end": 8 * p}


def _name_at(image: MemoryImage, address: int, cache: Dict[int, Optional[RttiName]]) -> Optional[RttiName]:
    if address in cache:
        return cache[address]
    result: Optional[RttiName] = None
    try:
        raw = image.cstring(address, MAX_TYPE_NAME)
        text = raw.decode("utf-8")
        result = RttiName(address, text, (parse_type_name(text),), KIND_NAME)
    except (ParseError, UnicodeDecodeError):
        result = None
    if len(cache) >= _NAME_CACHE:
        cache.clear()  # a pure memo: a crafted section can point at millions of distinct addresses
    cache[address] = result
    return result


def _code_or_null(image: MemoryImage, value: int) -> bool:
    return value == 0 or image.is_code(value) or not image.code_ranges


def find_type_infos(image: MemoryImage, cancelled: Cancelled = None,
                    max_infos: int = MAX_TYPE_INFOS) -> List[TypeInfo]:
    """Statically initialised ``TNimTypeV2`` structures with a type name (Nim 2, ``-d:nimTypeNames``).

    Every aligned word that points at a type name is taken as the ``name``
    field of a candidate; the candidate is kept when its other fields are
    plausible: a size of 1 byte to 256 MiB, a power-of-two alignment, a small
    depth, a display pointer into data (or none) and destructor/trace
    pointers into code (or none).
    """
    p = image.ptrsize
    layout = type_info_layout(p)
    names: Dict[int, Optional[RttiName]] = {}
    found: List[TypeInfo] = []
    for region in image.regions:
        words = image.words(region)
        base = region.start + (-region.start) % p
        for index, value in enumerate(words):
            if index & 0xFFF == 0 and cancelled is not None and cancelled():
                raise AnalysisCancelled("type information scan cancelled")
            if value == 0 or image.region_at(value) is None:
                continue
            name = _name_at(image, value, names)
            if name is None:
                continue
            start = base + index * p - layout["name"]
            info = _type_info_at(image, start, name, layout)
            if info is not None:
                found.append(info)
                if len(found) >= max_infos:
                    return found
    return found


def _type_info_at(image: MemoryImage, start: int, name: RttiName, layout: Dict[str, int]) -> Optional[TypeInfo]:
    p = image.ptrsize
    raw = image.try_read(start, layout["end"])
    if raw is None:
        return None
    order = "big" if image.big_endian else "little"

    def word(offset: int) -> int:
        return int.from_bytes(raw[offset:offset + p], order)

    size = word(layout["size"])
    align = int.from_bytes(raw[layout["align"]:layout["align"] + 2], order)
    depth = int.from_bytes(raw[layout["depth"]:layout["depth"] + 2], order)
    display = word(layout["display"])
    destructor = word(layout["destructor"])
    trace = word(layout["traceImpl"])
    flags = word(layout["flags"])
    if not 0 < size <= 1 << 28 or align not in (1, 2, 4, 8, 16, 32, 64, 128) or depth > 64 or flags > 0xFFFF:
        return None
    if display and image.region_at(display) is None:
        return None
    if not (_code_or_null(image, destructor) and _code_or_null(image, trace)):
        return None
    return TypeInfo(start, size, align, depth, RttiName(name.address, name.text, name.chain, KIND_NAME, start),
                    destructor, trace, display)


def chains_by_type(chains: Sequence[RttiName]) -> Dict[str, RttiName]:
    """The chains keyed by the qualified name of their most derived type."""
    return {chain.type.qualified: chain for chain in chains}
