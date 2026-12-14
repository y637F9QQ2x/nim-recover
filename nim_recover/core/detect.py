"""Deciding whether a binary was produced by the Nim compiler, and what the evidence says about the build.

The evidence and its weights:

* symbols (when the binary keeps them): the generated entry points
  (``NimMain``, ``NimMainModule``, ``PreMainInner``), module initialisation
  procedures, runtime procedures called by their plain names, Nim-mangled
  procedure names and type information / literal symbols;
* strings the runtime always contains (``fatal.nim``, ``sysFatal``, the
  ``SIGSEGV: Illegal storage access`` message, the ``...Defect`` names);
* the string literal layouts of :mod:`.strings` and the type chains of
  :mod:`.rtti`, which also work on stripped binaries.

:func:`build_hints` derives what can be said about the compiler version, the
memory management and the backend from the same data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .demangle import (KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_LITERAL, KIND_MAIN, KIND_MARKER, KIND_PROC,
                       KIND_RTTI, KIND_RUNTIME, SCHEME_HASH, SCHEME_ITANIUM, SCHEME_V16, SCHEME_V160, SCHEME_V24,
                       NimSymbol)
from .errors import AnalysisCancelled
from .image import MemoryImage, find_bytes
from .modulename import STYLE_DIGITS

__all__ = ["MARKERS", "THRESHOLD", "BuildHints", "Detection", "build_hints", "detect", "find_markers"]

#: Strings the Nim runtime leaves in every program, with their weight.
MARKERS: Tuple[Tuple[bytes, float], ...] = (
    (b"fatal.nim", 4.0),
    (b"sysFatal", 3.0),
    (b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)", 4.0),
    (b"Error: unhandled exception: ", 3.0),
    (b"No stack traceback available", 3.0),
    (b"Traceback (most recent call last)", 2.0),
    (b"NilAccessDefect", 2.0),
    (b"ObjectConversionDefect", 2.0),
    (b"OverflowDefect", 2.0),
    (b"IndexDefect", 2.0),
    (b"RangeDefect", 2.0),
    (b"AssertionDefect", 2.0),
    (b"FieldDefect", 2.0),
    (b"index out of bounds, the container is empty", 2.0),
    (b"over- or underflow", 2.0),
    (b"value out of range", 1.5),
    (b"cannot dispatch; dispatcher is nil", 2.0),
    (b"invalid object conversion", 1.0),
    (b"unknown OS error", 1.0),
    (b"SIGABRT: Abnormal termination.", 1.0),
    (b"SIGFPE: Arithmetic error.", 1.0),
    (b"SIGILL: Illegal operation.", 1.0),
    (b"SIGINT: Interrupted by Ctrl-C.", 1.0),
)
#: Score from which a binary is reported as a Nim binary.
THRESHOLD = 10.0
#: The entry points the compiler generates (``--nimMainPrefix`` puts one prefix in front of all of them).
_MAIN_SUFFIXES = ("NimMainModule", "NimMainInner", "NimMain", "PreMainInner", "PreMain", "NimDestroyGlobals")
#: Entry points that other programs do not name their functions after (unlike ``PreMain``).
_DISTINCTIVE_MAINS = frozenset({"NimMain", "NimMainInner", "NimMainModule", "NimDestroyGlobals"})
#: The marker that only debug builds (stack traces on) contain.
_TRACEBACK = b"Traceback (most recent call last)"
_NIM_VERSION_DIR = re.compile(r"(?:^|/)[Nn]im-(\d+\.\d+(?:\.\d+)?)(?:/|$)")


@dataclass(frozen=True)
class Detection:
    """``is_nim`` when ``score`` reaches :data:`THRESHOLD`; ``evidence`` explains the score."""

    is_nim: bool
    score: float
    evidence: Tuple[str, ...]
    markers: Tuple[str, ...] = ()

    @property
    def confidence(self) -> float:
        """The score scaled to 0..1 (1 from three times the threshold)."""
        return min(1.0, self.score / (3 * THRESHOLD))


@dataclass(frozen=True)
class BuildHints:
    """What the binary reveals about its build; every field may be unknown (``None``/empty)."""

    nim_version: Optional[str] = None
    version_range: str = ""
    memory: str = ""
    backend: str = ""
    debug_info: bool = False
    stack_traces: bool = False
    style: Optional[str] = None
    reasons: Tuple[str, ...] = ()


def _main_points(names: Iterable[str]) -> float:
    """Full weight for a ``NimMain``-style name or two entry points with one prefix; little for a lone ``PreMain``.

    A Nim program has all of them (``NimMain``, ``NimMainInner``,
    ``NimMainModule``, ``PreMain``, ``PreMainInner``); a C function called
    ``doPreMain`` or ``PreMain`` alone is no evidence for Nim.
    """
    families: Dict[str, Set[str]] = {}
    for name in names:
        suffix = next((s for s in _MAIN_SUFFIXES if name.endswith(s)), None)
        if suffix is not None:
            families.setdefault(name[:-len(suffix)], set()).add(suffix)
    if any(len(found) >= 2 or found & _DISTINCTIVE_MAINS for found in families.values()):
        return 10.0
    return 3.0


def find_markers(image: MemoryImage, cancelled: Optional[Callable[[], bool]] = None) -> List[bytes]:
    """The :data:`MARKERS` that occur in the data regions of ``image``.

    ``cancelled`` is polled before each search of a region and stops the scan
    with :class:`~.errors.AnalysisCancelled`.
    """
    found = []
    for marker, _weight in MARKERS:
        for region in image.regions:
            if cancelled is not None and cancelled():
                raise AnalysisCancelled("marker scan cancelled")
            if find_bytes(region.data, marker) >= 0:
                found.append(marker)
                break
    return found


def detect(symbols: Sequence[NimSymbol], markers: Sequence[bytes] = (), literals: int = 0, chains: int = 0,
           type_infos: int = 0) -> Detection:
    """Score the evidence: demangled ``symbols``, found ``markers``, literal, chain and type-info counts.

    ``literals`` should count plausible literals only (see
    :meth:`~.strings.StringScan.plausible`): the literal layouts alone also
    match binary data in large programs that were not written in Nim.
    """
    score = 0.0
    evidence: List[str] = []
    kinds: Dict[str, int] = {}
    for symbol in symbols:
        kinds[symbol.kind] = kinds.get(symbol.kind, 0) + 1

    def add(points: float, text: str) -> None:
        nonlocal score
        if points > 0:
            score += points
            evidence.append(f"{text} (+{points:g})")

    mains = sorted({s.name for s in symbols if s.kind == KIND_MAIN})
    if mains:
        add(_main_points(mains), f"generated entry points: {', '.join(mains[:5])}")
    inits = kinds.get(KIND_INIT, 0) + kinds.get(KIND_DATINIT, 0) + kinds.get(KIND_HCRINIT, 0)
    if inits:
        add(min(15.0, 3.0 * inits), f"{inits} module initialisation procedures")
    procs = kinds.get(KIND_PROC, 0)
    if procs:
        add(min(20.0, 0.2 * procs), f"{procs} Nim-mangled procedure or variable names")
    runtime = kinds.get(KIND_RUNTIME, 0)
    if runtime:
        add(min(10.0, 0.5 * runtime), f"{runtime} Nim runtime procedures")
    generated = kinds.get(KIND_RTTI, 0) + kinds.get(KIND_LITERAL, 0) + kinds.get(KIND_MARKER, 0)
    if generated:
        add(min(10.0, 0.5 * generated), f"{generated} type information, literal or GC marker symbols")
    weights = dict(MARKERS)
    marker_points = sum(weights.get(m, 0.0) for m in markers)
    if markers:
        add(min(25.0, marker_points), f"{len(markers)} Nim runtime strings")
    if literals >= 20:
        add(10.0, f"{literals} Nim string literals")
    elif literals >= 5:
        add(5.0, f"{literals} Nim string literals")
    if chains:
        add(5.0, f"{chains} Nim 1.6 type chains")
    if type_infos:
        add(5.0, f"{type_infos} named TNimTypeV2 records")
    return Detection(score >= THRESHOLD, score, tuple(evidence),
                     tuple(m.decode("latin-1") for m in markers))


def build_hints(symbols: Sequence[NimSymbol], *, literal_kind: str = "", chains: int = 0, type_infos: int = 0,
                markers: Iterable[bytes] = (), style: Optional[str] = None) -> BuildHints:
    """Compiler version, memory management, backend and debug settings that the evidence supports."""
    reasons: List[str] = []
    schemes: Dict[str, int] = {}
    for symbol in symbols:
        schemes[symbol.scheme] = schemes.get(symbol.scheme, 0) + 1
    version: Optional[str] = None
    for symbol in symbols:
        if symbol.module is not None and symbol.module.nim_version:
            version = symbol.module.nim_version
            reasons.append(f"standard library path names Nim {version}")
            break
    new_init = any(s.encoded_module.startswith(("atp", "atn")) for s in symbols
                   if s.kind in (KIND_INIT, KIND_DATINIT, KIND_HCRINIT))
    if schemes.get(SCHEME_V24):
        version_range = ">= 2.4"
        reasons.append("procedure names end in the module (name_u<n>__<module>)")
    elif new_init or style == STYLE_DIGITS:
        version_range = "2.2 - 2.3"
        reasons.append("module names keep their digits or initialisation names use search paths (@p, @n)")
    elif schemes.get(SCHEME_V16) or schemes.get(SCHEME_ITANIUM):
        u_marker = any(s.counter.startswith("u") for s in symbols if s.scheme in (SCHEME_V16, SCHEME_ITANIUM))
        if not u_marker:
            version_range = "1.6.2 - 1.6.18"
        elif chains:
            version_range = "1.6.20"
        elif type_infos:
            version_range = "2.0"
        else:
            version_range = "1.6.20 - 2.0"
        reasons.append("procedure names carry the unique module name" + (" and a _u counter" if u_marker else ""))
    elif schemes.get(SCHEME_V160):
        version_range = "1.6.0"
        reasons.append("procedure names use the Nim 1.6.0 form")
    elif schemes.get(SCHEME_HASH):
        version_range = "<= 1.4"
        reasons.append("procedure names carry a signature hash")
    elif chains:
        version_range = "1.x"
        reasons.append("ARC/ORC type chains (|...|) exist only up to Nim 1.6")
    elif type_infos:
        version_range = ">= 2.0"
        reasons.append("TNimTypeV2 records with depth and display exist from Nim 2.0 on")
    else:
        version_range = ""
    if version:
        version_range = version
    refc = "refc (NimStringV1)"
    arc = "ARC/ORC (NimStringV2)"
    if literal_kind:
        memory = refc if literal_kind == "v1" else arc  # the literal layout is the most direct evidence
    elif chains or type_infos or any(s.kind == KIND_RTTI and s.name == "NTIv2" for s in symbols):
        memory = arc
    elif any(s.kind == KIND_MARKER or (s.kind == KIND_RTTI and s.name == "NTI") for s in symbols):
        memory = refc
    else:
        memory = ""
    wrapped = [s for s in symbols if s.wrapper]
    plain = [s for s in symbols if not s.wrapper and s.kind == KIND_PROC]
    backend = ""
    if wrapped and len([s for s in wrapped if s.scheme != SCHEME_ITANIUM]) >= max(3, len(plain)):
        backend = "C++ (" + ("MSVC" if any(s.wrapper == "msvc" for s in wrapped) else "Itanium ABI") + ")"
    elif plain or symbols:
        backend = "C"
    debug_info = bool(schemes.get(SCHEME_ITANIUM))
    if debug_info:
        reasons.append("names in Nim's --debugger:native encoding")
    stack_traces = _TRACEBACK in set(markers)
    return BuildHints(version, version_range, memory, backend, debug_info, stack_traces, style, tuple(reasons))


def version_from_path(path: str) -> Optional[str]:
    """The ``x.y.z`` of a ``nim-x.y.z`` directory in ``path``."""
    match = _NIM_VERSION_DIR.search(path)
    return match.group(1) if match else None
