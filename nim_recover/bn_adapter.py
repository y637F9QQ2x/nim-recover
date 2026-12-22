"""Binary Ninja glue: turn a view into core inputs and write the recovered Nim information back."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterator, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.demangle import KIND_RTTI
from .core.errors import AnalysisCancelled
from .core.image import MemoryImage, Region
from .core.recover import ROOT_LABEL, RUNTIME_LABEL, Entry, NimAnalysis, SymbolInput
from .core.report import (function_names, merge_state, metadata_summary, read_state, rtti_label, sanitize_name,
                          string_label)
from .core.strings import KIND_V1, NimString

__all__ = [
    "COMPONENT_ROOT", "LEGACY_METADATA_KEY", "LOGGER_NAME", "METADATA_KEY", "STRING_TYPE_NAME", "ApplyOptions",
    "ApplySummary", "StringTable", "apply_analysis", "derived_string", "forget_strings", "group_components",
    "image_from_view", "load_state", "log", "publish_strings", "register_string_recognizer", "remove_components",
    "show_message", "show_report", "table_for", "type_info_layout", "type_source", "ui_enabled", "view_arch",
    "view_key", "view_state_found", "view_symbols",
]

LOGGER_NAME = "Nim Recover"
#: Where the summary of a run is stored in the view's metadata (versioned: ``format`` and ``version`` keys).
METADATA_KEY = "nim_recover.state"
#: Where version 1.0.0 stored it, without ``format`` and ``version`` (still read, see :func:`load_state`).
LEGACY_METADATA_KEY = "nim_recover"
COMPONENT_ROOT = ROOT_LABEL
#: Hard cap on the bytes read from a view into the memory image.
MAX_IMAGE_BYTES = 1 << 31
MAX_LOGGED_ERRORS = 20
#: Symbol names of the binary that this plugin may replace on string literals and type information.
_REPLACEABLE_DATA_PREFIXES = ("TM__", "data_", "NTIv2__", "NTI")

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core inputs


def view_arch(bv) -> Tuple[int, bool]:
    """``(pointer size, big endian)`` of the view (8 / little endian when unknown)."""
    size = getattr(bv, "address_size", None)
    if size not in (4, 8):
        size = getattr(getattr(bv, "arch", None), "address_size", None)
    if size not in (4, 8):
        size = 8
    return int(size), getattr(bv, "endianness", None) == bn.Endianness.BigEndian


_DATA_SEMANTICS = (2, 3)  # ReadOnlyDataSectionSemantics, ReadWriteDataSectionSemantics
_CODE_SEMANTICS = 1
#: Zero-fill sections (ELF and Mach-O): no literal, type name or source path can be in them.
_SKIPPED_SECTIONS = (".bss", ".tbss", ".sbss", "__bss", "__common", "__thread_bss")


def _spans(bv) -> Tuple[List[Tuple[int, int, str, bool]], List[Tuple[int, int]]]:
    """``(data spans (start, end, name, writable), code ranges)`` of the view.

    Sections with data semantics are the data; sections with code semantics
    and executable segments are the code.  Without sections every readable,
    non-executable segment counts as data.
    """
    data: List[Tuple[int, int, str, bool]] = []
    code: List[Tuple[int, int]] = []
    segments = list(getattr(bv, "segments", None) or [])
    for segment in segments:
        if getattr(segment, "executable", False):
            code.append((segment.start, segment.end))
    sections = dict(getattr(bv, "sections", None) or {})
    for name, section in sorted(sections.items(), key=lambda item: item[1].start):
        semantics = int(getattr(section, "semantics", 0))
        if semantics == _CODE_SEMANTICS:
            code.append((section.start, section.end))
        elif semantics in _DATA_SEMANTICS or (semantics == 0 and not _in_ranges(code, section.start)):
            if str(name) in _SKIPPED_SECTIONS:
                continue
            data.append((section.start, section.end, str(name), semantics == 3))
    if not data:
        for segment in segments:
            if getattr(segment, "readable", True) and not getattr(segment, "executable", False):
                data.append((segment.start, segment.end, "", bool(getattr(segment, "writable", False))))
    if not data and not segments:
        data.append((bv.start, bv.end, "", False))
    return data, code


def _in_ranges(ranges: Sequence[Tuple[int, int]], addr: int) -> bool:
    return any(lo <= addr < hi for lo, hi in ranges)


def _backed_ranges(bv) -> Optional[List[Tuple[int, int]]]:
    """Merged ``(start, end)`` ranges of the bytes the segments of ``bv`` take from the file.

    The rest of a segment (``.bss``-like memory, or a section declared
    larger than the file holds) is zero-filled.  ``None`` when the view has
    no segments or a segment does not say how much of it is backed.
    """
    segments = list(getattr(bv, "segments", None) or [])
    if not segments:
        return None
    spans: List[Tuple[int, int]] = []
    for segment in segments:
        data_length = getattr(segment, "data_length", None)
        if data_length is None:
            return None
        try:
            start, end, backed = int(segment.start), int(segment.end), int(data_length)
        except (TypeError, ValueError):
            return None
        stop = min(end, start + max(0, backed))
        if stop > start:
            spans.append((start, stop))
    merged: List[Tuple[int, int]] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _backed_pieces(start: int, end: int, backed: Optional[Sequence[Tuple[int, int]]]) -> List[Tuple[int, int]]:
    """The parts of ``[start, end)`` that lie in ``backed`` (all of it when ``backed`` is ``None``)."""
    if backed is None:
        return [(start, end)]
    return [(max(start, lo), min(end, hi)) for lo, hi in backed if lo < end and hi > start]


def image_from_view(bv, max_bytes: int = MAX_IMAGE_BYTES) -> MemoryImage:
    """The data sections of ``bv`` as a :class:`MemoryImage` (with the code ranges, without code bytes).

    Only the bytes the file backs are read: zero-fill memory can hold no
    literal, type name or source path.  A piece left out by ``max_bytes`` or
    read short is logged at warn level and named in the image's
    ``warnings``, which the analysis report and export repeat.
    """
    ptrsize, big_endian = view_arch(bv)
    data_spans, code = _spans(bv)
    backed = _backed_ranges(bv)
    regions: List[Region] = []
    warnings: List[str] = []
    total = 0
    skipped = 0
    for start, end, name, writable in data_spans:
        if end - start <= 0:
            continue
        pieces = _backed_pieces(start, end, backed)
        skipped += (end - start) - sum(hi - lo for lo, hi in pieces)
        for lo, hi in pieces:
            length = hi - lo
            if total + length > max_bytes:
                text = (f"the view is larger than {max_bytes:#x} bytes; {name or hex(lo)} ({length:#x} bytes at "
                        f"{lo:#x}) is not analyzed, so the analysis is partial")
                log("warn", text)
                warnings.append(text)
                continue
            raw = bv.read(lo, length) or b""
            if len(raw) < length:
                text = (f"only {len(raw):#x} of {length:#x} bytes of {name or hex(lo)} at {lo:#x} could be read; "
                        "the rest is not analyzed, so the analysis is partial")
                log("warn", text)
                warnings.append(text)
            total += len(raw)
            regions.append(Region(lo, bytes(raw), name, writable))
    if skipped:
        log("debug", f"{skipped:#x} bytes of zero-fill memory in data sections were not read")
    return MemoryImage(regions, ptrsize=ptrsize, big_endian=big_endian, code=code, warnings=warnings)


def view_symbols(bv) -> List[SymbolInput]:
    """The function and data symbols of ``bv`` with their raw (mangled) names."""
    getter = getattr(bv, "get_symbols", None)
    if not callable(getter):
        return []
    wanted = {int(bn.SymbolType.FunctionSymbol): True, int(bn.SymbolType.DataSymbol): False,
              int(bn.SymbolType.LocalLabelSymbol): True}
    found: List[SymbolInput] = []
    seen: Set[Tuple[int, str]] = set()
    for symbol in getter() or ():
        kind = int(getattr(symbol, "type", -1))
        if kind not in wanted:
            continue
        name = getattr(symbol, "raw_name", None) or getattr(symbol, "name", "")
        key = (symbol.address, name)
        if not name or key in seen:
            continue
        seen.add(key)
        found.append(SymbolInput(symbol.address, str(name), wanted[kind]))
    return found


# --------------------------------------------------------------------------- types


def type_source(ptrsize: int, layout: str = "") -> str:
    """C declarations of the Nim runtime structures for a pointer size of 4 or 8.

    ``layout`` picks the ``TNimTypeV2`` of the binary: ``"1.6"`` (name at
    the fourth field), ``"2"`` (depth and display, no name), ``"2-names"``
    (``-d:nimTypeNames``) or ``""`` (none).
    """
    ni = "int64_t" if ptrsize == 8 else "int32_t"
    parts = [
        f"struct TGenericSeq {{ {ni} len; {ni} reserved; }};",
        f"struct NimStrPayload {{ {ni} cap; }};",
        f"struct NimStringV2 {{ {ni} len; struct NimStrPayload* p; }};",
        f"struct TNimNode {{ uint8_t kind; {ni} offset; struct TNimType* typ; char* name; {ni} len; "
        "struct TNimNode** sons; };",
        f"struct TNimType {{ {ni} size; {ni} align; uint8_t kind; uint8_t flags; struct TNimType* base; "
        "struct TNimNode* node; void* finalizer; void* marker; void* deepcopy; };",
        # the cache of an "of" check (Nim_OfCheck_CACHE<n>): the last type that matched and the last that did not
        "struct NimOfCheckCache { void* hit; void* miss; };",
    ]
    if layout == "1.6":
        parts.append(f"struct TNimTypeV2 {{ void* destructor; {ni} size; {ni} align; char* name; void* traceImpl; "
                     f"void* typeInfoV1; {ni} flags; }};")
    elif layout == "2":
        parts.append(f"struct TNimTypeV2 {{ void* destructor; {ni} size; int16_t align; int16_t depth; "
                     f"uint32_t* display; void* traceImpl; void* typeInfoV1; {ni} flags; }};")
    elif layout == "2-names":
        parts.append(f"struct TNimTypeV2 {{ void* destructor; {ni} size; int16_t align; int16_t depth; "
                     f"uint32_t* display; char* name; void* traceImpl; void* typeInfoV1; {ni} flags; }};")
    return "\n".join(parts)


def type_info_layout(analysis: NimAnalysis) -> str:
    """The ``TNimTypeV2`` layout of the analysed binary (``""`` when it cannot be told)."""
    if analysis.chains:
        return "1.6"
    if analysis.type_infos:
        return "2-names"
    version = analysis.hints.nim_version or analysis.hints.version_range
    if version.startswith(("2", ">= 2")) or version.endswith(" - 2.0"):
        # "1.6.20 - 2.0" without type chains: Nim 1.6 ARC/ORC builds carry |...| chains, so this is Nim 2.0
        return "2"
    if version.startswith("1.6"):
        return "1.6"
    return ""


# --------------------------------------------------------------------------- applying


@dataclass(frozen=True)
class ApplyOptions:
    rename_functions: bool = True
    components: bool = True
    strings: bool = True
    rtti: bool = True
    comments: bool = True


@dataclass
class ApplySummary:
    functions_renamed: int = 0
    names_unchanged: int = 0
    names_kept: int = 0
    components_created: int = 0
    functions_grouped: int = 0
    strings_defined: int = 0
    string_refs_defined: int = 0
    data_kept: int = 0
    rtti_named: int = 0
    type_infos_typed: int = 0
    types_defined: int = 0
    errors: int = 0
    cancelled: bool = False
    reverted: bool = False
    defined_types: Set[str] = field(default_factory=set, repr=False)

    def rows(self, options: Optional[ApplyOptions] = None) -> List[Tuple[str, str]]:
        """``(change, count)`` rows; with ``options`` only those of the steps that ran."""
        on = options or ApplyOptions()
        rows: List[Tuple[str, str]] = []

        def add(enabled: bool, label: str, value: int) -> None:
            if enabled:
                rows.append((label, str(value)))

        add(on.rename_functions, "Functions renamed", self.functions_renamed)
        add(on.rename_functions, "Names already up to date", self.names_unchanged)
        add(on.rename_functions, "Names kept (renamed by the user)", self.names_kept)
        add(on.components, "Components created", self.components_created)
        add(on.components, "Functions grouped into components", self.functions_grouped)
        add(on.strings, "String literals defined", self.strings_defined)
        add(on.strings, "NimStringV2 constants defined", self.string_refs_defined)
        add(on.strings or on.rtti, "Data left as the user typed it", self.data_kept)
        add(on.rtti, "Type names labelled", self.rtti_named)
        add(on.rtti, "Type information records typed", self.type_infos_typed)
        add(on.strings or on.rtti, "Types defined", self.types_defined)
        rows.append((f"Errors (see the log; the first {MAX_LOGGED_ERRORS} are listed)", str(self.errors)))
        return rows


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def _check_cancel(cancelled: Cancelled) -> None:
    if cancelled is not None and cancelled():
        raise AnalysisCancelled("cancelled while applying")


def _error(summary: ApplySummary, text: str) -> None:
    summary.errors += 1
    if summary.errors <= MAX_LOGGED_ERRORS:
        log("warn", text)
    elif summary.errors == MAX_LOGGED_ERRORS + 1:
        log("warn", f"more errors follow; only the first {MAX_LOGGED_ERRORS} are logged")


def _is_default_name(name: str) -> bool:
    return name.startswith(("sub_", "j_sub_", "data_"))


def _rename_function(bv, entry: Entry, summary: ApplySummary) -> None:
    names = function_names(entry)
    if names is None:
        return
    short, full = names
    current = bv.get_symbol_at(entry.address)
    raw = entry.symbol.raw
    if current is not None:
        if getattr(current, "full_name", None) == full or current.name == full:
            summary.names_unchanged += 1
            return
        current_raw = getattr(current, "raw_name", None) or current.name
        if not getattr(current, "auto", False) and current_raw != raw and not _is_default_name(current.name):
            summary.names_kept += 1  # the user named it
            return
        raw = current_raw or raw
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, entry.address, short, full, raw))
    summary.functions_renamed += 1


def _define_types(bv, source: str, summary: ApplySummary) -> Dict[str, object]:
    """Parse ``source`` and define its types as user types; returns ``name -> type``."""
    try:
        parsed = bv.parse_types_from_string(source)
    except Exception as exc:
        _error(summary, f"could not parse the Nim runtime types: {exc}")
        return {}
    types: Dict[str, object] = {}
    for name, type_obj in dict(getattr(parsed, "types", None) or {}).items():
        try:
            bv.define_user_type(name, type_obj)
            types[str(name)] = type_obj
            if str(name) not in summary.defined_types:
                summary.defined_types.add(str(name))
                summary.types_defined += 1
        except Exception as exc:
            _error(summary, f"could not define type {name}: {exc}")
    return types


def _named(bv, name: str, cache: Dict[str, object]):
    """A reference to the user type ``name`` (struct), or ``None``."""
    if name in cache:
        return cache[name]
    type_obj = None
    try:
        type_obj, _qualified = bv.parse_type_string(f"struct {name}")
    except Exception:
        getter = getattr(bv, "get_type_by_name", None)
        type_obj = getter(name) if callable(getter) else None
    cache[name] = type_obj
    return type_obj


class _DataWriter:
    """Defines data variables and symbols, leaving what the user defined alone."""

    def __init__(self, bv, summary: ApplySummary, cancelled: Cancelled, progress: Progress) -> None:
        self.bv = bv
        self.summary = summary
        self.cancelled = cancelled
        self.progress = progress
        self.calls = 0
        self.used: Dict[str, int] = {}

    def tick(self, what: str) -> None:
        self.calls += 1
        if self.calls % 2048 == 0:
            _check_cancel(self.cancelled)
            if self.progress is not None:
                self.progress(f"{what} ({self.calls})")

    def var(self, addr: int, type_obj) -> bool:
        """Define a data variable unless the user typed the address differently; True when defined."""
        if type_obj is None:
            return False
        existing = self.bv.get_data_var_at(addr)
        if existing is not None and not getattr(existing, "auto_discovered", True) and \
                str(existing.type) != str(type_obj):
            self.summary.data_kept += 1
            return False
        self.bv.define_user_data_var(addr, type_obj)
        return True

    def unique(self, name: str) -> str:
        count = self.used.get(name, 0) + 1
        self.used[name] = count
        return name if count == 1 else f"{name}_{count}"

    def symbol(self, addr: int, name: str) -> bool:
        """Name ``addr`` unless a user symbol or a meaningful symbol of the binary is there."""
        current = self.bv.get_symbol_at(addr)
        if current is not None:
            current_name = current.name or ""  # the raw name: Mach-O and 32-bit Windows add a leading "_"
            if current_name.startswith("_"):
                current_name = current_name[1:]
            if not getattr(current, "auto", False) or not current_name.startswith(_REPLACEABLE_DATA_PREFIXES):
                return False
        raw = getattr(current, "raw_name", None) if current is not None else None
        self.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, addr, sanitize_name(self.unique(name)),
                                             None, raw))
        return True

    def comment(self, addr: int, text: str) -> None:
        existing = self.bv.get_comment_at(addr) or ""
        if text in existing:
            return
        self.bv.set_comment_at(addr, f"{existing}\n{text}" if existing else text)


def _char_array(length: int):
    try:
        return bn.Type.array(bn.Type.char(), length)
    except Exception:  # an API without char arrays: leave the characters untyped
        return None


def _apply_strings(writer: _DataWriter, analysis: NimAnalysis, cache: Dict[str, object]) -> None:
    scan = analysis.strings
    if scan is None or not scan.strings:
        return
    header = _named(writer.bv, "TGenericSeq" if scan.kind == KIND_V1 else "NimStrPayload", cache)
    for item in scan.strings:
        writer.tick("Defining string literals")
        try:
            writer.var(item.address, header)
            writer.var(item.data_address, _char_array(item.length + 1))
            writer.symbol(item.address, string_label(item))
            writer.summary.strings_defined += 1
        except AnalysisCancelled:
            raise
        except Exception as exc:
            _error(writer.summary, f"could not define the string literal at {item.address:#x}: {exc}")
    pair = _named(writer.bv, "NimStringV2", cache)
    by_address = scan.by_address()
    for ref in scan.refs:
        writer.tick("Defining NimStringV2 constants")
        try:
            if writer.var(ref.address, pair):
                writer.summary.string_refs_defined += 1
            target = by_address.get(ref.payload)
            if target is not None:
                writer.symbol(ref.address, "nimstrv2_" + string_label(target)[len("nimstr_"):])
        except AnalysisCancelled:
            raise
        except Exception as exc:
            _error(writer.summary, f"could not define the NimStringV2 constant at {ref.address:#x}: {exc}")


def _apply_rtti(writer: _DataWriter, analysis: NimAnalysis, cache: Dict[str, object], comments: bool) -> None:
    for name in analysis.chains:
        writer.tick("Labelling type names")
        try:
            writer.var(name.address, _char_array(len(name.text.encode("utf-8")) + 1))
            writer.symbol(name.address, rtti_label(name))
            if comments:
                writer.comment(name.address, "Nim type: " + " -> ".join(t.qualified for t in name.chain))
            writer.summary.rtti_named += 1
        except AnalysisCancelled:
            raise
        except Exception as exc:
            _error(writer.summary, f"could not label the type name at {name.address:#x}: {exc}")
    info_type = _named(writer.bv, "TNimTypeV2", cache)
    for info in analysis.type_infos:
        writer.tick("Typing type information")
        try:
            if writer.var(info.address, info_type):
                writer.summary.type_infos_typed += 1
            writer.symbol(info.address, "NTIv2_" + rtti_label(info.name)[len("nimrtti_"):])
            writer.var(info.name.address, _char_array(len(info.name.text.encode("utf-8")) + 1))
            writer.symbol(info.name.address, rtti_label(info.name))
            writer.summary.rtti_named += 1
        except AnalysisCancelled:
            raise
        except Exception as exc:
            _error(writer.summary, f"could not type the type information at {info.address:#x}: {exc}")
    v1_type = _named(writer.bv, "TNimType", cache)
    known = {info.address for info in analysis.type_infos}
    for entry in analysis.entries:
        if entry.symbol.kind != KIND_RTTI or entry.is_function or entry.address in known:
            continue
        writer.tick("Typing type information")
        try:
            if entry.symbol.name == "OfCheckCache":
                # two type pointers, not a type information record (which would cover the next caches)
                writer.var(entry.address, _named(writer.bv, "NimOfCheckCache", cache))
                continue
            target = v1_type if entry.symbol.name == "NTI" else info_type
            if writer.var(entry.address, target):
                writer.summary.type_infos_typed += 1
            if comments and entry.symbol.type_name:
                writer.comment(entry.address, f"Nim type information of {entry.symbol.type_name}")
        except AnalysisCancelled:
            raise
        except Exception as exc:
            _error(writer.summary, f"could not type {entry.symbol.raw} at {entry.address:#x}: {exc}")


def apply_analysis(bv, analysis: NimAnalysis, options: ApplyOptions, *, progress: Progress = None,
                   cancelled: Cancelled = None) -> ApplySummary:
    """Write ``analysis`` into ``bv``: names, data types and labels in one undo step, then components.

    Functions get ``module::name`` names (the raw name stays the symbol's
    raw name); names the user gave are kept.  String literals and type
    names get data variables and ``nimstr_``/``nimrtti_`` labels where no
    meaningful symbol exists.  Cancelling reverts the changes of the undo
    step (``reverted`` tells whether the API allowed it).
    """
    summary = ApplySummary()
    try:
        with _undo_group(bv) as state:
            try:
                if options.rename_functions:
                    _apply_renames(bv, analysis, summary, progress, cancelled)
                _check_cancel(cancelled)
                if options.strings or options.rtti:
                    _define_types(bv, type_source(analysis.ptrsize, type_info_layout(analysis)), summary)
                    cache: Dict[str, object] = {}
                    writer = _DataWriter(bv, summary, cancelled, progress)
                    if options.strings:
                        if progress is not None:
                            progress("Defining string literals")
                        _apply_strings(writer, analysis, cache)
                    _check_cancel(cancelled)
                    if options.rtti:
                        if progress is not None:
                            progress("Labelling type information")
                        _apply_rtti(writer, analysis, cache, options.comments)
            except AnalysisCancelled:
                summary.cancelled = True
                raise
    except AnalysisCancelled:
        summary.reverted = state.reverted
        log("warn", "cancelled while applying; " + ("every change of this run was undone" if summary.reverted
                                                    else "the changes made so far are kept (use Undo)"))
        return summary
    if options.components:
        try:
            group_components(bv, analysis, summary, progress=progress, cancelled=cancelled)
        except AnalysisCancelled:
            summary.cancelled = True
            log("warn", "cancelled while grouping functions; the components made so far are kept")
            return summary
    try:
        # a single-step command decodes only some parts: keep what an earlier run stored for the others
        bv.store_metadata(METADATA_KEY, merge_state(load_state(bv), metadata_summary(analysis)))
    except Exception as exc:
        log("debug", f"could not store metadata: {exc}")
    return summary


def _query(bv, key: str) -> Tuple[bool, object]:
    """``(found, value)`` of the view's metadata ``key``."""
    try:
        return True, bv.query_metadata(key)
    except Exception:  # not stored (KeyError), or an API without metadata
        return False, None


def view_state_found(bv) -> bool:
    """The view holds the state of an earlier run under the current key or the key of version 1.0.0.

    Any value counts, also one that cannot be read: a database saved after
    a run is not changed again by the automatic run.
    """
    return _query(bv, METADATA_KEY)[0] or _query(bv, LEGACY_METADATA_KEY)[0]


#: Longest JSON text :func:`load_state` parses (the summary is a small dictionary).
_MAX_STATE_TEXT = 1 << 20


def _decoded_state(value: object) -> object:
    """``value``, or the object a JSON text in it holds (``None`` when the text is not JSON or too long)."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    if not isinstance(value, str):
        return value
    if len(value) > _MAX_STATE_TEXT:
        return None
    try:
        return json.loads(value)
    except (ValueError, RecursionError):
        return None


def load_state(bv) -> Optional[Dict[str, object]]:
    """The summary of the last run stored in ``bv``, in the current layout (``None`` when none can be read).

    ``nim_recover.state`` is read first.  When it is absent or cannot be
    read, the unversioned summary that version 1.0.0 stored under
    ``nim_recover`` is carried over (read as version 0; see
    :func:`~.core.report.read_state`).  A JSON text of the summary is
    accepted too.  Nothing is written: the next run stores its summary
    under ``nim_recover.state``.
    """
    for key in (METADATA_KEY, LEGACY_METADATA_KEY):
        found, value = _query(bv, key)
        if not found:
            continue
        try:
            state = read_state(_decoded_state(value))
        except Exception as exc:  # an unexpected metadata object must never break a command
            log("debug", f"ignored the stored state under {key}: {exc}")
            state = None
        if state is not None:
            return state
    return None


def _apply_renames(bv, analysis: NimAnalysis, summary: ApplySummary, progress: Progress,
                   cancelled: Cancelled) -> None:
    functions = [e for e in analysis.entries if e.is_function]
    for index, entry in enumerate(functions):
        if index % 2048 == 0:
            _check_cancel(cancelled)
            if progress is not None and index:
                progress(f"Renaming functions ({index}/{len(functions)})")
        try:
            _rename_function(bv, entry, summary)
        except Exception as exc:  # one bad entry must not abort the batch
            _error(summary, f"could not rename {entry.symbol.raw!r} at {entry.address:#x}: {exc}")


# --------------------------------------------------------------------------- components


def _child(bv, parent, name: str, summary: ApplySummary):
    """The child component of ``parent`` named ``name`` (created when missing)."""
    for component in list(getattr(parent, "components", None) or []):
        if component.name == name:
            return component
    created = bv.create_component(name, parent)
    summary.components_created += 1
    return created


def _root(bv, summary: ApplySummary):
    root = bv.root_component
    return _child(bv, root, COMPONENT_ROOT, summary)


def group_components(bv, analysis: NimAnalysis, summary: ApplySummary, *, progress: Progress = None,
                     cancelled: Cancelled = None) -> None:
    """Put every recovered function into ``Nim/<category>/[package/]<module>`` (and ``Nim/Runtime``)."""
    if not callable(getattr(bv, "create_component", None)):
        log("warn", "this Binary Ninja has no components; functions are not grouped")
        return
    root = _root(bv, summary)
    cache: Dict[Tuple[str, ...], object] = {(COMPONENT_ROOT,): root}
    # parent path -> {child name: child}, read from the view once per parent so that creating the Nth sibling
    # does not rescan the N - 1 earlier ones
    children: Dict[Tuple[str, ...], Dict[str, object]] = {}

    def component(path: Tuple[str, ...]):
        if path in cache:
            return cache[path]
        parent_path = path[:-1]
        parent = component(parent_path)
        known = children.get(parent_path)
        if known is None:
            known = children[parent_path] = {}
            for child in list(getattr(parent, "components", None) or []):
                known.setdefault(child.name, child)  # the first one, as _child picks
        found = known.get(path[-1])
        if found is None:
            found = known[path[-1]] = bv.create_component(path[-1], parent)
            summary.components_created += 1
        cache[path] = found
        return found

    work: List[Tuple[Tuple[str, ...], int]] = []
    for module in analysis.modules:
        for address in module.functions + module.init:
            work.append((module.component, address))
    for entry in analysis.runtime_functions():
        work.append(((COMPONENT_ROOT, RUNTIME_LABEL), entry.address))
    for index, (path, address) in enumerate(work):
        if index % 1024 == 0:
            _check_cancel(cancelled)
            if progress is not None and index:
                progress(f"Grouping functions ({index}/{len(work)})")
        func = bv.get_function_at(address)
        if func is None:
            continue
        try:
            target = component(path)
            contains = getattr(target, "contains_function", None)
            if callable(contains) and contains(func):
                continue
            if target.add_function(func):
                summary.functions_grouped += 1
        except Exception as exc:
            _error(summary, f"could not group the function at {address:#x}: {exc}")


def remove_components(bv) -> int:
    """Remove the ``Nim`` component tree this plugin made; returns the number of top components removed."""
    root = getattr(bv, "root_component", None)
    if root is None:
        return 0
    removed = 0
    for component in list(getattr(root, "components", None) or []):
        if component.name == COMPONENT_ROOT and bv.remove_component(component):
            removed += 1
    return removed


# --------------------------------------------------------------------------- string recognizer support


@dataclass(frozen=True)
class StringTable:
    """Literal addresses of one view for the decompiler string recognizer."""

    by_address: Dict[int, NimString]
    by_ref: Dict[int, NimString]
    ptrsize: int

    @classmethod
    def from_analysis(cls, analysis: NimAnalysis) -> "StringTable":
        scan = analysis.strings
        table: Dict[int, NimString] = {}
        refs: Dict[int, NimString] = {}
        if scan is not None:
            for item in scan.strings:
                table[item.address] = item
                table[item.data_address] = item
            by_address = scan.by_address()
            for ref in scan.refs:
                if ref.payload in by_address:
                    refs[ref.address] = by_address[ref.payload]
        return cls(table, refs, analysis.ptrsize)

    def lookup(self, address: int) -> Optional[NimString]:
        return self.by_address.get(address) or self.by_ref.get(address)


#: Most views whose literals the recognizer keeps (the least recently analysed is dropped first): no event tells
#: a plugin that a view was closed, so without a bound the tables of closed views would stay for the session.
MAX_TABLES = 32
_TABLES: Dict[object, StringTable] = {}  # in the order the views were analysed
#: Every address of every table: the recognizer's fast path.  Replaced as a whole (never changed in place) so a
#: recognizer running on an analysis thread never sees it half built.
_ALL_ADDRESSES: FrozenSet[int] = frozenset()
_TABLES_LOCK = threading.Lock()
#: Name of the custom string type the recognizer reports.
STRING_TYPE_NAME = "Nim string"


def view_key(bv) -> object:
    """A key identifying ``bv`` for the session (its file session id)."""
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _rebuild_addresses() -> None:
    """Recompute :data:`_ALL_ADDRESSES` from the tables (the caller holds :data:`_TABLES_LOCK`)."""
    global _ALL_ADDRESSES
    merged: Set[int] = set()
    for known in _TABLES.values():
        merged.update(known.by_address)
        merged.update(known.by_ref)
    _ALL_ADDRESSES = frozenset(merged)


def publish_strings(bv, analysis: NimAnalysis) -> None:
    """Make the literals of ``analysis`` known to the string recognizer for ``bv``."""
    table = StringTable.from_analysis(analysis)
    key = view_key(bv)
    with _TABLES_LOCK:
        _TABLES.pop(key, None)
        _TABLES[key] = table
        while len(_TABLES) > MAX_TABLES:
            del _TABLES[next(iter(_TABLES))]
        _rebuild_addresses()


def forget_strings(bv) -> None:
    with _TABLES_LOCK:
        if _TABLES.pop(view_key(bv), None) is not None:
            _rebuild_addresses()


def table_for(view) -> Optional[StringTable]:
    with _TABLES_LOCK:
        return _TABLES.get(view_key(view))


def derived_string(item: NimString, custom_type):
    """A ``DerivedString`` for ``item`` (data-backed, at its characters)."""
    location = bn.DerivedStringLocation(bn.DerivedStringLocationType.DataBackedStringLocation, item.data_address,
                                        item.length)
    return bn.DerivedString(item.value, location, custom_type)


def _recognize(instr, address: int, length: Optional[int], custom_type):
    if address not in _ALL_ADDRESSES:
        return None  # the common case, decided without touching the view
    function = getattr(instr, "function", None)
    table = table_for(getattr(function, "view", None)) if function is not None else None
    item = table.lookup(address) if table is not None else None
    if item is None or (length is not None and length != item.length):
        return None
    return derived_string(item, custom_type)


def register_string_recognizer():
    """Register the decompiler string recognizer; ``None`` when this Binary Ninja lacks the API."""
    base = getattr(bn, "StringRecognizer", None)
    custom = getattr(bn, "CustomStringType", None)
    if base is None or custom is None or not hasattr(bn, "DerivedString"):
        log("info", "this Binary Ninja has no string recognizer API; Nim strings are not shown in decompiled code")
        return None
    string_type = custom.register(STRING_TYPE_NAME, "", "")
    wanted = {int(bn.TypeClass.PointerTypeClass), int(bn.TypeClass.StructureTypeClass),
              int(bn.TypeClass.NamedTypeReferenceClass), int(bn.TypeClass.IntegerTypeClass)}

    class NimStringRecognizer(base):  # type: ignore[misc, valid-type]
        """Shows the text of a Nim string literal where code takes its address or builds a NimStringV2."""

        recognizer_name = "nim_recover_strings"

        def is_valid_for_type(self, func, type):  # noqa: A002 - the API's parameter name
            return int(getattr(type, "type_class", -1)) in wanted

        def recognize_constant_pointer(self, instr, type, val):  # noqa: A002
            return _recognize(instr, val, None, string_type)

        def recognize_constant(self, instr, type, val):  # noqa: A002
            return _recognize(instr, val, None, string_type)

        def recognize_struct_init(self, instr, type, vals):  # noqa: A002
            table = table_for(getattr(getattr(instr, "function", None), "view", None))
            if table is None:
                return None
            pointer = vals.get(table.ptrsize)
            length = vals.get(0)
            if pointer is None or length is None:
                return None
            return _recognize(instr, pointer, length, string_type)

    recognizer = NimStringRecognizer()
    recognizer.register()
    log("info", "registered the Nim string recognizer for decompiled code")
    return recognizer
