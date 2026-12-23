"""Names, reports and exports built from a :class:`~.recover.NimAnalysis`."""

from __future__ import annotations

import re
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .demangle import KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_PROC, NimSymbol
from .errors import AnalysisCancelled
from .modulename import CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, ModulePath
from .recover import Entry, NimAnalysis
from .rtti import RttiName, TypeInfo
from .strings import KIND_V1, KIND_V2, NimString, StringScan, describe_value

__all__ = [
    "MAX_NAME", "MAX_REPORT_MODULES", "MAX_REPORT_SOURCES", "MAX_REPORT_STRINGS", "MAX_REPORT_TYPES", "METADATA_FORMAT", "METADATA_VERSION", "export",
    "function_names", "markdown_report", "merge_state", "metadata_summary", "plaintext_report", "read_state", "rtti_label",
    "sanitize_name", "string_label",
]

Cancelled = Optional[Callable[[], bool]]
Progress = Optional[Callable[[str], None]]

#: Longest symbol name given to Binary Ninja.
MAX_NAME = 1024
#: The ``format`` and ``version`` of the summary :func:`metadata_summary` makes for a view's metadata store.
METADATA_FORMAT = "nim-recover-state"
METADATA_VERSION = 1
#: String literals listed in a report (the export has all of them).
MAX_REPORT_STRINGS = 300
#: Type chains, named type information records and named NTI symbols listed in a report (the export has all
#: of them).
MAX_REPORT_TYPES = 300
#: Modules listed in a report (the export has all of them).
MAX_REPORT_MODULES = 500
#: Source paths listed in a report (the export has all of them).
MAX_REPORT_SOURCES = 200
_LABEL_CHARS = 40
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SLUG = re.compile(r"[^A-Za-z0-9]+")


def sanitize_name(text: str) -> str:
    """``text`` without control characters, cut to :data:`MAX_NAME` characters."""
    return _CONTROL.sub("?", text)[:MAX_NAME]


def function_names(entry: Entry) -> Optional[Tuple[str, str]]:
    """``(short name, full name)`` for the function of ``entry``, or ``None`` to keep its name.

    Procedures become ``module::name`` (``main::greet``, ``strutils::split``),
    initialisation procedures ``module::DatInit000``.  Entry points and
    runtime procedures keep their names (they are already readable).
    """
    symbol = entry.symbol
    if symbol.kind == KIND_PROC:
        module = entry.module.name if entry.module is not None else (symbol.owner or "")
        short = sanitize_name(symbol.name)
        return short, sanitize_name(f"{module}::{symbol.name}" if module else symbol.name)
    if symbol.kind in (KIND_INIT, KIND_DATINIT, KIND_HCRINIT) and entry.module is not None:
        return symbol.name, sanitize_name(f"{entry.module.name}::{symbol.name}")
    return None


def _slug(text: str) -> str:
    return _SLUG.sub("_", text).strip("_")[:_LABEL_CHARS].rstrip("_")


def string_label(item: NimString) -> str:
    """A data symbol name for a literal: ``nimstr_`` plus its first characters (``nimstr_Hello_world``)."""
    slug = _slug(item.value[:_LABEL_CHARS * 2].decode("ascii", "ignore"))
    return f"nimstr_{slug}" if slug else f"nimstr_{item.address:x}"


def rtti_label(name: RttiName) -> str:
    """A data symbol name for a type name string: ``nimrtti_`` plus the qualified type."""
    slug = _slug(name.type.qualified)
    return f"nimrtti_{slug}" if slug else f"nimrtti_{name.address:x}"


# --------------------------------------------------------------------------- reports


def _md(text: object) -> str:
    """Escape ``text`` for a Markdown table cell or paragraph."""
    value = str(text).replace("\\", "\\\\")
    for char in "|`*_<>[]#":
        value = value.replace(char, "\\" + char)
    return _CONTROL.sub("?", value)


def _code(text: object) -> str:
    """``text`` as a Markdown code span, which shows backslash escapes literally, so none are added."""
    value = _CONTROL.sub("?", str(text))
    fence = "`"
    while fence in value:
        fence += "`"
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _summary_rows(analysis: NimAnalysis) -> List[Tuple[str, str]]:
    d = analysis.detection
    h = analysis.hints
    rows = [("Nim binary", f"{_yes(d.is_nim)} (score {d.score:g}, confidence {d.confidence:.0%})")]
    version = h.version_range or "unknown"
    rows.append(("Compiler version", version))
    rows.append(("Memory management", h.memory or "unknown"))
    rows.append(("Backend", h.backend or "unknown"))
    rows.append(("Native debug names (--debugger:native)", _yes(h.debug_info)))
    rows.append(("Stack traces", _yes(h.stack_traces)))
    if "symbols" in analysis.decoded:
        rows.append(("Symbols demangled", f"{len(analysis.entries)} of {analysis.symbol_count}"))
        counts = {CATEGORY_STDLIB: 0, CATEGORY_PROJECT: 0, CATEGORY_NIMBLE: 0}
        for module in analysis.modules:
            counts[module.path.category] = counts.get(module.path.category, 0) + 1
        rows.append(("Modules", f"{len(analysis.modules)} ({counts[CATEGORY_PROJECT]} project, "
                                f"{counts[CATEGORY_NIMBLE]} nimble, {counts[CATEGORY_STDLIB]} standard library)"))
    if analysis.strings is not None:
        scan = analysis.strings
        layout = {KIND_V1: "NimStringV1", KIND_V2: "NimStringV2"}.get(scan.kind, "none")
        lower = _at_least(scan.truncated or analysis.image_partial)
        text = f"{lower}{len(scan.strings)} ({layout})"
        if scan.refs:
            text += f", {lower}{len(scan.refs)} NimStringV2 constants"
        rows.append(("String literals", text))
    if "rtti" in analysis.decoded:
        chains = f"{_at_least(analysis.chains_truncated or analysis.image_partial)}{len(analysis.chains)}"
        infos = f"{_at_least(analysis.type_infos_truncated or analysis.image_partial)}{len(analysis.type_infos)}"
        rows.append(("Type names", f"{chains} type chains, {infos} named type information records, "
                                   f"{len(_nti_names(analysis))} named NTI symbols"))
    if analysis.sources:
        rows.append(("Source paths",
                     f"{_at_least(analysis.sources_truncated or analysis.image_partial)}{len(analysis.sources)}"))
    return rows


def _at_least(truncated: bool) -> str:
    """``"at least "`` for a count a cap cut short, else nothing."""
    return "at least " if truncated else ""


def _nti_names(analysis: NimAnalysis) -> List[Entry]:
    return [e for e in analysis.entries if e.symbol.type_name and e.symbol.name == "NTI"]


def _module_rows(analysis: NimAnalysis) -> List[Tuple[str, str, str, str, str]]:
    rows = []
    for module in analysis.modules:
        path = module.path
        where = path.package or ""
        rows.append((path.category, path.name, where, path.path, f"{len(module.functions)} / {len(module.init)}"))
    return rows


def _chain_text(name: RttiName) -> str:
    return " -> ".join(t.qualified for t in name.chain)


def markdown_report(analysis: NimAnalysis, title: str, applied: Sequence[Tuple[str, str]] = ()) -> str:
    """The analysis as Markdown (``applied`` lists ``(change, count)`` rows of a run that changed the view)."""
    out: List[str] = [f"# {_md(title)}", "", "| | |", "|---|---|"]
    out += [f"| {_md(k)} | {_md(v)} |" for k, v in _summary_rows(analysis)]
    if applied:
        out += ["", "## Changes", "", "| Change | Count |", "|---|---:|"]
        out += [f"| {_md(k)} | {_md(v)} |" for k, v in applied]
    out += ["", "## Evidence", ""]
    out += [f"- {_md(item)}" for item in analysis.detection.evidence] or ["- none"]
    if analysis.hints.reasons:
        out += ["", "Build hints:", ""] + [f"- {_md(r)}" for r in analysis.hints.reasons]
    if analysis.warnings:
        out += ["", "## Warnings", ""] + [f"- {_md(w)}" for w in analysis.warnings]
    if analysis.modules:
        out += ["", "## Modules", "", "| Category | Module | Package | Path | Functions / init |",
                "|---|---|---|---|---:|"]
        modules = _module_rows(analysis)
        out += ["| " + " | ".join(_md(c) for c in row) + " |" for row in modules[:MAX_REPORT_MODULES]]
        if len(modules) > MAX_REPORT_MODULES:
            out += ["", f"{len(modules) - MAX_REPORT_MODULES} more modules are in the export."]
    types = list(analysis.chains) + [info.name for info in analysis.type_infos]
    nti = _nti_names(analysis)
    if types or nti:
        out += ["", "## Type information", "", "| Address | Type | Inheritance |", "|---|---|---|"]
        for name in types[:MAX_REPORT_TYPES]:
            out.append(f"| {name.address:#x} | {_md(name.type.qualified)} | {_md(_chain_text(name))} |")
        for entry in nti[:max(0, MAX_REPORT_TYPES - len(types))]:
            out.append(f"| {entry.address:#x} | {_md(entry.symbol.type_name)} | refc NTI symbol |")
        if len(types) + len(nti) > MAX_REPORT_TYPES:
            out += ["", f"{len(types) + len(nti) - MAX_REPORT_TYPES} more type names are in the export."]
    if analysis.sources:
        out += ["", "## Source paths", ""]
        out += [f"- {_code(s.path)}" + (f" (Nim {_md(s.nim_version)})" if s.nim_version else "")
                for s in analysis.sources[:MAX_REPORT_SOURCES]]
        if len(analysis.sources) > MAX_REPORT_SOURCES:
            out += ["", f"{len(analysis.sources) - MAX_REPORT_SOURCES} more source paths are in the export."]
    if analysis.strings is not None and analysis.strings.strings:
        items = analysis.strings.strings
        lower = _at_least(analysis.strings.truncated or analysis.image_partial)
        out += ["", f"## String literals ({lower}{len(items)})", "", "| Address | Length | Value |", "|---|---:|---|"]
        for item in items[:MAX_REPORT_STRINGS]:
            out.append(f"| {item.address:#x} | {item.length} | {_md(describe_value(item.value, 120))} |")
        if len(items) > MAX_REPORT_STRINGS:
            out += ["", f"{len(items) - MAX_REPORT_STRINGS} more literals are in the export."]
    return "\n".join(out) + "\n"


def plaintext_report(analysis: NimAnalysis, title: str, applied: Sequence[Tuple[str, str]] = ()) -> str:
    """The analysis as plain text."""
    out: List[str] = [title, "=" * len(title), ""]
    width = max(len(k) for k, _v in _summary_rows(analysis))
    out += [f"{k.ljust(width)}  {v}" for k, v in _summary_rows(analysis)]
    if applied:
        out += ["", "Changes:"] + [f"  {k}: {v}" for k, v in applied]
    out += ["", "Evidence:"] + [f"  - {item}" for item in analysis.detection.evidence]
    if analysis.hints.reasons:
        out += ["", "Build hints:"] + [f"  - {r}" for r in analysis.hints.reasons]
    if analysis.warnings:
        out += ["", "Warnings:"] + [f"  - {w}" for w in analysis.warnings]
    if analysis.modules:
        out += ["", "Modules (category, module, package, path, functions / init):"]
        modules = _module_rows(analysis)
        out += ["  " + "  ".join(row) for row in modules[:MAX_REPORT_MODULES]]
        if len(modules) > MAX_REPORT_MODULES:
            out.append(f"  {len(modules) - MAX_REPORT_MODULES} more modules are in the export.")
    types = list(analysis.chains) + [info.name for info in analysis.type_infos]
    nti = _nti_names(analysis)
    if types or nti:
        out += ["", "Type information:"] + [f"  {n.address:#x}  {_chain_text(n)}" for n in types[:MAX_REPORT_TYPES]]
        out += [f"  {e.address:#x}  {e.symbol.type_name}  (refc NTI symbol)"
                for e in nti[:max(0, MAX_REPORT_TYPES - len(types))]]
        if len(types) + len(nti) > MAX_REPORT_TYPES:
            out.append(f"  {len(types) + len(nti) - MAX_REPORT_TYPES} more type names are in the export.")
    if analysis.sources:
        out += ["", "Source paths:"] + [f"  {s.path}" for s in analysis.sources[:MAX_REPORT_SOURCES]]
        if len(analysis.sources) > MAX_REPORT_SOURCES:
            out.append(f"  {len(analysis.sources) - MAX_REPORT_SOURCES} more source paths are in the export.")
    if analysis.strings is not None and analysis.strings.strings:
        items = analysis.strings.strings
        out += ["", f"String literals ({_at_least(analysis.strings.truncated or analysis.image_partial)}{len(items)}):"]
        out += [f"  {i.address:#x}  {i.length:6d}  {describe_value(i.value, 120)}" for i in items[:MAX_REPORT_STRINGS]]
        if len(items) > MAX_REPORT_STRINGS:
            out.append(f"  {len(items) - MAX_REPORT_STRINGS} more literals are in the export.")
    return "\n".join(_CONTROL.sub("?", line) for line in out) + "\n"


# --------------------------------------------------------------------------- export


def _module_dict(path: Optional[ModulePath]) -> Optional[Dict[str, object]]:
    if path is None:
        return None
    return {"category": path.category, "path": path.path, "name": path.name, "package": path.package,
            "raw": path.raw, "nim_version": path.nim_version}


def _symbol_dict(entry: Entry) -> Dict[str, object]:
    s: NimSymbol = entry.symbol
    names = function_names(entry)
    return {"address": entry.address, "raw": s.raw, "kind": s.kind, "name": s.name,
            "qualified": names[1] if names else s.name, "function": entry.is_function, "scheme": s.scheme,
            "module": _module_dict(entry.module), "encoded_module": s.encoded_module, "counter": s.counter,
            "wrapper": s.wrapper, "params": list(s.params), "owner": s.owner, "suffix": s.suffix,
            "type_name": s.type_name, "exact": s.exact}


def _type_info_dict(info: TypeInfo) -> Dict[str, object]:
    return {"address": info.address, "type": info.name.type.qualified, "name": info.name.text,
            "name_address": info.name.address, "size": info.size, "align": info.align, "depth": info.depth,
            "destructor": info.destructor, "trace": info.trace, "display": info.display}


#: Bytes of string literals the export describes between two polls of ``cancelled`` (a large literal is also
#: polled while it is described).
_POLL_BYTES = 1 << 16
#: The export reports its progress every this many literals (and before every large one).
_PROGRESS_EVERY = 1024


def _string_items(strings: StringScan, cancelled: Cancelled, progress: Progress) -> List[Dict[str, object]]:
    items: List[Dict[str, object]] = []
    total = len(strings.strings)
    described = 0  # bytes described since the last poll
    for index, s in enumerate(strings.strings):
        if index % 64 == 0 or described >= _POLL_BYTES:
            if cancelled is not None and cancelled():
                raise AnalysisCancelled("export cancelled")  # a literal can be tens of megabytes
            described = 0
        if progress is not None and (index % _PROGRESS_EVERY == 0 or s.length >= _POLL_BYTES):
            progress(f"Exporting string literals ({index + 1}/{total})")
        items.append({"address": s.address, "kind": s.kind, "length": s.length, "data_address": s.data_address,
                      "value": describe_value(s.value, cancelled=cancelled), "refs": list(s.refs)})
        described += s.length
    return items


def export(analysis: NimAnalysis, cancelled: Cancelled = None, progress: Progress = None) -> Dict[str, object]:
    """Everything in the analysis as JSON-compatible data.

    ``cancelled`` is polled every 64 string literals, after every 64 KiB of
    literals and while a large literal is described; it stops the export
    with :class:`~.errors.AnalysisCancelled`.  ``progress`` receives a line
    of text now and then while the literals are described.
    """
    d = analysis.detection
    h = analysis.hints
    strings = analysis.strings
    return {
        "detection": {"is_nim": d.is_nim, "score": d.score, "confidence": d.confidence,
                      "evidence": list(d.evidence), "markers": list(d.markers)},
        "build": {"nim_version": h.nim_version, "version_range": h.version_range, "memory": h.memory,
                  "backend": h.backend, "debug_info": h.debug_info, "stack_traces": h.stack_traces,
                  "unique_name_style": h.style, "reasons": list(h.reasons)},
        "pointer_size": analysis.ptrsize,
        "big_endian": analysis.big_endian,
        "decoded": sorted(analysis.decoded),
        "symbols": [_symbol_dict(e) for e in analysis.entries],
        "modules": [{"key": list(m.key), "module": _module_dict(m.path), "component": list(m.component),
                     "functions": list(m.functions), "data": list(m.data), "init": list(m.init)}
                    for m in analysis.modules],
        "strings": None if strings is None else {
            "kind": strings.kind, "truncated": strings.truncated,
            "items": _string_items(strings, cancelled, progress)},
        "type_chains": [{"address": n.address, "text": n.text, "types": [t.qualified for t in n.chain]}
                        for n in analysis.chains],
        "type_chains_truncated": analysis.chains_truncated,
        "type_infos": [_type_info_dict(i) for i in analysis.type_infos],
        "type_infos_truncated": analysis.type_infos_truncated,
        "source_paths": [{"address": s.address, "path": s.path, "nim_version": s.nim_version}
                         for s in analysis.sources],
        "source_paths_truncated": analysis.sources_truncated,
        "warnings": list(analysis.warnings),
    }


def metadata_summary(analysis: NimAnalysis) -> Dict[str, object]:
    """A small summary for a view's metadata store (only strings, numbers, booleans and lists of strings).

    ``format`` and ``version`` (:data:`METADATA_FORMAT`, :data:`METADATA_VERSION`)
    identify the layout, so a later layout can be told from corrupt data.
    ``strings_truncated``, ``type_chains_truncated`` and
    ``type_infos_truncated`` are true when a cap of the scan, or of the
    bytes read into the image, may have cut the count before them short
    (the count is then a lower bound).  They were added to version 1 of
    the layout; a summary stored without them does not say, and
    :func:`read_state` leaves them out of it (unknown).
    """
    h = analysis.hints
    strings = analysis.strings
    partial = analysis.image_partial
    rtti_partial = partial and "rtti" in analysis.decoded
    return {
        "format": METADATA_FORMAT,
        "version": METADATA_VERSION,
        "is_nim": analysis.is_nim,
        "score": float(analysis.detection.score),
        "nim_version": h.nim_version or "",
        "version_range": h.version_range,
        "memory": h.memory,
        "backend": h.backend,
        "symbols": len(analysis.entries),
        "modules": len(analysis.modules),
        "strings": len(strings.strings) if strings is not None else 0,
        "strings_truncated": bool(strings.truncated or partial) if strings is not None else False,
        "string_kind": strings.kind if strings is not None else "",
        "type_chains": len(analysis.chains),
        "type_chains_truncated": bool(analysis.chains_truncated or rtti_partial),
        "type_infos": len(analysis.type_infos),
        "type_infos_truncated": bool(analysis.type_infos_truncated or rtti_partial),
        "decoded": sorted(analysis.decoded),
    }


#: The summary fields each analysis part fills; the detection and build hints rest mostly on the symbols.
_PART_FIELDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("symbols", ("symbols", "modules", "is_nim", "score", "nim_version", "version_range", "memory", "backend")),
    ("strings", ("strings", "strings_truncated", "string_kind")),
    ("rtti", ("type_chains", "type_chains_truncated", "type_infos", "type_infos_truncated")),
)


def merge_state(previous: Optional[Dict[str, object]], current: Dict[str, object]) -> Dict[str, object]:
    """``current`` (a :func:`metadata_summary`) completed with the parts only ``previous`` decoded.

    A single-step command analyses only some parts; storing its summary as
    is would drop what an earlier run of the other parts found.
    ``previous`` is a summary read back with :func:`read_state` (or ``None``).
    """
    if not previous:
        return current
    done = {p for p in current.get("decoded", ()) if isinstance(p, str)}  # type: ignore[union-attr]
    before = {p for p in previous.get("decoded", ()) if isinstance(p, str)}  # type: ignore[union-attr]
    merged = dict(current)
    for part, fields in _PART_FIELDS:
        if part in before and part not in done:
            for field in fields:
                if field in previous:
                    merged[field] = previous[field]
                else:  # a flag an older summary did not store: unknown, not the value of a part that did not run
                    merged.pop(field, None)
    merged["decoded"] = sorted(done | before)
    return merged


#: The fields of :func:`metadata_summary` (besides ``format`` and ``version``), their types and defaults (a list
#: field defaults to an empty list).
_STATE_FIELDS: Tuple[Tuple[str, type, object], ...] = (
    ("is_nim", bool, False), ("score", float, 0.0), ("nim_version", str, ""), ("version_range", str, ""),
    ("memory", str, ""), ("backend", str, ""), ("symbols", int, 0), ("modules", int, 0), ("strings", int, 0),
    ("string_kind", str, ""), ("type_chains", int, 0), ("type_infos", int, 0), ("decoded", list, None),
)
#: Fields added to version 1 of the layout later.  A summary stored before them does not say whether a cap cut its
#: counts, so :func:`read_state` leaves a missing one out (unknown) instead of reading it as false; a stored one of
#: the wrong type reads as false, like any other corrupt field.
_FLAG_FIELDS: Tuple[str, ...] = ("strings_truncated", "type_chains_truncated", "type_infos_truncated")


def _state_field(value: object, kind: type, default: object) -> object:
    if kind is bool:
        return value if isinstance(value, bool) else default
    if kind is float:
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return default
        try:
            number = float(value)
        except OverflowError:  # an integer too large for a float
            return default
        return number if number - number == 0 else default  # not NaN or infinite
    if kind is int:
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else default
    if kind is list:
        return sorted({item for item in value if isinstance(item, str)}) if isinstance(value, list) else []
    return value if isinstance(value, str) else default


def read_state(value: object) -> Optional[Dict[str, object]]:
    """A summary stored by :func:`metadata_summary`, in the current layout; ``None`` when ``value`` is not one.

    * the current layout (``format`` :data:`METADATA_FORMAT`, ``version``
      :data:`METADATA_VERSION`) is read as it is;
    * the summary of version 1.0.0 of this plugin, which had neither
      ``format`` nor ``version``, is read as version 0 and carried over to
      the current layout (same fields);
    * a summary of a later version is read for the fields this version
      knows, and keeps its ``version`` so a caller can tell;
    * anything else (not a dictionary, another ``format``, a ``version``
      that is not a non-negative integer) gives ``None``.

    A field that is missing or of the wrong type gets its default
    (``False``, ``0``, ``""`` or an empty list), so corrupt data never raises.
    The exception is a missing ``*_truncated`` flag (:data:`_FLAG_FIELDS`):
    a summary stored before the flags existed does not know them, so they
    stay out of the result (unknown).
    """
    if not isinstance(value, dict):
        return None
    if "format" not in value and "version" not in value:
        version = 0  # version 1.0.0: no layout marker
    else:
        version = value.get("version")
        if value.get("format") != METADATA_FORMAT or not isinstance(version, int) or isinstance(version, bool) \
                or version < 0:
            return None
    state: Dict[str, object] = {"format": METADATA_FORMAT, "version": max(version, METADATA_VERSION)}
    for name, kind, default in _STATE_FIELDS:
        state[name] = _state_field(value.get(name), kind, default)
    for name in _FLAG_FIELDS:
        if name in value:
            state[name] = _state_field(value[name], bool, False)
    return state


def applied_rows(rows: Iterable[Tuple[str, int]]) -> List[Tuple[str, str]]:
    """``(change, count)`` rows as strings, for :func:`markdown_report`."""
    return [(label, str(count)) for label, count in rows]
