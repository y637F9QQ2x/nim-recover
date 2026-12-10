"""Names, reports and exports built from a :class:`~.recover.NimAnalysis`."""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .demangle import KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_PROC, NimSymbol
from .modulename import CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, ModulePath
from .recover import Entry, NimAnalysis
from .rtti import RttiName, TypeInfo
from .strings import KIND_V1, KIND_V2, NimString, describe_value

__all__ = [
    "MAX_NAME", "MAX_REPORT_STRINGS", "export", "function_names", "markdown_report", "metadata_summary",
    "plaintext_report", "rtti_label", "sanitize_name", "string_label",
]

#: Longest symbol name given to Binary Ninja.
MAX_NAME = 1024
#: String literals listed in a report (the export has all of them).
MAX_REPORT_STRINGS = 300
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
        text = f"{len(scan.strings)} ({layout})"
        if scan.refs:
            text += f", {len(scan.refs)} NimStringV2 constants"
        rows.append(("String literals", text))
    if "rtti" in analysis.decoded:
        rows.append(("Type names", f"{len(analysis.chains)} type chains, {len(analysis.type_infos)} named type "
                                   f"information records, {len(_nti_names(analysis))} named NTI symbols"))
    if analysis.sources:
        rows.append(("Source paths", str(len(analysis.sources))))
    return rows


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
        out += ["| " + " | ".join(_md(c) for c in row) + " |" for row in _module_rows(analysis)]
    types = list(analysis.chains) + [info.name for info in analysis.type_infos]
    if types or _nti_names(analysis):
        out += ["", "## Type information", "", "| Address | Type | Inheritance |", "|---|---|---|"]
        for name in types:
            out.append(f"| {name.address:#x} | {_md(name.type.qualified)} | {_md(_chain_text(name))} |")
        for entry in _nti_names(analysis):
            out.append(f"| {entry.address:#x} | {_md(entry.symbol.type_name)} | refc NTI symbol |")
    if analysis.sources:
        out += ["", "## Source paths", ""]
        out += [f"- {_code(s.path)}" + (f" (Nim {_md(s.nim_version)})" if s.nim_version else "")
                for s in analysis.sources[:200]]
    if analysis.strings is not None and analysis.strings.strings:
        items = analysis.strings.strings
        out += ["", f"## String literals ({len(items)})", "", "| Address | Length | Value |", "|---|---:|---|"]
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
        out += ["  " + "  ".join(row) for row in _module_rows(analysis)]
    types = list(analysis.chains) + [info.name for info in analysis.type_infos]
    if types:
        out += ["", "Type information:"] + [f"  {n.address:#x}  {_chain_text(n)}" for n in types]
    if analysis.sources:
        out += ["", "Source paths:"] + [f"  {s.path}" for s in analysis.sources[:200]]
    if analysis.strings is not None and analysis.strings.strings:
        items = analysis.strings.strings
        out += ["", f"String literals ({len(items)}):"]
        out += [f"  {i.address:#x}  {i.length:6d}  {describe_value(i.value, 120)}" for i in items[:MAX_REPORT_STRINGS]]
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


def export(analysis: NimAnalysis) -> Dict[str, object]:
    """Everything in the analysis as JSON-compatible data."""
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
            "items": [{"address": s.address, "kind": s.kind, "length": s.length, "data_address": s.data_address,
                       "value": describe_value(s.value), "refs": list(s.refs)} for s in strings.strings]},
        "type_chains": [{"address": n.address, "text": n.text, "types": [t.qualified for t in n.chain]}
                        for n in analysis.chains],
        "type_infos": [_type_info_dict(i) for i in analysis.type_infos],
        "source_paths": [{"address": s.address, "path": s.path, "nim_version": s.nim_version}
                         for s in analysis.sources],
        "warnings": list(analysis.warnings),
    }


def metadata_summary(analysis: NimAnalysis) -> Dict[str, object]:
    """A small summary for a view's metadata store (only strings, numbers, booleans and lists of strings)."""
    h = analysis.hints
    strings = analysis.strings
    return {
        "is_nim": analysis.is_nim,
        "score": float(analysis.detection.score),
        "nim_version": h.nim_version or "",
        "version_range": h.version_range,
        "memory": h.memory,
        "backend": h.backend,
        "symbols": len(analysis.entries),
        "modules": len(analysis.modules),
        "strings": len(strings.strings) if strings is not None else 0,
        "string_kind": strings.kind if strings is not None else "",
        "type_chains": len(analysis.chains),
        "type_infos": len(analysis.type_infos),
        "decoded": sorted(analysis.decoded),
    }


def applied_rows(rows: Iterable[Tuple[str, int]]) -> List[Tuple[str, str]]:
    """``(change, count)`` rows as strings, for :func:`markdown_report`."""
    return [(label, str(count)) for label, count in rows]
