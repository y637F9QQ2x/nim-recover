"""The whole analysis of one binary: symbols, modules, strings, type information, detection.

:func:`analyze` takes a :class:`~.image.MemoryImage` of the data sections and
the binary's symbols and returns a :class:`NimAnalysis`.  Demangling runs
twice: the first pass collects the evidence for the binary's unique-module-
name style (Nim up to 2.0 encodes digits, 2.2 keeps them), the second
decodes every name in that style.  Names in the ``--debugger:native``
encoding name an owner (a module or a routine) instead of a module path;
those owners are resolved against the modules the other names reveal.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from .demangle import (KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_MAIN, KIND_PROC, KIND_RUNTIME, MAX_SYMBOL,
                       SCHEME_ITANIUM, SCHEME_V16, SCHEME_V160, SCHEME_V24, NimSymbol, demangle)
from .detect import BuildHints, Detection, build_hints, detect, find_markers, version_from_path
from .errors import AnalysisCancelled, ParseError
from .image import MemoryImage
from .known import STDLIB_BY_NAME, STDLIB_MODULES
from .modulename import (CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, STYLE_DIGITS, ModulePath, StyleVotes,
                         decode_unique_ords, simplify)
from .rtti import MAX_TYPE_CHAINS, MAX_TYPE_INFOS, RttiName, TypeInfo, find_type_chains, find_type_infos
from .sources import MAX_SOURCE_PATHS, SourcePath, find_source_paths, stdlib_version
from .strings import MAX_LITERAL, MAX_STRINGS, StringScan, scan_strings

__all__ = ["CATEGORY_LABELS", "Entry", "ModuleInfo", "NimAnalysis", "RecoverOptions", "SymbolInput", "analyze",
           "component_path"]

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]

#: Component names for the module categories.
CATEGORY_LABELS = MappingProxyType({CATEGORY_STDLIB: "Standard library", CATEGORY_PROJECT: "Project",
                                    CATEGORY_NIMBLE: "Nimble packages"})
RUNTIME_LABEL = "Runtime"
ROOT_LABEL = "Nim"
_V160_HINT = re.compile(r"^[A-Za-z0-9_]+?_([a-zZO0-9]+)_\d+$")


@dataclass(frozen=True)
class SymbolInput:
    """A symbol of the binary: ``name`` as stored (mangled), at ``address``."""

    address: int
    name: str
    is_function: bool = True


@dataclass(frozen=True)
class RecoverOptions:
    """What :func:`analyze` decodes, and its limits."""

    symbols: bool = True
    strings: bool = True
    rtti: bool = True
    max_strings: int = MAX_STRINGS
    max_literal: int = MAX_LITERAL
    string_kind: Optional[str] = None
    allow_160: Optional[bool] = None


@dataclass(frozen=True)
class Entry:
    """A demangled symbol at ``address``; ``module`` is the resolved module (``None`` if unknown)."""

    address: int
    symbol: NimSymbol
    is_function: bool
    module: Optional[ModulePath] = None


@dataclass(frozen=True)
class ModuleInfo:
    """One module: its path and the addresses of its functions, data and initialisation procedures."""

    key: Tuple[str, ...]
    path: ModulePath
    functions: Tuple[int, ...] = ()
    data: Tuple[int, ...] = ()
    init: Tuple[int, ...] = ()

    @property
    def component(self) -> Tuple[str, ...]:
        return component_path(self.path)


@dataclass(frozen=True)
class NimAnalysis:
    """Everything :func:`analyze` found; ``decoded`` names the parts that ran."""

    detection: Detection
    hints: BuildHints
    entries: Tuple[Entry, ...] = ()
    modules: Tuple[ModuleInfo, ...] = ()
    strings: Optional[StringScan] = None
    chains: Tuple[RttiName, ...] = ()
    type_infos: Tuple[TypeInfo, ...] = ()
    sources: Tuple[SourcePath, ...] = ()
    warnings: Tuple[str, ...] = ()
    decoded: FrozenSet[str] = frozenset()
    ptrsize: int = 8
    big_endian: bool = False
    symbol_count: int = 0
    #: Set when a cap left out type chains, type information records or source paths (the tuples above then hold
    #: only the first ones; there are more).
    chains_truncated: bool = False
    type_infos_truncated: bool = False
    sources_truncated: bool = False
    #: Set when the caller could not read all of the data into the image (a size cap, a short read): every count
    #: taken from the image (string literals, type names, source paths) may then be a lower bound.
    image_partial: bool = False

    @property
    def is_nim(self) -> bool:
        return self.detection.is_nim

    def entries_by_address(self) -> Dict[int, List[Entry]]:
        table: Dict[int, List[Entry]] = {}
        for entry in self.entries:
            table.setdefault(entry.address, []).append(entry)
        return table

    def functions(self) -> List[Entry]:
        return [e for e in self.entries if e.is_function]

    def runtime_functions(self) -> List[Entry]:
        return [e for e in self.entries if e.is_function and e.symbol.kind in (KIND_RUNTIME, KIND_MAIN)]


def component_path(module: ModulePath) -> Tuple[str, ...]:
    """The component path a module's functions are grouped under (``Nim/<category>/[package/]<module>``)."""
    label = CATEGORY_LABELS.get(module.category, CATEGORY_LABELS[CATEGORY_PROJECT])
    if module.category == CATEGORY_STDLIB:
        return (ROOT_LABEL, label, module.name)
    if module.category == CATEGORY_NIMBLE:
        inner = module.path
        if module.package and inner.startswith(module.package + "/"):
            inner = inner[len(module.package) + 1:]
        return (ROOT_LABEL, label, module.package or "?", inner.replace("/", "."))
    return (ROOT_LABEL, label, module.path.replace("/", "."))


def _check(cancelled: Cancelled) -> None:
    if cancelled is not None and cancelled():
        raise AnalysisCancelled("analysis cancelled")


def _demangle_all(symbols: Sequence[SymbolInput], style: Optional[str], allow_160: bool,
                  cancelled: Cancelled) -> List[Tuple[SymbolInput, NimSymbol]]:
    found: List[Tuple[SymbolInput, NimSymbol]] = []
    memo: Dict[str, Optional[NimSymbol]] = {}  # repeated names (crafted or not) are decoded once
    for item in symbols:
        _check(cancelled)  # a crafted symbol can take a large fraction of a second to decode
        if item.name in memo:
            result = memo[item.name]
        else:
            result = memo[item.name] = demangle(item.name, style=style, allow_160=allow_160)
        if result is not None:
            found.append((item, result))
    return found


def _infer_style(results: Sequence[Tuple[SymbolInput, NimSymbol]]) -> Tuple[Optional[str], List[str]]:
    votes = StyleVotes()
    reasons: List[str] = []
    for _item, symbol in results:
        if symbol.scheme in (SCHEME_V16, SCHEME_V24, SCHEME_ITANIUM) and symbol.encoded_module:
            votes.add_unique(symbol.encoded_module)
        if symbol.scheme == SCHEME_V24:
            votes.digits += 5.0
        if symbol.kind in (KIND_INIT, KIND_DATINIT, KIND_HCRINIT):
            if symbol.encoded_module.startswith(("atp", "atn")):
                votes.digits += 3.0
            version = version_from_path(symbol.module.raw) if symbol.module is not None else None
            if version:
                major_minor = tuple(int(x) for x in version.split(".")[:2])
                if major_minor >= (2, 2):
                    votes.digits += 10.0
                else:
                    votes.ords += 10.0
        if symbol.encoded_module.startswith("pkgZ"):
            votes.digits += 2.0
    style = votes.style()
    if style is not None:
        reasons.append(f"unique module names decoded as {'Nim >= 2.2' if style == STYLE_DIGITS else 'Nim <= 2.0'}"
                       f" names (evidence {votes.digits:g} : {votes.ords:g})")
    return style, reasons


def _wants_160(symbols: Sequence[SymbolInput], results: Sequence[Tuple[SymbolInput, NimSymbol]],
               cancelled: Cancelled = None) -> bool:
    """Nim 1.6.0 names (``name_module_N``) are plausible: no other form, several hits on library modules.

    A name of the 1.6.2+ form without the ``u`` marker whose 1.6.0 reading
    is a mangled operator or hook (``dollar__main_7``) is no evidence
    against 1.6.0: that is how 1.6.0 writes ``$`` of module ``main``.  Each
    distinct name is looked at once, and ``cancelled`` is polled throughout.
    """
    older: Dict[str, bool] = {}
    for item, symbol in results:
        if symbol.scheme == SCHEME_V24 or symbol.scheme == SCHEME_V16 and symbol.counter.startswith("u"):
            return False
        if symbol.scheme != SCHEME_V16:
            continue
        if item.name not in older:
            _check(cancelled)  # a crafted symbol can take a large fraction of a second to decode
            reading = demangle(item.name, allow_160=True)
            older[item.name] = reading is not None and reading.scheme == SCHEME_V160
        if not older[item.name]:
            return False
    hits = 0
    seen: Set[str] = set()
    for index, item in enumerate(symbols):
        if index & 0xFFF == 0:
            _check(cancelled)
        name = item.name
        if not isinstance(name, str) or len(name) > MAX_SYMBOL or name in seen:
            continue
        seen.add(name)
        match = _V160_HINT.match(name)
        if match is None:
            continue
        try:
            path = decode_unique_ords(match.group(1))
        except ParseError:
            continue
        if path in STDLIB_MODULES:
            hits += 1
            if hits >= 3:
                return True
    return False


_MODULE_LIKE = re.compile(r"^[a-z][a-z0-9_]*$")


def _type_modules(names: Sequence[RttiName]) -> Dict[str, str]:
    """``type name -> module name`` for the qualified types the type information names."""
    table: Dict[str, str] = {}
    for name in names:
        for ref in name.chain:
            if ref.module:
                table.setdefault(ref.short, ref.module)
                table.setdefault(ref.name, ref.module)
    return table


def _resolve_owners(entries: List[Entry], type_modules: Optional[Dict[str, str]] = None) -> List[Entry]:
    """Give ``--debugger:native`` entries (owner, no module) the module their owner belongs to.

    An owner is a module (known from the other names or the standard
    library), a routine (whose own module is used), or a type (hooks such
    as ``=destroy`` belong to their type; ``type_modules`` maps type names
    to the module the type information names).  An all-lowercase owner that
    is none of these is taken as a module the other names do not reveal.
    """
    by_module_name: Dict[str, ModulePath] = {}
    for entry in entries:
        if entry.module is not None:
            by_module_name.setdefault(entry.module.name, entry.module)
    types = type_modules or {}
    by_routine: Dict[str, ModulePath] = {}
    resolved = list(entries)
    routines = {e.symbol.name for e in resolved if e.symbol.kind == KIND_PROC}
    fallback_done = False
    for _round in range(8):
        changed = False
        for index, entry in enumerate(resolved):
            if entry.module is not None:
                if entry.symbol.kind == KIND_PROC:
                    by_routine.setdefault(entry.symbol.name, entry.module)
                continue
            owner = entry.symbol.owner
            if not owner:
                continue
            module = by_module_name.get(owner)
            if module is None and owner in STDLIB_BY_NAME:
                module = simplify(STDLIB_BY_NAME[owner], unique=True)
            if module is None:
                module = by_routine.get(owner)
            if module is None and owner in types:
                module = by_module_name.get(types[owner])
            if module is not None:
                resolved[index] = replace(entry, module=module)
                changed = True
        if changed:
            continue
        if fallback_done:
            break
        # routines the new modules own resolve in the next round
        fallback_done = True
        for index, entry in enumerate(resolved):
            owner = entry.symbol.owner
            if entry.module is None and owner and _MODULE_LIKE.match(owner) and owner not in routines:
                module = ModulePath(owner, CATEGORY_PROJECT, owner, owner)
                by_module_name.setdefault(owner, module)
                resolved[index] = replace(entry, module=module)
    return resolved


def _better(old: ModulePath, new: ModulePath) -> ModulePath:
    """The more informative of two paths of one module (the longer path, a known version)."""
    if new.nim_version and not old.nim_version:
        return replace(old, nim_version=new.nim_version) if len(old.path) >= len(new.path) else new
    return new if len(new.path) > len(old.path) else old


def _modules(entries: Sequence[Entry]) -> Tuple[ModuleInfo, ...]:
    paths: Dict[Tuple[str, ...], ModulePath] = {}
    functions: Dict[Tuple[str, ...], List[int]] = {}
    data: Dict[Tuple[str, ...], List[int]] = {}
    init: Dict[Tuple[str, ...], List[int]] = {}
    for entry in entries:
        module = entry.module
        if module is None or entry.symbol.kind in (KIND_RUNTIME, KIND_MAIN):
            continue
        key = module.key
        paths[key] = _better(paths[key], module) if key in paths else module
        if entry.symbol.kind in (KIND_INIT, KIND_DATINIT, KIND_HCRINIT):
            init.setdefault(key, []).append(entry.address)
        elif entry.is_function:
            functions.setdefault(key, []).append(entry.address)
        else:
            data.setdefault(key, []).append(entry.address)
    result = []
    for key in sorted(paths, key=lambda k: (k[0], "/".join(k[1:]).lower())):
        path = paths[key]
        if path.category == CATEGORY_STDLIB and path.name in STDLIB_BY_NAME and "/" not in path.path:
            path = replace(path, path=STDLIB_BY_NAME[path.name])
        result.append(ModuleInfo(key, path, tuple(sorted(set(functions.get(key, ())))),
                                 tuple(sorted(set(data.get(key, ())))), tuple(sorted(set(init.get(key, ()))))))
    return tuple(result)


def analyze(image: MemoryImage, symbols: Sequence[SymbolInput] = (), options: Optional[RecoverOptions] = None, *,
            progress: Progress = None, cancelled: Cancelled = None) -> NimAnalysis:
    """Analyze ``image`` (the data sections, with the code ranges) and ``symbols``."""
    options = options or RecoverOptions()
    # what the caller could not read into the image (a size cap, a short read): the analysis is partial
    warnings: List[str] = list(getattr(image, "warnings", ()))
    image_partial = bool(warnings)
    decoded: Set[str] = set()
    entries: List[Entry] = []
    style: Optional[str] = None
    style_reasons: List[str] = []
    chains: List[RttiName] = []
    infos: List[TypeInfo] = []
    chains_truncated = infos_truncated = sources_truncated = False
    if options.rtti:
        if progress is not None:
            progress("Looking for run-time type information")
        # one record past each cap tells a cut list from one that holds exactly the cap
        chains = find_type_chains(image, cancelled, MAX_TYPE_CHAINS + 1)
        if len(chains) > MAX_TYPE_CHAINS:
            chains_truncated = True
            del chains[MAX_TYPE_CHAINS:]
            warnings.append(f"at least {MAX_TYPE_CHAINS} type chains (cap reached); only the first "
                            f"{MAX_TYPE_CHAINS} type chains are reported")
        infos = find_type_infos(image, cancelled, MAX_TYPE_INFOS + 1)
        if len(infos) > MAX_TYPE_INFOS:
            infos_truncated = True
            del infos[MAX_TYPE_INFOS:]
            warnings.append(f"at least {MAX_TYPE_INFOS} type information records (cap reached); only the first "
                            f"{MAX_TYPE_INFOS} type information records are reported")
        decoded.add("rtti")
    _check(cancelled)
    if options.symbols and symbols:
        if progress is not None:
            progress(f"Demangling {len(symbols)} symbols")
        first = _demangle_all(symbols, None, False, cancelled)
        style, style_reasons = _infer_style(first)
        allow_160 = options.allow_160 if options.allow_160 is not None else _wants_160(symbols, first, cancelled)
        if allow_160:
            warnings.append("names are read in the Nim 1.6.0 form (name_module_N) as well")
        results = _demangle_all(symbols, style, allow_160, cancelled) if style is not None or allow_160 else first
        seen: Set[Tuple[int, str]] = set()
        for item, symbol in results:
            key = (item.address, item.name)
            if key in seen:
                continue
            seen.add(key)
            entries.append(Entry(item.address, symbol, item.is_function, symbol.module))
        entries = _resolve_owners(entries, _type_modules(list(chains) + [info.name for info in infos]))
        decoded.add("symbols")
    _check(cancelled)
    scan: Optional[StringScan] = None
    if options.strings:
        scan = scan_strings(image, kind=options.string_kind, max_length=options.max_literal,
                            max_strings=options.max_strings, progress=progress, cancelled=cancelled)
        if scan.truncated:
            if len(scan.strings) >= options.max_strings:
                warnings.append(f"at least {options.max_strings} string literals (cap reached); only the first "
                                f"{options.max_strings} string literals are reported")
            else:
                warnings.append(f"the string literal scan stopped at a limit (cap reached); at least "
                                f"{len(scan.strings)} string literals, more may exist")
        decoded.add("strings")
    _check(cancelled)
    sources: List[SourcePath] = []
    if options.strings or options.rtti:
        sources = find_source_paths(image, cancelled=cancelled, limit=MAX_SOURCE_PATHS + 1)
        if len(sources) > MAX_SOURCE_PATHS:
            sources_truncated = True
            del sources[MAX_SOURCE_PATHS:]
            warnings.append(f"at least {MAX_SOURCE_PATHS} source paths (cap reached); only the first "
                            f"{MAX_SOURCE_PATHS} source paths are reported")
    _check(cancelled)
    markers = find_markers(image, cancelled)
    symbols_found = [e.symbol for e in entries]
    # only literals that are text (or referenced) count: the layout also matches binary data of other programs
    plausible = scan.plausible() if scan is not None else 0
    detection = detect(symbols_found, markers, plausible, len(chains), len(infos))
    hints = build_hints(symbols_found, literal_kind=scan.kind if scan is not None and plausible else "",
                        chains=len(chains), type_infos=len(infos), markers=markers, style=style)
    if style_reasons:
        hints = replace(hints, reasons=hints.reasons + tuple(style_reasons))
    path_version = stdlib_version(sources)
    if path_version and not hints.nim_version:
        hints = replace(hints, nim_version=path_version, version_range=path_version,
                        reasons=hints.reasons + (f"source paths of the standard library name Nim {path_version}",))
    return NimAnalysis(detection, hints, tuple(sorted(entries, key=lambda e: (e.address, e.symbol.raw))),
                       _modules(entries), scan, tuple(chains), tuple(infos), tuple(sources), tuple(warnings),
                       frozenset(decoded), image.ptrsize, image.big_endian, len(symbols),
                       chains_truncated, infos_truncated, sources_truncated, image_partial)
