"""Plugin registration (commands, settings) and the command implementations.

Every command that reads the whole view runs as a cancellable background
task, one at a time per view.  The analysis of a view is kept for the
session (in ``bv.session_data``), so a second command does not analyze the
view again; it is dropped when the view's segments change (rebase).
"""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.demangle import demangle
from .core.errors import AnalysisCancelled
from .core.recover import NimAnalysis, RecoverOptions, analyze
from .core.report import export, markdown_report, plaintext_report

__all__ = ["MENU", "SETTINGS_GROUP", "AnalyzeTask", "ExportTask", "Options", "register"]

MENU = "Nim Recover"
SETTINGS_GROUP = "nim_recover"
CACHE_KEY = "nim_recover.analysis"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()
_RECOGNIZER: Dict[str, object] = {}

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("renameFunctions", {
        "title": "Rename functions",
        "type": "boolean",
        "default": True,
        "description": ("Rename Nim functions to module::name (main::greet, strutils::split). The mangled name stays "
                        "the symbol's raw name; names you gave are kept."),
    }),
    ("createComponents", {
        "title": "Group functions into components",
        "type": "boolean",
        "default": True,
        "description": ("Group the recovered functions into components: Nim / Project, Nimble packages, Standard "
                        "library (one component per module) and Runtime."),
    }),
    ("defineStrings", {
        "title": "Define string literals",
        "type": "boolean",
        "default": True,
        "description": ("Type every NimStringV1/NimStringV2 literal (header struct plus character array), label it "
                        "nimstr_<text> and type the NimStringV2 constants that point at it."),
    }),
    ("labelTypes", {
        "title": "Label type information",
        "type": "boolean",
        "default": True,
        "description": ("Label run-time type names (nimrtti_<type>), type the TNimType/TNimTypeV2 records and "
                        "comment them with the type they describe."),
    }),
    ("comments", {
        "title": "Comment type names",
        "type": "boolean",
        "default": True,
        "description": "Add a comment with the inheritance chain or type name to labelled type information.",
    }),
    ("requireDetection", {
        "title": "Only change Nim binaries",
        "type": "boolean",
        "default": True,
        "description": ("Change a view only when it is detected as a Nim binary. The report is shown either way; "
                        "turn this off to apply what was found to binaries that score below the threshold."),
    }),
    ("maxStrings", {
        "title": "Maximum string literals",
        "type": "number",
        "default": 200000,
        "minValue": 0,
        "maxValue": 1000000,
        "description": "Stop after this many string literals (0 disables the string literal scan).",
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a command that changes the view.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
    ("autoRun", {
        "title": "Run automatically",
        "type": "boolean",
        "default": False,
        "description": ("Run Recover All when the initial analysis of a newly opened binary finishes and the binary "
                        "is detected as a Nim binary (views recovered before are skipped)."),
    }),
    ("stringRecognizer", {
        "title": "Show Nim strings in decompiled code",
        "type": "boolean",
        "default": False,
        "description": ("Register a decompiler string recognizer that shows the text of Nim string literals where "
                        "code refers to them (needs a Binary Ninja with the string recognizer API; takes effect after "
                        "a restart). Python recognizers run for every constant, so this slows down the analysis of "
                        "very large binaries."),
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    rename_functions: bool = True
    create_components: bool = True
    define_strings: bool = True
    label_types: bool = True
    comments: bool = True
    require_detection: bool = True
    max_strings: int = 200000
    show_report: bool = True
    auto_run: bool = False
    string_recognizer: bool = False

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str):
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:  # API differences: fall back to the default
                return _DEFAULTS[name]

        try:
            max_strings = max(0, min(1_000_000, int(read("maxStrings", "get_integer"))))
        except (TypeError, ValueError):
            max_strings = int(_DEFAULTS["maxStrings"])
        return cls(
            rename_functions=bool(read("renameFunctions", "get_bool")),
            create_components=bool(read("createComponents", "get_bool")),
            define_strings=bool(read("defineStrings", "get_bool")),
            label_types=bool(read("labelTypes", "get_bool")),
            comments=bool(read("comments", "get_bool")),
            require_detection=bool(read("requireDetection", "get_bool")),
            max_strings=max_strings,
            show_report=bool(read("showReport", "get_bool")),
            auto_run=bool(read("autoRun", "get_bool")),
            string_recognizer=bool(read("stringRecognizer", "get_bool")),
        )


def _file_name(bv) -> str:
    name = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return name.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _view_title(bv) -> str:
    return f"{MENU}: {_file_name(bv)}"


def _notify(text: str, *, level: str = "info", quiet: bool = False) -> None:
    """Log ``text`` and, in the UI, show it in a message box (``quiet`` only logs)."""
    adapter.log(level, text)
    if not quiet and adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


# --------------------------------------------------------------------------- per-view state


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _layout_key(bv) -> Tuple:
    segments = tuple((s.start, s.end) for s in (getattr(bv, "segments", None) or []))
    return getattr(bv, "start", 0), getattr(bv, "end", 0), segments


def _session(bv) -> Optional[Dict]:
    data = getattr(bv, "session_data", None)
    return data if isinstance(data, dict) else None


def _cached_entry(bv) -> Optional[Tuple]:
    """``(layout key, analysis, maxStrings it was made with)`` of an earlier command (``None`` if absent or
    stale)."""
    data = _session(bv)
    entry = data.get(CACHE_KEY) if data is not None else None
    if not entry or entry[0] != _layout_key(bv):
        return None
    return entry


def cached_analysis(bv) -> Optional[NimAnalysis]:
    """The analysis of ``bv`` from an earlier command of this session (``None`` if absent or stale)."""
    entry = _cached_entry(bv)
    return entry[1] if entry is not None else None


def _cache(bv, analysis: NimAnalysis, max_strings: int) -> NimAnalysis:
    data = _session(bv)
    if data is not None:
        try:
            data[CACHE_KEY] = (_layout_key(bv), analysis, max_strings)
        except Exception as exc:  # the session store is an optimization only
            adapter.log("debug", f"could not cache the analysis: {exc}")
    if _RECOGNIZER:  # the recognizer is registered only at startup: without it the tables have no reader
        adapter.publish_strings(bv, analysis)
    return analysis


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    """Start ``task`` unless another task of this plugin is running on ``bv``."""
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        if getattr(task, "quiet", False):  # the automatic run: no message box from an event callback
            adapter.log("info", f"{MENU} is already running on {_file_name(bv)}; the automatic run is skipped")
            return None
        _notify(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in the "
                "status bar) and try again.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.guard: Optional[object] = None
        self.completed = False

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled; nothing was changed")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _analysis(self, options: "Options", *, symbols: bool = True, strings: bool = True,
                  rtti: bool = True) -> NimAnalysis:
        """The cached analysis when it has the parts asked for, else a new one.

        A cached string scan that stopped at a lower ``maxStrings`` than the
        current setting is not reused.
        """
        entry = _cached_entry(self.bv)
        cached = entry[1] if entry is not None else None
        wanted = {name for name, on in (("symbols", symbols), ("strings", strings and options.max_strings > 0),
                                        ("rtti", rtti)) if on}
        if cached is not None and wanted <= cached.decoded:
            cut_short = cached.strings is not None and cached.strings.truncated and \
                options.max_strings > (entry[2] if len(entry) > 2 else 0)
            if not cut_short:
                return cached
        self._progress("Reading the view")
        image = adapter.image_from_view(self.bv)
        symbol_list = adapter.view_symbols(self.bv) if symbols else []
        recover = RecoverOptions(symbols=symbols, strings=strings and options.max_strings > 0, rtti=rtti,
                                 max_strings=max(1, options.max_strings))
        analysis = analyze(image, symbol_list, recover, progress=self._progress, cancelled=self._cancelled)
        return _cache(self.bv, analysis, options.max_strings)


class AnalyzeTask(_Task):
    """Analyze a view and apply the steps ``mode`` selects.

    Modes: ``all`` (everything the settings allow), ``rename``,
    ``components``, ``strings``, ``types`` and ``report`` (no changes).
    ``quiet`` (the automatic run) shows no message boxes and does nothing at
    all for views that are not Nim binaries.
    """

    MODES = ("all", "rename", "components", "strings", "types", "report")

    def __init__(self, bv, mode: str = "all", options: Optional[Options] = None, *, quiet: bool = False) -> None:
        if mode not in self.MODES:
            raise ValueError(f"unknown mode {mode!r}")
        super().__init__(bv, "analyzing")
        self.mode = mode
        self.options = options or Options.from_settings(bv)
        self.quiet = quiet
        self.analysis: Optional[NimAnalysis] = None
        self.summary: Optional[adapter.ApplySummary] = None

    def _apply_options(self) -> adapter.ApplyOptions:
        opts = self.options
        mode = self.mode
        return adapter.ApplyOptions(
            rename_functions=mode in ("all", "rename") and opts.rename_functions,
            components=mode in ("all", "components") and opts.create_components,
            strings=mode in ("all", "strings") and opts.define_strings and opts.max_strings > 0,
            rtti=mode in ("all", "types") and opts.label_types,
            comments=opts.comments)

    def _run(self) -> None:
        mode = self.mode
        needs_symbols = mode in ("all", "rename", "components", "types", "report")
        # the literals are detection evidence too: without them a stripped binary that Recover All detects would
        # not be detected by a single-step command (the scan runs once and is cached for the later commands)
        needs_strings = mode in ("all", "strings", "report") or self.options.require_detection
        analysis = self.analysis = self._analysis(self.options, symbols=needs_symbols, strings=needs_strings,
                                                  rtti=True)
        name = _file_name(self.bv)
        for warning in analysis.warnings:
            adapter.log("warn", warning)
        if not analysis.is_nim and self.quiet:
            adapter.log("debug", f"{name} is not detected as a Nim binary; the automatic run did nothing")
            return
        report = mode == "report" or self.options.show_report
        applied: Tuple[Tuple[str, str], ...] = ()
        if mode != "report":
            if not analysis.is_nim and self.options.require_detection:
                text = (f"{name} is not detected as a Nim binary (score {analysis.detection.score:g}); nothing "
                        "was changed. Turn off the setting nim_recover.requireDetection to apply what was found "
                        "anyway.")
                if report:
                    adapter.log("info", text)
                else:
                    _notify(text)
            else:
                apply = self._apply_options()
                if self._cancelled():
                    adapter.log("warn", "cancelled before applying; nothing was changed")
                    return
                self.summary = adapter.apply_analysis(self.bv, analysis, apply, progress=self._progress,
                                                      cancelled=self._cancelled)
                if self.summary.cancelled:
                    return
                applied = tuple(self.summary.rows(apply))
                adapter.log("info", self._summary_line(analysis, self.summary))
        if report:
            title = _view_title(self.bv)
            adapter.show_report(self.bv, title, markdown_report(analysis, title, applied),
                                plaintext_report(analysis, title, applied))
        self.completed = True

    @staticmethod
    def _summary_line(analysis: NimAnalysis, s: adapter.ApplySummary) -> str:
        return (f"{len(analysis.entries)} Nim symbols ({s.functions_renamed} functions renamed, {s.names_kept} user "
                f"names kept), {s.functions_grouped} functions grouped, {s.strings_defined} string literals, "
                f"{s.rtti_named} type names, {s.errors} errors")


class ExportTask(_Task):
    """Write the analysis of the view to ``path`` as JSON."""

    def __init__(self, bv, path: str, options: Optional[Options] = None) -> None:
        super().__init__(bv, "exporting")
        self.path = path
        self.options = options or Options.from_settings(bv)

    def _run(self) -> None:
        analysis = self._analysis(self.options)
        data = export(analysis, cancelled=self._cancelled, progress=self._progress)
        data["file"] = _file_name(self.bv)
        self._progress("Encoding the export")
        blocks = self._encode(data)
        del data
        target = Path(self.path)
        try:
            with target.open("w", encoding="utf-8") as stream:  # the file is touched only once encoding finished
                for block in blocks:
                    stream.write(block)
                stream.write("\n")
        except OSError as exc:
            _notify(f"Could not write {target}: {exc}", level="error")
            return
        _notify(f"Exported {len(analysis.entries)} symbols, {len(analysis.modules)} modules and "
                f"{len(analysis.strings.strings) if analysis.strings else 0} string literals of "
                f"{_file_name(self.bv)} to {target}.")
        self.completed = True

    _BLOCK_CHARS = 1 << 20
    #: Characters of a long string value that one JSON-escaping call covers.
    _SLICE_CHARS = 1 << 16

    def _encode(self, data: dict) -> list:
        """``json.dumps(data, indent=1, ensure_ascii=False)`` as a list of blocks of about 1 MiB characters.

        The text is built once (no concatenated or encoded copy of the whole
        document), and cancellation is polled while it is built.  A string
        literal's value can be tens of millions of characters: the encoder
        gets a short placeholder instead, and the value is escaped here slice
        by slice (JSON escapes each character on its own, so the slices join
        up), so that no single escaping call, join or write covers more than
        about a block.
        """
        encoder = json.JSONEncoder(indent=1, ensure_ascii=False)
        long_values: Dict[str, str] = {}
        strings = data.get("strings")
        for index, item in enumerate(strings["items"] if isinstance(strings, dict) else ()):
            value = item.get("value")
            if isinstance(value, str) and len(value) > self._SLICE_CHARS:
                # no other text of the export holds a NUL (describe_value escapes it; names and paths are C
                # strings), so this placeholder's encoded form is a chunk of its own that nothing else yields
                placeholder = f"\0nim-recover-value-{index}\0"
                long_values[encoder.encode(placeholder)] = value
                item["value"] = placeholder
        blocks = []
        pending = []
        size = 0

        def add(chunk: str) -> None:
            nonlocal pending, size
            pending.append(chunk)
            size += len(chunk)
            if size >= self._BLOCK_CHARS:
                if self._cancelled():
                    raise AnalysisCancelled("export cancelled")
                blocks.append("".join(pending))
                pending = []
                size = 0

        for count, chunk in enumerate(encoder.iterencode(data)):
            value = long_values.pop(chunk, None) if long_values else None
            if value is None:
                add(chunk)
            else:
                add('"')
                for start in range(0, len(value), self._SLICE_CHARS):
                    add(encoder.encode(value[start:start + self._SLICE_CHARS])[1:-1])
                add('"')
            if count & 0xFFFF == 0xFFFF and self._cancelled():
                raise AnalysisCancelled("export cancelled")
        blocks.append("".join(pending))
        return blocks


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _start(bv, mode: str) -> Optional[AnalyzeTask]:
    if bv is None:
        raise ValueError(f"{MENU} needs a view")
    return _launch(bv, AnalyzeTask(bv, mode))  # type: ignore[return-value]


def recover_all(bv) -> Optional[AnalyzeTask]:
    """Command: rename, group, define strings and label type information."""
    return _start(bv, "all")


def rename_functions(bv) -> Optional[AnalyzeTask]:
    """Command: demangle and rename the Nim functions."""
    return _start(bv, "rename")


def group_functions(bv) -> Optional[AnalyzeTask]:
    """Command: group the Nim functions into components by package and module."""
    return _start(bv, "components")


def define_strings(bv) -> Optional[AnalyzeTask]:
    """Command: type and label the Nim string literals."""
    return _start(bv, "strings")


def label_types(bv) -> Optional[AnalyzeTask]:
    """Command: label the run-time type information."""
    return _start(bv, "types")


def show_report_command(bv) -> Optional[AnalyzeTask]:
    """Command: analyze and report without changing the view."""
    return _start(bv, "report")


def export_analysis(bv) -> Optional[ExportTask]:
    """Command: ask for a file and write the analysis as JSON."""
    default = f"{_file_name(bv)}.nim-recover.json"
    path = bn.get_save_filename_input("Export Nim analysis to", "JSON (*.json)", default)
    if not path:
        return None
    return _launch(bv, ExportTask(bv, str(path)))  # type: ignore[return-value]


def demangle_name_command(bv) -> Optional[str]:
    """Command: demangle a name typed by the user and show the result."""
    text = bn.get_text_line_input("Nim symbol to demangle:", f"{MENU}: Demangle Name")
    if not text:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    name = str(text).strip()
    analysis = cached_analysis(bv) if bv is not None else None
    style = analysis.hints.style if analysis is not None else None
    result = demangle(name, style=style)
    if result is None:
        message = f"{name} is not a Nim symbol name."
    else:
        module = result.module
        lines = [f"Nim name: {result.name}", f"Kind: {result.kind}", f"Scheme: {result.scheme}"]
        if module is not None:
            lines.append(f"Module: {module.display} ({module.category}; decoded path {module.raw})")
        if result.owner:
            lines.append(f"Owner: {result.owner}")
        if result.wrapper:
            lines.append(f"C++ mangling removed: {result.wrapper}" +
                         (f"; parameters: {', '.join(result.params)}" if result.params else ""))
        if result.counter:
            lines.append(f"Disambiguator: {result.counter}")
        message = "\n".join(lines)
    adapter.log("info", message)
    if adapter.ui_enabled():
        adapter.show_message(MENU, message)
    return message


def remove_components_command(bv) -> int:
    """Command: remove the Nim component tree."""
    removed = adapter.remove_components(bv)
    _notify(f"Removed the {adapter.COMPONENT_ROOT} components of {_file_name(bv)}." if removed else
            f"{_file_name(bv)} has no {adapter.COMPONENT_ROOT} components.")
    return removed


def _on_initial_analysis(bv) -> None:
    """Analysis-completion event: start Recover All when the ``autoRun`` setting is on."""
    try:
        if not Options.from_settings(bv).auto_run:
            return
        if adapter.view_state_found(bv):
            return  # recovered before (a saved database, also of version 1.0.0); corrupt data counts as well
        _launch(bv, AnalyzeTask(bv, "all", quiet=True))
    except Exception as exc:  # an event callback must never raise into the core
        adapter.log("error", f"automatic run failed: {exc}")


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("Recover All", "Rename Nim functions, group them by module, define string literals and label type information",
     recover_all),
    ("Rename Functions", "Demangle the Nim function names to module::name", rename_functions),
    ("Group Functions into Components", "Group the Nim functions into components by package and module",
     group_functions),
    ("Define String Literals", "Type and label the NimStringV1/NimStringV2 string literals", define_strings),
    ("Label Type Information", "Label the run-time type names and type information records", label_types),
    ("Show Report (No Changes)", "Detect Nim, decode the names, strings and types and report without changing "
                                 "the view", show_report_command),
    ("Export Analysis...", "Save the demangled symbols, modules, strings and type names as JSON", export_analysis),
    ("Demangle Name...", "Demangle one Nim symbol name", demangle_name_command),
    ("Remove Nim Components", "Remove the Nim component tree this plugin made", remove_components_command),
)


def register() -> None:
    """Register settings, commands, the automatic-run event and (if enabled) the string recognizer once."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for name, description, action in COMMANDS:
        bn.PluginCommand.register(f"{MENU}\\{name}", description, _safe(action), _safe_check(_has_view))
    event = getattr(getattr(bn, "BinaryViewType", None), "add_binaryview_initial_analysis_completion_event", None)
    if callable(event):
        event(_on_initial_analysis)
    if Options.from_settings().string_recognizer:
        try:
            recognizer = adapter.register_string_recognizer()
        except Exception as exc:  # never let an optional feature break the plugin
            adapter.log("warn", f"the decompiler string recognizer could not be registered: {exc}")
            recognizer = None
        if recognizer is not None:
            _RECOGNIZER["instance"] = recognizer
