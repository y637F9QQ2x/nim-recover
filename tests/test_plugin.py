"""plugin.py commands, settings and background tasks against the fake API."""

import json

import pytest

import binaryninja as bn
import nimfixtures as nf
from nim_recover import bn_adapter as adapter
from nim_recover import plugin
from test_core_strings import v2

NAME = "nim2.2.10-orc-c-linux64"


@pytest.fixture(autouse=True)
def _fresh_registration(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


@pytest.fixture
def view():
    return nf.view(NAME, filename="/samples/agent.bin")


def _register_settings(**values):
    plugin._register_settings()
    settings = bn.Settings()
    for name, value in values.items():
        kind = dict(plugin.SETTINGS)[name]["type"]
        if kind == "boolean":
            settings.set_bool(plugin._key(name), value)
        else:
            settings.set_integer(plugin._key(name), value)


def _greet(name=NAME):
    return next(a for a, _k, raw in nf.raw_symbols(name) if raw == "greet__main_u56")


# --------------------------------------------------------------------------- settings


def test_options_defaults_without_registered_settings():
    options = plugin.Options.from_settings()
    assert options == plugin.Options()
    assert options.rename_functions and options.create_components and options.define_strings
    assert options.require_detection and not options.auto_run and not options.string_recognizer
    assert options.max_strings == 200000


def test_options_from_settings_and_clamping():
    _register_settings(renameFunctions=False, maxStrings=5_000_000, showReport=False, autoRun=True,
                       stringRecognizer=True)
    options = plugin.Options.from_settings()
    assert not options.rename_functions and options.max_strings == 1_000_000 and not options.show_report
    assert options.auto_run and options.string_recognizer
    bn.Settings().set_integer(plugin._key("maxStrings"), -7)
    assert plugin.Options.from_settings().max_strings == 0


def test_options_survive_api_differences(monkeypatch):
    _register_settings()

    def broken(self, key, resource=None):
        raise RuntimeError("unsupported")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    monkeypatch.setattr(bn.Settings, "get_integer", lambda self, key, resource=None: "x")
    options = plugin.Options.from_settings()
    assert options.rename_functions and options.max_strings == 200000


def test_settings_schema_is_valid_json():
    plugin._register_settings()
    settings = bn.Settings()
    for name, props in plugin.SETTINGS:
        assert settings.contains(plugin._key(name))
        assert json.loads(json.dumps(props))["default"] == props["default"]
        assert props["description"] and props["title"]
    assert bn.Settings._groups[plugin.SETTINGS_GROUP] == plugin.MENU == "Nim Recover"


def test_unregistrable_setting_is_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert any("could not be registered" in t for level, t, _g in bn.LOG if level == "warn")


# --------------------------------------------------------------------------- commands


def test_recover_all(view):
    task = plugin.recover_all(view)
    assert task.completed and task.finished and task.analysis.is_nim
    s = task.summary
    assert s.functions_renamed > 150 and s.functions_grouped > 100 and s.strings_defined > 20 and s.errors == 0
    assert view.get_symbol_at(_greet()).full_name == "main::greet"
    state = view.query_metadata("nim_recover.state")
    assert state["modules"] == len(task.analysis.modules)
    assert state["format"] == "nim-recover-state" and state["version"] == 1
    [(shown_view, title, md, text)] = bn.REPORTS
    assert shown_view is view and title == "Nim Recover: agent.bin"
    assert "| Functions renamed |" in md and "| Compiler version | 2.2 - 2.3 |" in md
    assert "Functions renamed:" in text
    assert any("Nim symbols (" in t for _l, t, _g in bn.LOG)
    assert task.progress_history[0] == "Nim Recover: analyzing" and len(task.progress_history) > 2
    assert bn.MESSAGES == [] and not plugin._RUNNING
    assert adapter.table_for(view) is None       # no string recognizer is registered: nothing would read it


def test_string_tables_are_published_for_a_registered_recognizer(view, monkeypatch):
    monkeypatch.setitem(plugin._RECOGNIZER, "instance", object())
    try:
        plugin.define_strings(view)
        table = adapter.table_for(view)
        assert table is not None and table.by_address
    finally:
        adapter.forget_strings(view)


@pytest.mark.parametrize("command, renamed, grouped, strings, rtti", [
    (plugin.rename_functions, True, False, False, False),
    (plugin.group_functions, False, True, False, False),
    (plugin.define_strings, False, False, True, False),
    (plugin.label_types, False, False, False, True),
])
def test_single_step_commands(command, renamed, grouped, strings, rtti):
    view = nf.view("nim2.2.10-orc-c-linux64-typenames")
    task = command(view)
    s = task.summary
    assert bool(s.functions_renamed) == renamed and bool(s.functions_grouped) == grouped
    assert bool(s.strings_defined) == strings and bool(s.type_infos_typed) == rtti
    md = bn.REPORTS[-1][2]
    assert ("| Functions renamed |" in md) == renamed and ("| String literals defined |" in md) == strings


def test_report_changes_nothing(view):
    task = plugin.show_report_command(view)
    assert task.completed and task.summary is None and view.mutations == [] and len(bn.REPORTS) == 1
    assert "| Nim binary | yes" in bn.REPORTS[0][2] and "## Modules" in bn.REPORTS[0][2]


def test_settings_disable_each_step(view):
    _register_settings(renameFunctions=False, createComponents=False, defineStrings=False, labelTypes=False,
                       showReport=False)
    task = plugin.recover_all(view)
    s = task.summary
    assert (s.functions_renamed, s.functions_grouped, s.strings_defined, s.rtti_named) == (0, 0, 0, 0)
    assert bn.REPORTS == [] and task.completed
    assert not any(m[0] in ("symbol", "component", "data_var") for m in view.mutations)


def test_max_strings_zero_disables_the_string_scan(view):
    _register_settings(maxStrings=0)
    task = plugin.recover_all(view)
    assert task.analysis.strings is None and task.summary.strings_defined == 0


def test_views_that_are_not_nim(monkeypatch):
    bv = bn.BinaryView(b"\x90" * 128, start=0x1000)
    task = plugin.recover_all(bv)
    assert task.completed and task.summary is None and bv.mutations == []
    assert "| Nim binary | no" in bn.REPORTS[-1][2]
    assert any("not detected as a Nim binary" in t for _l, t, _g in bn.LOG)
    # without the report the message is shown in the UI
    _register_settings(showReport=False)
    bn.STATE["ui"] = True
    plugin.recover_all(bn.BinaryView(b"\x90" * 128, start=0x1000))
    assert any("not detected as a Nim binary" in text for _t, text, _b, _i in bn.MESSAGES)


def test_require_detection_off_applies_anyway():
    _register_settings(requireDetection=False, showReport=False)
    bv = bn.BinaryView(b"\0" * 64, start=0x1000)
    bv.define_auto_symbol(bn.auto_symbol(bn.SymbolType.FunctionSymbol, 0x1000, "greet__main_u56"))
    bv.add_fake_function(0x1000)
    task = plugin.rename_functions(bv)
    assert not task.analysis.is_nim and task.summary.functions_renamed == 1


def test_cached_analysis_is_reused_and_invalidated(view):
    plugin.show_report_command(view)
    first = plugin.cached_analysis(view)
    reads = len(view.reads)
    plugin.rename_functions(view)
    assert plugin.cached_analysis(view) is first and len(view.reads) == reads
    view._segments = view._segments[:-1]   # a rebase or segment change makes the cache stale
    assert plugin.cached_analysis(view) is None


def test_cache_misses_parts_and_session_errors(view, monkeypatch):
    _register_settings(maxStrings=0)
    plugin.label_types(view)          # no strings decoded
    cached = plugin.cached_analysis(view)
    assert "strings" not in cached.decoded
    bn.Settings().set_integer(plugin._key("maxStrings"), 10)
    plugin.define_strings(view)       # needs strings: analyzes again
    assert plugin.cached_analysis(view) is not cached

    class Broken(dict):
        def __setitem__(self, key, value):
            raise RuntimeError("read-only")

    monkeypatch.setattr(bn.BinaryView, "session_data", property(lambda self: Broken()))
    plugin.show_report_command(nf.view(NAME))
    assert any("could not cache" in t for level, t, _g in bn.LOG if level == "debug")


def _stripped_view():
    """No symbols; runtime strings worth 7 points (below the threshold of 10) and 25 text literals (10 more)."""
    head = b"fatal.nim\0sysFatal\0"
    blob = head + b"\0" * (-len(head) % 8) + b"".join(v2(f"message number {k}") for k in range(25))
    return bn.BinaryView(blob, start=0x4000, segments=[bn.Segment(0x4000, len(blob), bn.SegmentFlag.SegmentReadable)])


def test_detection_does_not_depend_on_the_command():
    """A single-step command scans the literals too, which can be the evidence that decides detection."""
    typed = plugin.label_types(_stripped_view())
    recovered = plugin.recover_all(_stripped_view())
    assert typed.analysis.is_nim == recovered.analysis.is_nim is True
    assert typed.analysis.detection.score == recovered.analysis.detection.score


def test_a_higher_max_strings_does_not_reuse_a_truncated_scan(view):
    _register_settings(maxStrings=5)
    first = plugin.show_report_command(view).analysis
    assert len(first.strings.strings) == 5 and first.strings.truncated
    plugin.show_report_command(view)
    assert plugin.cached_analysis(view) is first            # the same setting: reused
    bn.Settings().set_integer(plugin._key("maxStrings"), 1000)
    second = plugin.show_report_command(view).analysis
    assert second is not first and len(second.strings.strings) > 5
    bn.Settings().set_integer(plugin._key("maxStrings"), 500)
    assert plugin.show_report_command(view).analysis is second   # a complete scan serves a lower setting too


def test_one_task_per_view(view):
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.recover_all(view) is None
    assert any("already running" in t for level, t, _g in bn.LOG if level == "warn")
    plugin._RUNNING.clear()
    assert plugin.recover_all(view) is not None and not plugin._RUNNING


def test_task_start_failure_releases_the_guard(view, monkeypatch):
    def broken(self):
        raise RuntimeError("no thread")

    monkeypatch.setattr(plugin._Task, "start", broken)
    with pytest.raises(RuntimeError):
        plugin._launch(view, plugin.AnalyzeTask(view, "report"))
    assert not plugin._RUNNING


def test_task_failure_is_logged_and_shown(view, monkeypatch):
    def broken(*args, **kwargs):
        raise ValueError("kaput")

    monkeypatch.setattr(plugin, "analyze", broken)
    bn.STATE["ui"] = True
    task = plugin.recover_all(view)
    assert not task.completed and not plugin._RUNNING
    assert any("AnalyzeTask failed" in t and "kaput" in t for level, t, _g in bn.LOG if level == "error")
    assert any("failed" in text for _t, text, _b, _i in bn.MESSAGES)


def test_cancelled_tasks(view):
    task = plugin.AnalyzeTask(view, "all")
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and task.summary is None
    assert any("cancelled; nothing was changed" in t for _l, t, _g in bn.LOG)


def test_cancel_between_analysis_and_apply(view, monkeypatch):
    task = plugin.AnalyzeTask(view, "all")
    real = plugin._Task._analysis

    def analysis_then_cancel(self, *args, **kwargs):
        result = real(self, *args, **kwargs)
        self.cancelled = True
        return result

    monkeypatch.setattr(plugin._Task, "_analysis", analysis_then_cancel)
    plugin._launch(view, task)
    assert task.summary is None and not task.completed
    assert any("cancelled before applying" in t for _l, t, _g in bn.LOG)


def test_cancel_while_applying(view, monkeypatch):
    task = plugin.AnalyzeTask(view, "all")
    real = adapter.apply_analysis

    def cancelled_apply(bv, analysis, options, progress=None, cancelled=None):
        return real(bv, analysis, options, progress=progress, cancelled=lambda: True)

    monkeypatch.setattr(adapter, "apply_analysis", cancelled_apply)
    plugin._launch(view, task)
    assert task.summary.cancelled and not task.completed and bn.REPORTS == []


def test_unknown_mode():
    with pytest.raises(ValueError):
        plugin.AnalyzeTask(bn.BinaryView(b""), "everything")


def test_commands_need_a_view():
    with pytest.raises(ValueError):
        plugin.recover_all(None)


def test_quiet_run_on_a_non_nim_view():
    bv = bn.BinaryView(b"\x90" * 64)
    task = plugin.AnalyzeTask(bv, "all", quiet=True)
    plugin._launch(bv, task)
    assert not task.completed and bn.REPORTS == [] and bn.MESSAGES == []
    assert any("automatic run did nothing" in t for level, t, _g in bn.LOG if level == "debug")


def test_auto_run_event(view):
    plugin._on_initial_analysis(view)          # off by default
    assert view.mutations == []
    _register_settings(autoRun=True, showReport=False)
    plugin._on_initial_analysis(view)
    assert view.get_symbol_at(_greet()).full_name == "main::greet"
    count = len(view.mutations)
    plugin._on_initial_analysis(view)          # recovered before: the stored metadata says so
    assert len(view.mutations) == count


@pytest.mark.parametrize("key", ["nim_recover", "nim_recover.state"])
@pytest.mark.parametrize("value", [{"is_nim": True}, "corrupt", 7, ["x"]])
def test_auto_run_skips_views_recovered_before(view, key, value):
    """A database saved after a run (also by an earlier version, under the old key) is not changed again."""
    _register_settings(autoRun=True, showReport=False)
    view.store_metadata(key, value)
    plugin._on_initial_analysis(view)
    assert view.mutations == [] and not any(level == "error" for level, _t, _g in bn.LOG)


def test_auto_run_errors_are_contained(monkeypatch):
    _register_settings(autoRun=True)

    def broken(bv, task):
        raise RuntimeError("busy")

    monkeypatch.setattr(plugin, "_launch", broken)
    plugin._on_initial_analysis(bn.BinaryView(b""))
    assert any("automatic run failed: busy" in t for level, t, _g in bn.LOG if level == "error")


def test_export(view, tmp_path):
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_analysis(view)
    assert task.completed
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["file"] == "agent.bin" and data["detection"]["is_nim"]
    assert any(s["qualified"] == "main::greet" for s in data["symbols"])
    assert bn.PROMPTS[0][1][2] == "agent.bin.nim-recover.json"
    assert any("Exported" in t for _l, t, _g in bn.LOG)


def test_cancelled_export_writes_no_file(view, tmp_path):
    plugin.show_report_command(view)            # the analysis is cached: the export itself sees the cancel
    target = tmp_path / "out.json"
    task = plugin.ExportTask(view, str(target))
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and not target.exists() and not plugin._RUNNING
    assert any("cancelled; nothing was changed" in t for _l, t, _g in bn.LOG)


def test_export_cancelled_or_failing(view, tmp_path):
    assert plugin.export_analysis(view) is None              # no file chosen
    bn.queue_response("get_save_filename_input", str(tmp_path / "missing" / "dir" / "out.json"))
    task = plugin.export_analysis(view)
    assert not task.completed
    assert any("Could not write" in t for level, t, _g in bn.LOG if level == "error")


def test_demangle_name_command(view):
    bn.queue_response("get_text_line_input", "fakeHello__pkgZfakepkg_u1")
    message = plugin.demangle_name_command(view)
    assert "Nim name: fakeHello" in message and "Module: fakepkg (nimble" in message and "Disambiguator: u1" in message
    bn.queue_response("get_text_line_input", b"_Z15greet__main_u5611NimStringV2")
    message = plugin.demangle_name_command(None)
    assert "C++ mangling removed: itanium; parameters: string" in message
    bn.queue_response("get_text_line_input", "_ZN4main5greetE6string")
    assert "Owner: main" in plugin.demangle_name_command(view)
    bn.queue_response("get_text_line_input", "memcpy")
    assert plugin.demangle_name_command(view) == "memcpy is not a Nim symbol name."
    assert plugin.demangle_name_command(view) is None        # dialog cancelled
    bn.STATE["ui"] = True
    bn.queue_response("get_text_line_input", "NimMain")
    plugin.demangle_name_command(view)
    assert bn.MESSAGES and "Kind: main" in bn.MESSAGES[-1][1]


def test_demangle_uses_the_cached_style(view):
    plugin.show_report_command(view)   # 2.2: digits kept
    bn.queue_response("get_text_line_input", "helperProc__libZutil50_u4")
    assert "Module: lib/util50" in plugin.demangle_name_command(view)


def test_remove_components_command(view):
    plugin.group_functions(view)
    assert plugin.remove_components_command(view) == 1
    assert plugin.remove_components_command(view) == 0
    assert any("has no Nim components" in t for _l, t, _g in bn.LOG)


def test_safe_wrappers():
    def action(bv):
        raise RuntimeError("bad action")

    bn.STATE["ui"] = True
    assert plugin._safe(action)(None) is None
    assert any("bad action" in text for _t, text, _b, _i in bn.MESSAGES)

    def check(bv):
        raise RuntimeError("bad check")

    assert plugin._safe_check(check)(None) is False


def test_file_name_helper():
    assert plugin._file_name(bn.BinaryView(b"", filename="C:\\samples\\x.exe")) == "x.exe"
    assert plugin._file_name(bn.BinaryView(b"", filename="")) == "view"

    class NoFile:
        pass

    assert plugin._file_name(NoFile()) == "view"
    assert plugin._view_key(NoFile())[0] == "object"


def test_register_handles_recognizer_failures(monkeypatch):
    _register_settings(stringRecognizer=True)

    def broken():
        raise RuntimeError("License is not valid")

    monkeypatch.setattr(adapter, "register_string_recognizer", broken)
    plugin.register()
    assert any("could not be registered" in t for level, t, _g in bn.LOG if level == "warn")
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)


def test_export_text_is_unchanged_and_encoding_polls_cancellation(view, tmp_path, monkeypatch):
    plugin.show_report_command(view)            # cache the analysis
    monkeypatch.setattr(plugin.ExportTask, "_BLOCK_CHARS", 64)
    target = tmp_path / "out.json"
    task = plugin.ExportTask(view, str(target))
    plugin._launch(view, task)
    assert task.completed
    data = plugin.export(task._analysis(task.options))
    data["file"] = "agent.bin"
    with target.open(encoding="utf-8", newline="") as stream:
        written = stream.read()
    with (tmp_path / "ref.json").open("w", encoding="utf-8") as stream:
        stream.write(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    with (tmp_path / "ref.json").open(encoding="utf-8", newline="") as stream:
        assert written == stream.read()

    # a cancel after the analysis was exported stops the encoding and leaves no file
    real = plugin.export
    late = tmp_path / "late.json"
    task = plugin.ExportTask(view, str(late))

    def export_then_cancel(analysis, cancelled=None, **options):
        result = real(analysis, cancelled=cancelled, **options)
        task.cancel()
        return result

    monkeypatch.setattr(plugin, "export", export_then_cancel)
    plugin._launch(view, task)
    assert not task.completed and not late.exists() and not plugin._RUNNING


def _cache_a_large_literal(view, size):
    """Cache an analysis of ``view`` whose only string literal is ``size`` bytes that are not UTF-8."""
    from nim_recover.core.image import MemoryImage, Region
    from nim_recover.core.recover import SymbolInput, analyze

    value = (b"\xc3\xa9\xff\\" * (size // 4 + 1))[:size]
    analysis = analyze(MemoryImage([Region(0x100000, v2(value))]), [SymbolInput(0x1000, "NimMain")])
    assert [s.length for s in analysis.strings.strings] == [size]
    plugin._cache(view, analysis, plugin.Options().max_strings)
    return value


def test_export_writes_a_large_literal_in_bounded_pieces(view, tmp_path, monkeypatch):
    """The JSON encoder escaped a literal's whole text in one call (about 1 s with the GIL held for 64 MiB), and
    that text became one block to join and write."""
    import json.encoder

    from nim_recover.core.strings import describe_value

    value = _cache_a_large_literal(view, 4 << 20)
    escaped = []
    real_escape = json.encoder.encode_basestring

    def recording(text):
        escaped.append(len(text))
        return real_escape(text)

    target = tmp_path / "big.json"
    task = plugin.ExportTask(view, str(target))
    blocks = []
    real_encode = task._encode

    def encode(data):
        blocks.extend(real_encode(data))
        return blocks

    with monkeypatch.context() as patch:
        patch.setattr(json.encoder, "encode_basestring", recording)
        patch.setattr(task, "_encode", encode)
        plugin._launch(view, task)
    assert task.completed
    text = describe_value(value)
    assert len(text) > 4 * plugin.ExportTask._BLOCK_CHARS
    assert max(escaped) <= plugin.ExportTask._SLICE_CHARS
    # every block ends at the first piece that reaches the block size: at most one escaped slice (backslashes
    # doubled) past it
    assert len(blocks) > 4 and max(len(b) for b in blocks) < plugin.ExportTask._BLOCK_CHARS + \
        2 * plugin.ExportTask._SLICE_CHARS
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["strings"]["items"][0]["value"] == text and data["file"] == "agent.bin"
    reference = plugin.export(plugin.cached_analysis(view))
    reference["file"] = "agent.bin"
    assert target.read_text(encoding="utf-8") == json.dumps(reference, indent=1, ensure_ascii=False) + "\n"


def test_export_task_reports_progress_and_cancels_inside_a_large_literal(view, tmp_path, monkeypatch):
    _cache_a_large_literal(view, 1 << 20)
    target = tmp_path / "out.json"
    task = plugin.ExportTask(view, str(target))
    seen = []
    monkeypatch.setattr(task, "_progress", seen.append)
    plugin._launch(view, task)
    assert task.completed and seen == ["Exporting string literals (1/1)", "Encoding the export"]

    late = tmp_path / "late.json"
    task = plugin.ExportTask(view, str(late))
    polls = {"n": 0}

    def cancelled():
        polls["n"] += 1
        return polls["n"] >= 2       # the first poll is before the literal: the second is while describing it

    monkeypatch.setattr(task, "_cancelled", cancelled)
    plugin._launch(view, task)
    assert not task.completed and not late.exists() and polls["n"] == 2 and not plugin._RUNNING
    assert any("cancelled; nothing was changed" in t for _l, t, _g in bn.LOG)


def test_busy_view_skips_the_automatic_run_without_a_message_box(view):
    _register_settings(autoRun=True, showReport=False)
    bn.STATE["ui"] = True
    plugin._RUNNING.add(plugin._view_key(view))
    plugin._on_initial_analysis(view)
    assert bn.MESSAGES == [] and view.mutations == []
    assert any("automatic run is skipped" in t for _level, t, _g in bn.LOG)
    plugin._RUNNING.clear()
    assert plugin.recover_all(view) is not None   # a command started by the user still reports a busy view
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.recover_all(view) is None and bn.MESSAGES


def test_single_step_command_keeps_the_stored_state_of_earlier_runs(view):
    _register_settings(showReport=False)
    plugin._launch(view, plugin.AnalyzeTask(view, "all"))
    before = adapter.load_state(view)
    assert before["symbols"] > 0 and before["modules"] > 0
    view.session_data.clear()                      # a reopened database: no cached analysis
    task = plugin.AnalyzeTask(view, "strings")
    plugin._launch(view, task)
    assert task.completed and "symbols" not in task.analysis.decoded
    after = adapter.load_state(view)
    for field in ("symbols", "modules", "version_range", "backend", "is_nim"):
        assert after[field] == before[field], field
    assert after["strings"] == before["strings"] and after["decoded"] == before["decoded"]
