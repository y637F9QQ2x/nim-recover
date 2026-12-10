"""plugin.py commands, settings and background tasks against the fake API."""

import json

import pytest

import binaryninja as bn
import nimfixtures as nf
from nim_recover import bn_adapter as adapter
from nim_recover import plugin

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
    assert view.query_metadata("nim_recover")["modules"] == len(task.analysis.modules)
    [(shown_view, title, md, text)] = bn.REPORTS
    assert shown_view is view and title == "Nim Recover: agent.bin"
    assert "| Functions renamed |" in md and "| Compiler version | 2.2 - 2.3 |" in md
    assert "Functions renamed:" in text
    assert any("Nim symbols (" in t for _l, t, _g in bn.LOG)
    assert task.progress_history[0] == "Nim Recover: analyzing" and len(task.progress_history) > 2
    assert bn.MESSAGES == [] and not plugin._RUNNING
    assert adapter.table_for(view) is not None   # published for the string recognizer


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
