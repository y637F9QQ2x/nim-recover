"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = [
    "Nim Recover\\Recover All",
    "Nim Recover\\Rename Functions",
    "Nim Recover\\Group Functions into Components",
    "Nim Recover\\Define String Literals",
    "Nim Recover\\Label Type Information",
    "Nim Recover\\Show Report (No Changes)",
    "Nim Recover\\Export Analysis...",
    "Nim Recover\\Demangle Name...",
    "Nim Recover\\Remove Nim Components",
]


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    assert [c["name"] for c in bn.PluginCommand.registered] == EXPECTED_COMMANDS
    assert all(c["kind"] == "view" for c in bn.PluginCommand.registered)
    assert all(callable(c["action"]) and callable(c["is_valid"]) for c in bn.PluginCommand.registered)
    assert all(c["description"] for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.nim_recover.plugin"]
    assert sys.modules[f"{name}.nim_recover.bn_adapter"] is plugin.adapter
    assert f"{name}.nim_recover.core.demangle" in sys.modules  # relative imports resolved inside the package
    assert bn.Settings().contains("nim_recover.renameFunctions")
    assert bn.BinaryViewType.completion_callbacks == [plugin._on_initial_analysis]
    assert bn.StringRecognizer._registered_recognizers == []    # opt-in


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.nim_recover.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.nim_recover.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.nim_recover.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) may import the repository's __init__.py as a top-level module
    # without a parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    report = commands["Nim Recover\\Show Report (No Changes)"]
    bv = bn.BinaryView(b"\x90" * 64, start=0x1000)
    assert report["is_valid"](bv) is True and report["is_valid"](None) is False
    task = report["action"](bv)
    assert task.completed and bn.REPORTS and "| Nim binary | no" in bn.REPORTS[-1][2]
    # an action that fails is logged, not raised
    assert commands["Nim Recover\\Recover All"]["action"](None) is None
    assert any("recover_all failed" in t for lvl, t, _g in bn.LOG if lvl == "error")


def test_string_recognizer_is_registered_when_enabled(unload):
    import json

    settings = bn.Settings()
    settings.register_group("nim_recover", "Nim Recover")
    settings.register_setting("nim_recover.stringRecognizer", json.dumps(
        {"title": "x", "type": "boolean", "default": False, "description": "x"}))
    settings.set_bool("nim_recover.stringRecognizer", True)
    name = load_entry_point()
    unload.append(name)
    assert len(bn.StringRecognizer._registered_recognizers) == 1
    assert bn.StringRecognizer._registered_recognizers[0].recognizer_name == "nim_recover_strings"
    assert "Nim string" in bn.CustomStringType._registry
