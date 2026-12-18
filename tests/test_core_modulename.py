"""Unique module names (msgs.nim / modulegraphs.nim) and module file names (modulepaths.nim)."""

import pytest

from nim_recover.core.errors import ParseError
from nim_recover.core.modulename import (CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, MAX_ENCODED,
                                         STYLE_DIGITS, STYLE_ORDS, ModulePath, StyleVotes, decode_init_path,
                                         decode_unique, decode_unique_digits, decode_unique_ords, encode_unique,
                                         is_unique_name, simplify)

PKG = "../nimble/pkgs2/fakepkg-0.1.0-0123456789abcdef0123456789abcdef01234567/fakepkg"
PKG_ORDS = ("OOZnimbleZpkgs50Zfakepkg4548O49O484548495051525354555657abcdef48495051525354555657abcdef"
            "4849505152535455Zfakepkg")


# --------------------------------------------------------------------------- unique module names


@pytest.mark.parametrize("path, ords, digits", [
    ("main", "main", "main"),
    ("lib/util2", "libZutil50", "libZutil2"),
    ("Shapes", "83hapes", "83hapes"),
    ("system/repr_v2", "systemZrepr95v50", "systemZrepr95v2"),
    ("std/private/digitsutils.nim", "stdZprivateZdigitsutils", "stdZprivateZdigitsutils"),
    (PKG, PKG_ORDS, None),
    ("café", "caf195169", "caf195169"),
    ("a.b", "aOb", "aOb"),
    ("win\\x", "winZx", "winZx"),
])
def test_encode_unique_matches_the_compiler(path, ords, digits):
    assert encode_unique(path, STYLE_ORDS) == ords
    if digits is not None:
        assert encode_unique(path, STYLE_DIGITS) == digits


@pytest.mark.parametrize("text, expected", [
    ("main", "main"), ("libZutil50", "lib/util2"), ("83hapes", "Shapes"), ("systemZrepr95v50", "system/repr_v2"),
    (PKG_ORDS, PKG), ("caf195169", "café"), ("aOb", "a.b"), ("x126y", "x~y"), ("a32b", "a b"),
])
def test_decode_unique_ords(text, expected):
    assert decode_unique_ords(text) == expected
    assert encode_unique(expected, STYLE_ORDS) == text


@pytest.mark.parametrize("bad", [
    "libZutil2",      # a lone digit is not a code
    "x97",            # "a" is written as itself, never as a code
    "x10y",           # control character
    "x299",           # not a byte
    "x195",           # a UTF-8 lead byte without its continuation
    "x127",           # DEL
    "x1",             # truncated three-digit code
    "Abc",            # upper case only as Z and O
    "a_b",
    "",
])
def test_decode_unique_ords_rejects(bad):
    with pytest.raises(ParseError):
        decode_unique_ords(bad)


@pytest.mark.parametrize("text, expected", [
    ("libZutil2", "lib/util2"), ("83hapes", "Shapes"), ("systemZrepr95v2", "system/repr_v2"),
    ("posixZposix95linux95amd64", "posix/posix_linux_amd64"), ("pureZbase64", "pure/base64"),
    ("87in32Zfoo", "Win32/foo"), ("pkgZfakepkg", "pkg/fakepkg"), ("md5", "md5"), ("x11", "x11"),
    ("my45project", "my-project"), ("i386", "i386"), ("hello87orld", "helloWorld"), ("aOb", "a.b"),
    ("v1950", "v1950"), ("v95x", "v_x"),
])
def test_decode_unique_digits(text, expected):
    assert decode_unique_digits(text) == expected


def test_decode_unique_digits_long_runs_and_bytes():
    run = "9" * 60
    assert decode_unique_digits("x" + run) == "x" + run
    assert decode_unique_digits("caf195169") == "caf195169"  # literal digits beat UTF-8 codes in this style
    with pytest.raises(ParseError):
        decode_unique_digits("not-unique")


def test_decode_unique_without_style_picks_the_plausible_reading():
    assert decode_unique("libZutil50") == "lib/util2"       # reads in the old style
    assert decode_unique("libZutil2") == "lib/util2"        # cannot be old style
    assert decode_unique("pureZbase64") == "pure/base64"    # old style would give "base@"
    assert decode_unique("pureZbase64", STYLE_ORDS) == "pure/base@"
    assert decode_unique("libZutil50", STYLE_DIGITS) == "lib/util50"
    with pytest.raises(ParseError):
        decode_unique("Bad")


def test_is_unique_name():
    assert is_unique_name("systemZdollars") and not is_unique_name("a_b") and not is_unique_name("")
    assert not is_unique_name("a" * (MAX_ENCODED + 1))


def test_style_votes():
    votes = StyleVotes()
    assert votes.style() is None
    votes.add_unique("libZutil2")        # impossible in the old style
    assert votes.style() == STYLE_DIGITS
    votes = StyleVotes()
    votes.add_unique("libZutil50")       # old-style digit code
    votes.add_unique("systemZdollars")   # no evidence either way
    assert votes.style() == STYLE_ORDS
    votes = StyleVotes()
    votes.add_unique("pureZbase64")      # old style would mean "base@"
    assert votes.style() == STYLE_DIGITS


# --------------------------------------------------------------------------- init procedure names


@pytest.mark.parametrize("mangled, prefix, path", [
    # Nim 1.6 / 2.0: relative to the project, standard library included
    ("atmdotdotatsdotdotatsdotdotatstcatsnimminus1dot6dot20atslibatspureatsstrutilsdotnim_", "@m",
     "../../../tc/nim-1.6.20/lib/pure/strutils.nim"),
    ("atmdotdotatsdotdotatsdotchoosenimatstoolchainsatsnimminus1dot6dot6atslibatssystemdotnim_", "@m",
     "../../.choosenim/toolchains/nim-1.6.6/lib/system.nim"),
    ("atmShapesdotnim_", "@m", "Shapes.nim"),
    ("atmlibatsutil2dotnim_", "@m", "lib/util2.nim"),
    ("atmmaindotnim_", "@m", "main.nim"),
    ("atmdotdotatsnimbleatspkgs2atsfakepkgminus0dot1dot0minus0123456789abcdef0123456789abcdef01234567atsfakepkg"
     "dotnim_", "@m", PKG + ".nim"),
    ("atmdotdotatsdotdotatsdotnimbleatspkgsatswinimminus3dot9dot0atswinimatsincatswinbasedotnim_", "@m",
     "../../.nimble/pkgs/winim-3.9.0/winim/inc/winbase.nim"),
    # Nim 2.2: shortest of project, search path (@p) and nimble path (@n)
    ("atpsystemdotnim_", "@p", "system.nim"),
    ("atpstdatsprivateatsdigitsutilsdotnim_", "@p", "std/private/digitsutils.nim"),
    ("atpstrutilsdotnim_", "@p", "strutils.nim"),
    ("atnfakepkgminus0dot1dot0minus0123456789abcdef0123456789abcdef01234567atsfakepkgdotnim_", "@n",
     "fakepkg-0.1.0-0123456789abcdef0123456789abcdef01234567/fakepkg.nim"),
    # Nim 2.4 writes ".." as "@d"
    ("atpatdatsfoodotnim_", "@p", "../foo.nim"),
    # escapes: drive letter, #head, a literal @, a space, UTF-8
    ("atmCatcatsworkatsbuildatsdotnimbleatspkgsatswinimminus3dot9dot1atswinimatsleandotnim_", "@m",
     "C:/work/build/.nimble/pkgs/winim-3.9.1/winim/lean.nim"),
    ("atmfoominusathheadatsxdotnim_", "@m", "foo-#head/x.nim"),
    ("atmaatatbatsxdotnim_", "@m", "aatatb/x.nim"),   # a literal "@" ("@@") is rarer than the letters
    ("atmMyX20Docsatsxdotnim_", "@m", "My Docs/x.nim"),
    ("atmcafXC3XA9atsxdotnim_", "@m", "café/x.nim"),
    # words that contain the special words
    ("atmcatsatsxdotnim_", "@m", "cats/x.nim"),
    ("atmstatsatsfoodotnim_", "@m", "stats/foo.nim"),
    ("atmdotenvdotnim_", "@m", "dotenv.nim"),
    ("atmmathdotnim_", "@m", "math.nim"),
    ("atmdatatypesdotnim_", "@m", "datatypes.nim"),
    ("atmformatsatsjsondotnim_", "@m", "formats/json.nim"),
    ("atmsrcatsmyminusprojectatsapp_v2dotnim_", "@m", "src/my-project/app_v2.nim"),
])
def test_decode_init_path(mangled, prefix, path):
    assert decode_init_path(mangled) == (prefix, path)


@pytest.mark.parametrize("bad", [
    "maindotnim_",         # no "@" prefix
    "atmmaindotnim",       # no trailing "_"
    "atxmaindotnim_",      # "@x" is not a prefix
    "atm_",                # too short
    "atm-x_",              # not an identifier
])
def test_decode_init_path_rejects(bad):
    with pytest.raises(ParseError):
        decode_init_path(bad)


def test_decode_init_path_length_limit():
    with pytest.raises(ParseError, match="too long"):
        decode_init_path("atm" + "a" * (2 * MAX_ENCODED) + "_")


# --------------------------------------------------------------------------- classification


def test_simplify_standard_library():
    m = simplify("../../../tc/nim-1.6.20/lib/pure/strutils.nim", prefix="@m")
    assert (m.category, m.path, m.name, m.nim_version, m.outside) == (CATEGORY_STDLIB, "pure/strutils", "strutils",
                                                                      "1.6.20", True)
    assert m.key == (CATEGORY_STDLIB, "strutils") and m.display == "pure/strutils"
    assert simplify("system/dollars", unique=True).category == CATEGORY_STDLIB
    assert simplify("system", unique=True).category == CATEGORY_STDLIB
    assert simplify("pure/strutils", unique=True).path == "pure/strutils"
    assert simplify("strutils.nim", prefix="@p").path == "pure/strutils"     # canonical path
    assert simplify("std/private/digitsutils.nim", prefix="@p").category == CATEGORY_STDLIB
    assert simplify("/opt/Nim/lib/system/io.nim").category == CATEGORY_STDLIB
    assert simplify("/x/lib/pure/os.nim").category == CATEGORY_STDLIB         # a known library module below lib/


def test_simplify_nimble():
    m = simplify(PKG, unique=True)
    assert (m.category, m.package, m.path, m.name) == (CATEGORY_NIMBLE, "fakepkg", "fakepkg", "fakepkg")
    assert m.key == (CATEGORY_NIMBLE, "fakepkg", "fakepkg") and m.display == "fakepkg"
    m = simplify("pkg/winim/inc/winbase", unique=True)
    assert (m.category, m.package, m.path) == (CATEGORY_NIMBLE, "winim", "winim/inc/winbase")
    assert m.display == "winim/inc/winbase"
    m = simplify("winim-3.9.4-0123456789abcdef0123456789abcdef01234567/lean.nim", prefix="@n")
    assert (m.package, m.path, m.display) == ("winim", "lean", "winim/lean")
    m = simplify("../../.nimble/pkgs/winim-3.9.0/winim/inc/winbase.nim")
    assert (m.category, m.package, m.path) == (CATEGORY_NIMBLE, "winim", "winim/inc/winbase")
    m = simplify("../nimble/pkgs2/nim-#head/x.nim")
    assert m.package == "nim" and m.category == CATEGORY_NIMBLE


def test_simplify_project():
    m = simplify("lib/util2.nim")                      # a project's own lib directory is not the library
    assert (m.category, m.path, m.name) == (CATEGORY_PROJECT, "lib/util2", "util2")
    assert m.key == (CATEGORY_PROJECT, "lib/util2") and m.display == "lib/util2"
    m = simplify("../shared/tools.nim")
    assert m.outside and m.path == "shared/tools"
    assert simplify("main", unique=True).category == CATEGORY_PROJECT
    assert simplify("helpers.nim", prefix="@p").category == CATEGORY_PROJECT  # an unknown search-path module
    assert simplify("..", prefix="@m").path == ".."


def test_simplify_rejects_empty_paths():
    with pytest.raises(ParseError):
        simplify("")
    with pytest.raises(ParseError):
        simplify("./")


def test_module_path_is_hashable_and_frozen():
    m = ModulePath("x", CATEGORY_PROJECT, "x", "x")
    assert m == ModulePath("x", CATEGORY_PROJECT, "x", "x") and hash(m)
    with pytest.raises(Exception):
        m.path = "y"  # type: ignore[misc]


def test_init_path_decoding_is_bounded_on_a_crafted_long_component():
    import tracemalloc

    crafted = ("atm" + "eqltgt" * 400)[:2040] + "_"
    tracemalloc.start()
    try:
        with pytest.raises(ParseError):  # a 1000-character path component is no file name
            decode_init_path(crafted)
        separated = ("atm" + ("eqltgt" * 41 + "ats") * 10)[:2040] + "_"
        prefix, path = decode_init_path(separated)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert prefix == "@m" and path.count("/") >= 5
    assert peak < 32 << 20  # every reading used to be kept for every position (hundreds of MB)


@pytest.mark.parametrize("name", ["core", "js", "windows", "arch", "packages", "pure", "std", "posix", "wrappers"])
def test_a_single_component_named_like_a_library_directory_is_a_project_module(name):
    """A unique name of one component is the module file itself, and lib/ has no core.nim, js.nim, ..."""
    for module in (simplify(name, unique=True), simplify(name + ".nim", prefix="@m")):
        assert (module.category, module.path) == (CATEGORY_PROJECT, name)
    # below such a directory it is the library
    assert simplify(name + "/x", unique=True).category == CATEGORY_STDLIB


def test_single_component_library_modules_stay_library_modules():
    for name in ("system", "nimrtl", "nimhcr"):
        assert simplify(name, unique=True).category == CATEGORY_STDLIB
    assert (simplify("posix", prefix="@p").category, simplify("posix", prefix="@p").path) == (CATEGORY_STDLIB,
                                                                                              "posix/posix")
    assert simplify("strutils.nim", prefix="@p").path == "pure/strutils"
    assert simplify("core/macros", unique=True).category == CATEGORY_STDLIB


@pytest.mark.parametrize("path", [
    "src/HTTPServer", "IOStream", "src/API/client", "utils/ABCDEFGHI", "HTTP", "XMLParser", "src/XML_parser",
    "a/B", "v2/API", "utils/ABCDEFGHIJKLMNOPQRSTUVWX", "lib/util2", "system/repr_v2", "my-project", "Shapes",
])
def test_decode_unique_digits_round_trips_acronyms(path):
    """An upper-case code next to another one scored exactly what its two digits did, so the digits always won
    ("src/HTTPServer" read "src/72848480Server")."""
    assert decode_unique_digits(encode_unique(path, STYLE_DIGITS)) == path


@pytest.mark.parametrize("text, expected", [
    ("srcZ7284848083erver", "src/HTTPServer"), ("737983tream", "IOStream"), ("srcZ658073Zclient", "src/API/client"),
    ("md5", "md5"), ("x11", "x11"), ("i386", "i386"), ("v1950", "v1950"), ("caf195169", "caf195169"),
    ("87in32Zfoo", "Win32/foo"), ("libZutil2", "lib/util2"), ("x" + "9" * 60, "x" + "9" * 60),
])
def test_decode_unique_digits_keeps_the_readings_of_numbers(text, expected):
    assert decode_unique_digits(text) == expected


def test_a_module_name_never_starts_with_a_literal_digit():
    """A module name is an identifier: of "72848480Server" and "HTTPServer" only the second can be one."""
    for text in ("7284848083erver", "srcZ7284848083erver", "658073", "aZ66"):
        name = decode_unique_digits(text).rsplit("/", 1)[-1]
        assert not name[0].isdigit(), (text, name)
    assert decode_unique_digits("srcZ2fa") == "src/2fa"       # nothing else fits: the digit stays


def _all_readings(run, i=0):
    """Every reading of ``run`` (the brute force the dynamic program replaced): ``(choices, items)``."""
    from nim_recover.core import modulename

    if i == len(run):
        yield (), ()
        return
    for choice, end, char, coded in modulename._run_items(run, i):
        for choices, items in _all_readings(run, end):
            yield (choice,) + choices, ((char, coded),) + items


def test_best_reading_is_the_best_of_all_readings():
    """The dynamic program finds the reading that listing every reading finds (same score, same tie-break)."""
    import random

    from nim_recover.core import modulename

    rng = random.Random(51)
    digits = "0123456789" * 2 + "65667283849578737980959798"
    for _ in range(3000):
        run = "".join(rng.choice(digits) for _ in range(rng.randint(1, 9))).lstrip("0") or "7"
        prev, nxt = rng.choice(["", "/", "a", "."]), rng.choice(["", "/", "a", "."])
        ident_start = prev in ("", "/") and rng.random() < 0.7
        best = min(_all_readings(run), key=lambda reading: (
            -modulename._score_reading(prev, list(reading[1]), nxt, ident_start), reading[0]))
        expected = "".join(char for char, _coded in best[1])
        assert modulename._best_reading(run, prev, nxt, ident_start) == expected, (run, prev, nxt, ident_start)


def test_long_acronym_runs_are_read_whole():
    """Every reading of a run used to be listed and cut at 256, which dropped the all-codes reading of long runs."""
    path = "utils/" + "".join(chr(c) for c in range(65, 89))          # 24 letters: a run of 48 digits
    encoded = encode_unique(path, STYLE_DIGITS)
    assert len(encoded) == len("utilsZ") + 48 and decode_unique_digits(encoded) == path


def test_unique_names_reject_a_trailing_newline(monkeypatch):
    from nim_recover.core import modulename

    # checked first: before the fix the decoders looped forever on this input
    assert not modulename.is_unique_name("abc\n")
    for decode in (modulename.decode_unique_digits, modulename.decode_unique):
        with pytest.raises(ParseError):
            decode("abc\n")
    # the digit-run reader never stalls, even if the validation were bypassed
    monkeypatch.setattr(modulename, "is_unique_name", lambda text: True)
    with pytest.raises(ParseError):
        modulename.decode_unique_digits("ab!c")
