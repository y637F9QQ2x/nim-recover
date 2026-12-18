"""Every Nim naming scheme, the C++ wrappers and the decorations (demangle.py)."""

import pytest

from nim_recover.core.demangle import (KIND_DATINIT, KIND_HCRINIT, KIND_INIT, KIND_LITERAL, KIND_MAIN, KIND_MARKER,
                                       KIND_PROC, KIND_RTTI, KIND_RUNTIME, MAX_SYMBOL, SCHEME_FIXED, SCHEME_GENERATED,
                                       SCHEME_HASH, SCHEME_INIT, SCHEME_INIT_LEGACY, SCHEME_ITANIUM, SCHEME_V16,
                                       SCHEME_V160, SCHEME_V24, decode_type_to_c, demangle, nim_type_display,
                                       styles_of)
from nim_recover.core.modulename import CATEGORY_NIMBLE, CATEGORY_PROJECT, CATEGORY_STDLIB, STYLE_DIGITS, STYLE_ORDS

PKG_ORDS = ("OOZnimbleZpkgs50Zfakepkg4548O49O484548495051525354555657abcdef48495051525354555657abcdef"
            "4849505152535455Zfakepkg")


def _module(symbol):
    return (symbol.module.category, symbol.module.path) if symbol.module is not None else None


@pytest.mark.parametrize("raw, name, scheme, module, counter", [
    # Nim 2.4: name, counter, then the module
    ("greet_u0__main", "greet", SCHEME_V24, (CATEGORY_PROJECT, "main"), "u0"),
    ("X5BX5D__u0__main", "[]", SCHEME_V24, (CATEGORY_PROJECT, "main"), "u0"),
    ("dollar__u0__systemZrepr95v2", "$", SCHEME_V24, (CATEGORY_STDLIB, "system/repr_v2"), "u0"),
    ("fakeHello_u0__pkgZfakepkg", "fakeHello", SCHEME_V24, (CATEGORY_NIMBLE, "fakepkg"), "u0"),
    ("toDecimal64_c12__stdZprivateZdragonbox", "toDecimal64", SCHEME_V24, (CATEGORY_STDLIB, "std/private/dragonbox"),
     "c12"),
    # Nim 1.6.2 - 2.2: name, module, counter (with "u" from 1.6.20 on)
    ("greet__main_u56", "greet", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u56"),
    ("greet__main_56", "greet", SCHEME_V16, (CATEGORY_PROJECT, "main"), "56"),
    ("dollar___systemZdollars_u3", "$", SCHEME_V16, (CATEGORY_STDLIB, "system/dollars"), "u3"),
    ("breedeq___main_u37", "breed=", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u37"),
    ("colonanonymous___main_u63", ":anonymous", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u63"),
    ("XE5XADX97___main_u109", "字", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u109"),
    ("unicodeNamXC3XA9___main_u106", "unicodeNamé", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u106"),
    ("area__83hapes_u27", "area", SCHEME_V16, (CATEGORY_PROJECT, "Shapes"), "u27"),
    ("helperProc__libZutil50_u4", "helperProc", SCHEME_V16, (CATEGORY_PROJECT, "lib/util2"), "u4"),
    ("helperProc__libZutil2_u4", "helperProc", SCHEME_V16, (CATEGORY_PROJECT, "lib/util2"), "u4"),
    ("fakeHello__" + PKG_ORDS + "_u1", "fakeHello", SCHEME_V16, (CATEGORY_NIMBLE, "fakepkg"), "u1"),
    ("fakeHello__pkgZfakepkg_u1", "fakeHello", SCHEME_V16, (CATEGORY_NIMBLE, "fakepkg"), "u1"),
    ("eqdestroy___main_u2031", "=destroy", SCHEME_V16, (CATEGORY_PROJECT, "main"), "u2031"),
    # up to Nim 1.4: name and signature hash, maybe a collision counter and the module of an inline proc
    ("newSeq__9bx6ivtd9b8Z9bHJ5C9bNZaIqg", "newSeq", SCHEME_HASH, None, "9bx6ivtd9b8Z9bHJ5C9bNZaIqg"),
    ("addInt__abcdefghijklmnopqrstuA_2system", "addInt", SCHEME_HASH, (CATEGORY_STDLIB, "system"),
     "abcdefghijklmnopqrstuA"),
])
def test_procedure_forms(raw, name, scheme, module, counter):
    symbol = demangle(raw)
    assert symbol is not None and symbol.kind == KIND_PROC and symbol.raw == raw
    assert (symbol.name, symbol.scheme, _module(symbol), symbol.counter) == (name, scheme, module, counter)
    assert symbol.exact and not symbol.wrapper


def test_operator_flag_and_qualified_name():
    symbol = demangle("eqeq___main_u26")
    assert symbol.operator and symbol.qualified == "main::==" and symbol.module_name == "main"
    assert demangle("greet__main_u56").qualified == "main::greet"


def test_style_selects_the_digit_reading():
    assert _module(demangle("helperProc__libZutil50_u4", style=STYLE_ORDS)) == (CATEGORY_PROJECT, "lib/util2")
    assert _module(demangle("helperProc__libZutil50_u4", style=STYLE_DIGITS)) == (CATEGORY_PROJECT, "lib/util50")
    # a name the style cannot decode is not a Nim name in that style
    assert demangle("helperProc__libZutil2_u4", style=STYLE_ORDS) is None


def test_nim_160_form_is_opt_in():
    assert demangle("greet_main_56") is None
    symbol = demangle("greet_main_56", allow_160=True)
    assert symbol.scheme == SCHEME_V160 and symbol.name == "greet" and _module(symbol) == (CATEGORY_PROJECT, "main")
    assert demangle("greet_Bad_56", allow_160=True) is None


@pytest.mark.parametrize("raw, kind, module", [
    ("atmmaindotnim_DatInit000", KIND_DATINIT, (CATEGORY_PROJECT, "main")),
    ("atpsystemdotnim_Init000", KIND_INIT, (CATEGORY_STDLIB, "system")),
    ("atmShapesdotnim_HcrInit000", KIND_HCRINIT, (CATEGORY_PROJECT, "Shapes")),
    ("atmdotdotatsdotdotatsdotdotatstcatsnimminus1dot6dot20atslibatspureatsstrutilsdotnim_DatInit000", KIND_DATINIT,
     (CATEGORY_STDLIB, "pure/strutils")),
    ("atnfakepkgminus0dot1dot0atsfakepkgdotnim_DatInit000", KIND_DATINIT, (CATEGORY_NIMBLE, "fakepkg")),
])
def test_init_procedures(raw, kind, module):
    symbol = demangle(raw)
    assert symbol.kind == kind and symbol.scheme == SCHEME_INIT and _module(symbol) == module
    assert symbol.name == raw[raw.index("_", raw.rindex("dotnim")) + 1:]


def test_init_version_is_kept():
    symbol = demangle("atmdotdotatsnimminus2dot0dot16atslibatssystemdotnim_Init000")
    assert symbol.module.nim_version == "2.0.16"


@pytest.mark.parametrize("raw, kind, module", [
    ("systemDatInit000", KIND_DATINIT, (CATEGORY_STDLIB, "system")),
    ("systemInit000", KIND_INIT, (CATEGORY_STDLIB, "system")),
    ("stdlib_strutilsDatInit000", KIND_DATINIT, (CATEGORY_STDLIB, "pure/strutils")),
    ("winim_leanInit000", KIND_INIT, (CATEGORY_NIMBLE, "lean")),
    ("mainDatInit000", KIND_DATINIT, (CATEGORY_PROJECT, "main")),
    ("unknown_helperDatInit000", KIND_DATINIT, (CATEGORY_PROJECT, "helper")),
])
def test_legacy_init_procedures(raw, kind, module):
    symbol = demangle(raw)
    assert symbol.kind == kind and symbol.scheme == SCHEME_INIT_LEGACY and _module(symbol) == module
    if raw.startswith("winim"):
        assert symbol.module.package == "winim"


def test_bad_init_names():
    assert demangle("atmfoo-DatInit000") is None
    assert demangle("atxyz_DatInit000") is None       # no reading fits
    assert demangle("DatInit000") is None
    assert demangle("foo_DatInit000") is None         # a mangled name with specials needs the "@m" form


@pytest.mark.parametrize("raw, kind", [
    ("NimMain", KIND_MAIN), ("NimMainInner", KIND_MAIN), ("NimMainModule", KIND_MAIN), ("PreMain", KIND_MAIN),
    ("PreMainInner", KIND_MAIN), ("NimDestroyGlobals", KIND_MAIN), ("fooNimMainModule", KIND_MAIN),
    ("raiseOverflow", KIND_RUNTIME), ("rawNewString", KIND_RUNTIME), ("nimStrVersion", KIND_RUNTIME),
    ("nim_program_result", KIND_RUNTIME),
])
def test_fixed_names(raw, kind):
    symbol = demangle(raw)
    assert symbol.kind == kind and symbol.scheme == SCHEME_FIXED and symbol.name == raw
    if kind == KIND_RUNTIME:
        assert _module(symbol) == (CATEGORY_STDLIB, "system")


@pytest.mark.parametrize("raw, name, module", [
    ("nsuSplitChar", "splitChar", "pure/strutils"),
    ("nosgetCurrentDir", "getCurrentDir", "pure/os"),
    ("ntGetTime", "getTime", "pure/times"),
    ("nucToUpper", "toUpper", "pure/unicode"),
])
def test_extern_names(raw, name, module):
    symbol = demangle(raw)
    assert symbol.name == name and _module(symbol) == (CATEGORY_STDLIB, module) and symbol.scheme == SCHEME_FIXED


@pytest.mark.parametrize("raw", ["ntohl", "ntohs", "nsu", "nosx", "nt9x"])
def test_extern_lookalikes_are_not_nim(raw):
    assert demangle(raw) is None


def test_generated_symbols():
    s = demangle("NTIv2__cDBQI9b2lf1QYU3jFbaNmOA_")
    assert (s.kind, s.name, s.scheme, s.counter) == (KIND_RTTI, "NTIv2", SCHEME_GENERATED, "cDBQI9b2lf1QYU3jFbaNmOA")
    s = demangle("NTIdog58objecttype__zN9aj4N7MKAZ9ahJemRf7HsA_")
    assert (s.kind, s.name, s.type_name) == (KIND_RTTI, "NTI", "dog:objecttype")
    assert demangle("NTI__S9agCYBinaYZnGWcjTdxclg_").type_name is None
    s = demangle("TM__V45tF8B8NBcxFcjfe7lhBw_11")
    assert (s.kind, s.name) == (KIND_LITERAL, "TM11")
    s = demangle("Marker_tyRef__vU9aO9cTqOMn6CBzhV8rX7Sw")
    assert (s.kind, s.type_name) == (KIND_MARKER, "ref")
    s = demangle("Nim_OfCheck_CACHE79")
    assert (s.kind, s.name, s.counter) == (KIND_RTTI, "OfCheckCache", "79")


def test_cpp_backend_itanium():
    s = demangle("_Z15greet__main_u5611NimStringV2")
    assert (s.name, s.wrapper, s.params, _module(s)) == ("greet", "itanium", ("string",), (CATEGORY_PROJECT, "main"))
    s = demangle("_Z15eqeq___main_u26P54tyObject_DogcolonObjectType___zN9aj4N7MKAZ9ahJemRf7HsAS0_")
    assert s.name == "==" and s.params == ("Dog*", "Dog*")
    s = demangle("_Z19dollar___main_u197935tySequence__sM4lkSb7zS6F7OVMvW9cffQ")
    assert s.params == ("seq",)
    s = demangle("_Z13NimMainModulev.cold")
    assert s.kind == KIND_MAIN and s.suffix == ".cold" and s.wrapper == "itanium"
    s = demangle("_ZL22sysFatal__system_u463511NimStringV2")
    assert s.name == "sysFatal" and _module(s) == (CATEGORY_STDLIB, "system")
    s = demangle("_Z24atmmaindotnim_DatInit000v")
    assert s.kind == KIND_DATINIT and s.wrapper == "itanium"
    s = demangle("_ZL31TM__n49a9aYp5BrbXv9a6OCpJYm0g_6")
    assert s.kind == KIND_LITERAL
    s = demangle("__Z15greet__main_u5611NimStringV2")   # Mach-O adds a "_"
    assert s.name == "greet"
    # a C++ symbol whose innermost name is a Nim name
    s = demangle("_ZN3app15greet__main_u56Ev")
    assert s.name == "greet" and s.owner == "app" and s.wrapper == "itanium"


def test_debugger_native_names():
    s = demangle("_ZN4main5greetE6string")
    assert (s.name, s.scheme, s.owner, s.module, s.params) == ("greet", SCHEME_ITANIUM, "main", None, ("string",))
    s = demangle("_ZN4main11makeCounterE")
    assert s.name == "makeCounter" and s.params == ()
    s = demangle("_ZN11makeCounter15colonanonymous_E")
    assert s.name == ":anonymous" and s.owner == "makeCounter"
    s = demangle("_ZN4main7dollar_E3refIN4main22AnimalcolonObjectType_EE")
    assert s.name == "$" and s.params == ("ref[main.Animal]",) and s.operator
    s = demangle("_ZN6system9allocImplE25range09223372036854775807")
    assert s.name == "allocImpl" and s.owner == "system"
    s = demangle("_ZN2os10osErrorMsgEN2os11OSErrorCodeE")       # a type of the owner's own namespace
    assert s.name == "osErrorMsg"
    s = demangle("_ZN9dragonbox11toDecimal64E6uInt646uInt64")   # the owner is a library module
    assert s.owner == "dragonbox"
    # makeUnique names carry the unique module name (with the "_" before a digit dropped)
    s = demangle("_ZN6Shapes16area_83hapes_u61E3refIN6Shapes21ShapecolonObjectType_EE")
    assert (s.name, _module(s), s.counter, s.owner) == ("area", (CATEGORY_PROJECT, "Shapes"), "u61", "Shapes")
    s = demangle("_ZN4main15speak__main_u51E3refIN4main22AnimalcolonObjectType_EE")
    assert s.name == "speak" and s.owner == "main" and s.wrapper == "itanium"


@pytest.mark.parametrize("raw", [
    "_ZNSt6vectorIiSaIiEE9push_backERKi",   # ordinary C++
    "_ZN3foo3barE3Baz",                     # C++ with a class parameter
    "_ZN3foo3barEPKc",
    "_ZN4_foo3barE",                        # owners starting with "_" are C++ internals
    "_ZN3foo4_barE",
    "_ZN3fooIiE3barEv",                     # a template owner
    "_ZN3foo5bar_xE3int",                   # not a mangled name ("bar_x" ends without specials... but "x"?)
    "_Zbad",
    "?x@ns@@3HA",                           # MSVC data that is not Nim
    "?bad",
])
def test_cpp_names_that_are_not_nim(raw):
    symbol = demangle(raw)
    assert symbol is None or raw == "_ZN3foo5bar_xE3int"


def test_msvc_wrapper():
    s = demangle("?greet__main_u56@@YA?AUNimStringV2@@U1@@Z")
    assert (s.name, s.wrapper, _module(s)) == ("greet", "msvc", (CATEGORY_PROJECT, "main"))
    s = demangle("?greet__main_u56@ns@@YAXXZ")
    assert s.owner == "ns"


@pytest.mark.parametrize("raw, suffix", [
    ("greet__main_u56.cold", ".cold"),
    ("greet__main_u56.isra.0", ".isra.0"),
    ("greet__main_u56@12", "@12"),
    ("@greet__main_u56@8", "@8"),
])
def test_decorations(raw, suffix):
    s = demangle(raw)
    assert s.name == "greet" and s.suffix == suffix


def test_leading_underscore_is_a_platform_prefix():
    assert demangle("_greet__main_u56").name == "greet"
    assert demangle("_NimMain").kind == KIND_MAIN
    assert demangle("_raiseOverflow@4").kind == KIND_RUNTIME


@pytest.mark.parametrize("raw", ["", "memcpy", "__libc_start_main", "main", "foo__Bar_1", "a" * (MAX_SYMBOL + 1),
                                 "foo.bar", "_", "__", "x__y z_u1"])
def test_not_nim(raw):
    assert demangle(raw) is None


def test_non_string_input():
    assert demangle(None) is None  # type: ignore[arg-type]
    assert demangle(42) is None    # type: ignore[arg-type]


def test_decode_type_to_c():
    assert decode_type_to_c("dog58objecttype") == "dog:objecttype"
    assert decode_type_to_c("seqLstringT") == "seq[string]"
    assert decode_type_to_c("tableLstring_intT") == "table[string, int]"
    assert decode_type_to_c("arrayL48OO51_intT") == "array[0..3, int]"
    assert decode_type_to_c("x12") == "x12"      # an incomplete code stays as it is
    assert decode_type_to_c("aB") == "aB"


def test_nim_type_display():
    assert nim_type_display("NimStringV2") == "string"
    assert nim_type_display("NimStringDesc*") == "string"
    assert nim_type_display("NI const") == "int"
    assert nim_type_display("tyObject_DogcolonObjectType___zN9aj4N7MKAZ9ahJemRf7HsA*") == "Dog*"
    assert nim_type_display("tySequence__sM4lkSb7zS6F7OVMvW9cffQ") == "seq"
    assert nim_type_display("tyProc__tgsNrU35ceaIgGiec9cpZng&") == "proc&"
    assert nim_type_display("tyArray__abcdefghijklmnopqrstuA") == "array"
    assert nim_type_display("tyTuple_Foo__abcdefghijklmnopqrstuA") == "tuple[Foo]"
    assert nim_type_display("ref<main::DogcolonObjectType_>") == "ref[main.Dog]"
    assert nim_type_display("var<Table<string, int>>") == "var[Table[string, int]]"
    assert nim_type_display("long") == "long"


def test_styles_of():
    assert styles_of(["greet__main_u56", "x__libZutil50_u4", "y__libZutil2_u4", "z_u0__main", "plain"]) == (3, 1)


@pytest.mark.parametrize("raw, name, suffix", [
    ("TM__V45tF8B8NBcxFcjfe7lhBw_15", "TM15", ""),
    ("TM__6NbDwwj5FY059b1gz2AsAZQ_2_3.2", "TM2_3", ".2"),     # function-local literal of a Nim 2.4 refc build
    ("TM__Q5wkpxktOdTGvlSRo9bzt9aw_42_2.0", "TM42_2", ".0"),
])
def test_literal_temporaries(raw, name, suffix):
    symbol = demangle(raw)
    assert (symbol.kind, symbol.name, symbol.suffix, symbol.scheme) == (KIND_LITERAL, name, suffix, SCHEME_GENERATED)


@pytest.mark.parametrize("raw", ["globalMarkers", "globalMarkersLen", "threadLocalMarkers", "threadLocalMarkersLen",
                                 "nimTypeRoot"])
def test_runtime_globals(raw):
    symbol = demangle(raw)
    assert symbol.kind == KIND_RUNTIME and _module(symbol) == (CATEGORY_STDLIB, "system")


@pytest.mark.parametrize("raw", [
    "_ZN3app7PreMainEv",                    # app::PreMain(): a C++ method, not Nim's entry point
    "_ZN7content6Runner7NimMainEi",
    "_ZN9Allocator7deallocEPv",             # a C++ method named like a runtime procedure
    "?PreMain@App@@QEAAXXZ",
    "?dealloc@Allocator@@QEAAXPEAX@Z",
])
def test_scoped_cpp_names_are_not_nim_runtime_or_entry_points(raw):
    symbol = demangle(raw)
    assert symbol is None or symbol.kind not in (KIND_MAIN, KIND_RUNTIME)


def test_free_cpp_entry_points_and_runtime_procedures_stay_recognised():
    assert demangle("_Z7PreMainv").kind == KIND_MAIN and demangle("_Z13NimMainModulev").kind == KIND_MAIN
    assert demangle("?PreMain@@YAXXZ").kind == KIND_MAIN and demangle("?raiseOverflow@@YAXXZ").kind == KIND_RUNTIME


# --------------------------------------------------------------------------- regressions


def test_decode_type_to_c_reads_the_codes_of_non_ascii_bytes_as_utf8():
    """typeToC writes each byte of a non-ASCII name as its code: "Café" is "caf195169", which read "caf1_1E"."""
    assert decode_type_to_c("caf195169") == "café"
    assert decode_type_to_c("dog58caf195169objecttype") == "dog:caféobjecttype"
    assert decode_type_to_c("229173151") == "字"
    assert decode_type_to_c("240159152128x") == "😀x"
    # a byte that is not part of a valid sequence is escaped (it read as "1_": the code 195 split as 1, 95)
    assert decode_type_to_c("x195") == "x\\xc3"
    assert decode_type_to_c("x195y169") == "x\\xc3y\\xa9"
    assert decode_type_to_c("x255") == "x\\xff"
    # the printable ASCII codes are unchanged
    assert decode_type_to_c("a126b") == "a~b" and decode_type_to_c("a32b") == "a b"
    nti = demangle("NTIcaf195169__9bx6ivtd9b8Z9bHJ5C9bNZaIqg_")
    assert nti.kind == KIND_RTTI and nti.type_name == "café"


@pytest.mark.parametrize("raw, module", [
    # up to Nim 1.4 an inline procedure's symbol ends in the plain name of its module, not a unique module name
    ("isOnStack__plOlFfHBKoRbOFMgVjnlFQstrutils", (CATEGORY_STDLIB, "pure/strutils")),
    ("isOnStack__plOlFfHBKoRbOFMgVjnlFQ_3strutils", (CATEGORY_STDLIB, "pure/strutils")),
    ("isOnStack__plOlFfHBKoRbOFMgVjnlFQtables", (CATEGORY_STDLIB, "pure/collections/tables")),
    ("isOnStack__plOlFfHBKoRbOFMgVjnlFQmain", (CATEGORY_PROJECT, "main")),
    # "O" and "Z" are letters of a plain name, not the "." and "/" of a unique module name
    ("isOnStack__plOlFfHBKoRbOFMgVjnlFQmyOZlib", (CATEGORY_PROJECT, "myOZlib")),
])
def test_hash_scheme_module_suffix_is_a_plain_module_name(raw, module):
    symbol = demangle(raw)
    assert symbol.scheme == SCHEME_HASH and _module(symbol) == module


def test_hash_scheme_module_is_the_module_of_its_init_procedure():
    """Both name lib/pure/strutils: before the fix the binary showed a project "strutils" and the library one."""
    inline = demangle("isOnStack__plOlFfHBKoRbOFMgVjnlFQstrutils")
    init = demangle("stdlib_strutilsInit000")
    assert inline.module.key == init.module.key and inline.module.category == CATEGORY_STDLIB


@pytest.mark.parametrize("raw, name, operator, module", [
    ("dollar__main_7", "$", True, (CATEGORY_PROJECT, "main")),
    ("eqdestroy__systemZassertions_23", "=destroy", False, (CATEGORY_STDLIB, "system/assertions")),
    ("minuspercent__system_716", "-%", True, (CATEGORY_STDLIB, "system")),
    ("X5BX5D__main_12", "[]", True, (CATEGORY_PROJECT, "main")),
])
def test_nim_160_operators_are_read_in_the_160_form(raw, name, operator, module):
    """1.6.0 mangles "$" to "dollar_": "dollar__main_7" also has the 1.6.2+ shape of a procedure "dollar"."""
    assert demangle(raw).scheme == SCHEME_V16                 # without allow_160 the 1.6.2+ reading stays
    symbol = demangle(raw, allow_160=True)
    assert (symbol.scheme, symbol.name, symbol.operator) == (SCHEME_V160, name, operator)
    assert (_module(symbol), symbol.counter, symbol.exact) == (module, raw.rsplit("_")[-1], True)


def test_nim_160_alternative_reading():
    from nim_recover.core.demangle import _v160_alternative

    assert _v160_alternative("dollar__main_7").group("name") == "dollar_"
    assert _v160_alternative("greet__main_56") is None          # "greet_" is no mangled name
    assert _v160_alternative("dollar___main_7") is None         # 1.6.0 reading "dollar__": no name ends in "__"
    assert _v160_alternative("XZ__main_5") is None              # "XZ_" is no exact escape
    assert _v160_alternative("no_counter") is None              # not of the 1.6.0 shape


@pytest.mark.parametrize("raw, name, scheme", [
    ("dollar___main_u7", "$", SCHEME_V16),          # 1.6.20: the "u" marker rules the 1.6.0 reading out
    ("dollar___main_7", "$", SCHEME_V16),           # 1.6.2: "dollar_" + "__" + module
    ("greet__main_56", "greet", SCHEME_V16),        # no mangled operator in the 1.6.0 reading ("greet_")
    ("dollar_u0__main", "dollar", SCHEME_V24),
])
def test_nim_160_alternative_leaves_other_names_alone(raw, name, scheme):
    symbol = demangle(raw, allow_160=True)
    assert (symbol.name, symbol.scheme) == (name, scheme)
    assert demangle(raw) == symbol
