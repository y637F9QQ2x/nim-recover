"""The Itanium and MSVC demangling subset used to see Nim names inside C++ symbols."""

import pytest

from nim_recover.core.cxxabi import (MAX_DEPTH, MAX_SYMBOL, CppName, demangle_itanium, demangle_msvc, nested_owner,
                                     split_vendor_suffix)
from nim_recover.core.errors import LimitError, ParseError


@pytest.mark.parametrize("symbol, names, params", [
    # nim cpp: g++ wraps the Nim name (real symbols from the fixtures)
    ("_Z15greet__main_u5611NimStringV2", ("greet__main_u56",), ("NimStringV2",)),
    ("_Z15eqeq___main_u26P54tyObject_DogcolonObjectType___zN9aj4N7MKAZ9ahJemRf7HsAS0_", ("eqeq___main_u26",),
     ("tyObject_DogcolonObjectType___zN9aj4N7MKAZ9ahJemRf7HsA*",) * 2),
    ("_Z20X5BX5Deq___main_u337R38tyObject_Table__UxfbWbPZ7ORgpCie2KBvlA11NimStringV2l", ("X5BX5Deq___main_u337",),
     ("tyObject_Table__UxfbWbPZ7ORgpCie2KBvlA&", "NimStringV2", "long")),
    ("_Z22eqdestroy___main_u2287RP60tyObject_Env_maindotnim_makeCounter___1mRRCQ0b1YQ5YhBp3GSHSw",
     ("eqdestroy___main_u2287",), ("tyObject_Env_maindotnim_makeCounter___1mRRCQ0b1YQ5YhBp3GSHSw*&",)),
    ("_ZL22sysFatal__system_u463511NimStringV2", ("sysFatal__system_u4635",), ("NimStringV2",)),
    ("_Z7NimMainv", ("NimMain",), ()),
    # --debugger:native: Nim's own encoding (no parameters at all, Nim type names, template arguments)
    ("_ZN4main11makeCounterE", ("main", "makeCounter"), ()),
    ("_ZN4main5greetE6string", ("main", "greet"), ("string",)),
    ("_ZN4main5eqeq_E3refIN4main19DogcolonObjectType_EE3refIN4main19DogcolonObjectType_EE", ("main", "eqeq_"),
     ("ref<main::DogcolonObjectType_>",) * 2),
    ("_ZN9X5BX5Deq_9X5BX5Deq_E3varI5TableI6string3intEE6string4sinkI3intE", ("X5BX5Deq_", "X5BX5Deq_"),
     ("var<Table<string, int>>", "string", "sink<int>")),
    # ordinary C++
    ("_ZNSt6vectorIiSaIiEE9push_backERKi", ("std", "vector<int, std::allocator<int>>", "push_back"), ("int const&",)),
    ("_ZN3foo3barEPKcz", ("foo", "bar"), ("char const*", "...")),
    ("_ZN1A1fEA4_iDnDi", ("A", "f"), ("int[4]", "decltype(nullptr)", "char32_t")),
    ("_Z1fPFivE", ("f",), ("int ()*",)),
    ("_Z1fM1AFvvE", None, None),
    ("_Z1fIiEvT_", ("f<int>",), ("T0",)),
    ("_ZN1AC2Ev", ("A", "{ctor}"), ()),
    ("_Z1fILi3EEvv", ("f<i3>",), ()),
    ("_ZNK1A1fEv", ("A", "f"), ()),
    ("_ZN1AIiE1fES_", ("A<int>", "f"), ("A",)),
    ("_Z1fSt6string", ("f",), ("std::string",)),
    ("_ZN1aEx", ("a",), ("long long",)),
    ("_Z1fIiE", ("f<int>",), ()),
    ("_Z1fSs", ("f",), ("std::string",)),
    ("_Z1fNSt3__14pairIiiEE", ("f",), ("std::__1::pair<int, int>",)),
    ("_Z1fu3foo", ("f",), ("foo",)),
    ("_Z1fVKi", ("f",), ("int const volatile",)),
    ("_Z1fOi", ("f",), ("int&&",)),
    ("_Z1fA_i", ("f",), ("int[]",)),
    ("_Z1fFivE", ("f",), ("int ()",)),
    ("_Z1fFYivE", ("f",), ("int ()",)),
    ("_Z1fPri", ("f",), ("int restrict*",)),
    ("_Z1fSt4pairIiE", ("f",), ("std::pair<int>",)),
])
def test_itanium(symbol, names, params):
    if names is None:
        with pytest.raises(ParseError):
            demangle_itanium(symbol)
        return
    result = demangle_itanium(symbol)
    assert result.scheme == "itanium" and result.names == names and result.params == params
    assert result.name == names[-1]


def test_vendor_suffixes():
    assert split_vendor_suffix("_Z13NimMainModulev.cold") == ("_Z13NimMainModulev", ".cold")
    assert split_vendor_suffix("foo.isra.0") == ("foo", ".isra.0")
    assert split_vendor_suffix("foo.constprop.0.cold") == ("foo", ".constprop.0.cold")
    assert split_vendor_suffix("foo.123") == ("foo", ".123")
    assert split_vendor_suffix("foo") == ("foo", "") and split_vendor_suffix(".cold") == (".cold", "")
    result = demangle_itanium("_Z40formatDigits__stdZprivateZdragonbox_u693Pcllmlb.constprop.0")
    assert result.suffix == ".constprop.0" and result.params == ("char*", "long", "long", "unsigned long", "long",
                                                                 "bool")


def test_substitutions_index_in_order():
    # S_ is the first candidate, S0_ the second (here the pointer type)
    result = demangle_itanium("_Z1fP3FooS_S0_")
    assert result.params == ("Foo*", "Foo", "Foo*")
    result = demangle_itanium("_Z1fN1a1bE1cS_S0_S1_")
    assert result.params == ("a::b", "c", "a", "a::b", "c")


@pytest.mark.parametrize("bad", [
    "", "_Z", "main", "_Zx", "_Z1", "_Z5ab", "_Z1fQ", "_Z1fS9_", "_Z1fSZ_", "_ZN1a", "_ZNE",
    "_Z1fI", "_Z1fLi3", "_ZZ1fvE1x", "_ZNI1aEE", "_Z1f1234567i", "_Z1fT",
])
def test_itanium_rejects(bad):
    with pytest.raises(ParseError):
        demangle_itanium(bad)


def test_itanium_limits():
    with pytest.raises(LimitError):
        demangle_itanium("_Z" + "x" * MAX_SYMBOL)
    deep = "_Z1f" + "P" * (MAX_DEPTH + 5) + "i"
    with pytest.raises(LimitError):
        demangle_itanium(deep)


@pytest.mark.parametrize("symbol, names, function", [
    ("?greet__main_u56@@YA?AUNimStringV2@@U1@@Z", ("greet__main_u56",), True),
    ("?x@ns@@3HA", ("ns", "x"), False),
    ("?f@inner@outer@@QEAAXXZ", ("outer", "inner", "f"), True),
])
def test_msvc(symbol, names, function):
    result = demangle_msvc(symbol)
    assert result.scheme == "msvc" and result.names == names and result.is_function == function


@pytest.mark.parametrize("bad", ["", "greet", "??0A@@QAE@XZ", "?$x@@", "?@@YAXXZ", "?f", "?f@", "?f@@",
                                 "?f@g"])
def test_msvc_rejects(bad):
    with pytest.raises(ParseError):
        demangle_msvc(bad)


def test_msvc_limits():
    with pytest.raises(LimitError):
        demangle_msvc("?" + "x" * MAX_SYMBOL)
    with pytest.raises(LimitError):
        demangle_msvc("?" + "a@" * (MAX_DEPTH + 2) + "@YAXXZ")


def test_nested_owner():
    assert nested_owner(CppName("itanium", ("main", "greet"))) == "main"
    assert nested_owner(CppName("itanium", ("greet",))) is None
