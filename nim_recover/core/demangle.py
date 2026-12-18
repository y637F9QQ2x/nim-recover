"""Demangling of Nim symbol names.

The forms below follow the compiler sources (``ccgtypes.nim``,
``mangleutils.nim``, ``ccgutils.nim``, ``cgen.nim``, ``msgs.nim``,
``modulegraphs.nim``, ``modulepaths.nim``) of the versions named:

=====================  ==================================  ===================================
Scheme                 Example                             Compiler
=====================  ==================================  ===================================
``nim-2.4``            ``greet_u0__main``                  2.4: name, ``_u``/``_c`` + counter,
                                                           ``__`` + unique module name
``nim-1.6``            ``greet__main_u56``                 1.6.2 - 2.2 (``_u`` from 1.6.20 on)
``nim-1.6.0``          ``greet_main_56``                   1.6.0 only (opt-in, see below)
``nim-hash``           ``greet__9aBcD...``                 up to 1.4: name + signature hash
``nim-itanium``        ``_ZN4main5greetE6string``          ``--debugger:native`` (2.2+: with
                                                           ``--mangle:cpp``)
``nim-init``           ``atmmaindotnim_DatInit000``        module initialisation, 1.6+
``nim-init-legacy``    ``stdlib_strutilsInit000``          module initialisation, up to 1.4
``nim-fixed``          ``NimMain``, ``raiseOverflow``      entry points and runtime procedures
``nim-generated``      ``NTIv2__..._``, ``TM__..._3``      type information, literals, GC markers
=====================  ==================================  ===================================

The C++ backend wraps any of these in the C++ compiler's own mangling
(``_Z15greet__main_u5611NimStringV2``, ``?greet__main_u56@@YA...``);
:func:`demangle` removes that layer and keeps the C++ parameter types.
GCC clone suffixes (``.cold``, ``.isra.0``), the 32-bit Windows ``@<n>``
decoration and a Mach-O style leading ``_`` are removed as well.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Iterable, List, Optional, Tuple

from .cxxabi import CppName, demangle_itanium, demangle_msvc, split_vendor_suffix
from .errors import ParseError
from .known import EXTERN_PREFIXES, MAIN_PROCS, RUNTIME_GLOBALS, RUNTIME_PROCS, STDLIB_BY_NAME
from .mangle import is_mangled_identifier, unmangle
from .modulename import (ModulePath, decode_init_path, decode_unique, decode_unique_ords, is_unique_name,
                         simplify)

__all__ = [
    "KIND_DATINIT", "KIND_HCRINIT", "KIND_INIT", "KIND_LITERAL", "KIND_MAIN", "KIND_MARKER", "KIND_PROC",
    "KIND_RTTI", "KIND_RUNTIME", "MAX_SYMBOL", "NimSymbol", "SCHEME_FIXED", "SCHEME_GENERATED", "SCHEME_HASH",
    "SCHEME_INIT", "SCHEME_INIT_LEGACY", "SCHEME_ITANIUM", "SCHEME_V16", "SCHEME_V160", "SCHEME_V24",
    "decode_type_to_c", "demangle", "nim_type_display",
]

KIND_PROC = "proc"            # a procedure, iterator, method, converter or global variable
KIND_INIT = "init"            # <module>Init000: runs the module's top-level statements
KIND_DATINIT = "datinit"      # <module>DatInit000: initialises the module's data (type information)
KIND_HCRINIT = "hcrinit"      # <module>HcrInit000 (hot code reloading)
KIND_MAIN = "main"            # NimMain, NimMainModule, PreMain, ...
KIND_RUNTIME = "runtime"      # compilerproc called by its plain name (raiseOverflow, rawNewString, ...)
KIND_RTTI = "rtti"            # NTI__/NTIv2__ type information
KIND_LITERAL = "literal"      # TM__..._<n> literal temporaries
KIND_MARKER = "marker"        # Marker_ty...: refc GC marker procedures

SCHEME_V24 = "nim-2.4"
SCHEME_V16 = "nim-1.6"
SCHEME_V160 = "nim-1.6.0"
SCHEME_HASH = "nim-hash"
SCHEME_ITANIUM = "nim-itanium"
SCHEME_INIT = "nim-init"
SCHEME_INIT_LEGACY = "nim-init-legacy"
SCHEME_FIXED = "nim-fixed"
SCHEME_GENERATED = "nim-generated"

#: Longest symbol :func:`demangle` looks at.
MAX_SYMBOL = 4096

_FORM_V24 = re.compile(r"^(?P<name>[A-Za-z0-9_]+?)_(?P<marker>[uc])(?P<counter>\d+)__(?P<module>[a-zZO0-9]+)$")
_FORM_V16 = re.compile(r"^(?P<name>[A-Za-z0-9_]+?)__(?P<module>[a-zZO0-9]+)_(?P<marker>u?)(?P<counter>\d+)$")
# --debugger:native names drop the "_" in front of a digit of the unique module name ("area_83hapes_u61")
_FORM_V16_ITANIUM = re.compile(r"^(?P<name>[A-Za-z0-9_]+?)_(?P<module>[0-9][a-zZO0-9]*)_u(?P<counter>\d+)$")
_FORM_V160 = re.compile(r"^(?P<name>[A-Za-z0-9_]+?)_(?P<module>[a-zZO0-9]+)_(?P<counter>\d+)$")
_HASH_SYMBOL = r"(?:[A-Za-z0-8]|9[abc])"
_FORM_HASH = re.compile(r"^(?P<name>[A-Za-z0-9_]+?)__(?P<hash>" + _HASH_SYMBOL + r"{21}[AQgw])(?:_(?P<counter>\d+))?"
                        r"(?P<module>[A-Za-z0-9]*)$")
_INIT = re.compile(r"^(?P<module>[A-Za-z0-9_]+?)(?P<kind>DatInit000|HcrInit000|Init000)$")
_NTI_V2 = re.compile(r"^NTIv2__(?P<hash>[A-Za-z0-9]+)_$")
_NTI_V1 = re.compile(r"^NTI(?P<type>[a-zA-Z0-9_]*?)__(?P<hash>" + _HASH_SYMBOL + r"{20,24})_$")
# "TM__<hash>_3", or with a second counter as the function-local literals of Nim 2.4 refc builds have
# ("TM__<hash>_2_3", which GCC turns into "TM__<hash>_2_3.1")
_LITERAL = re.compile(r"^TM__(?P<hash>[A-Za-z0-9]+)_(?P<counter>\d+(?:_\d+)?)$")
_MARKER = re.compile(r"^Marker_(?P<type>ty[A-Za-z]+)_?_(?P<hash>[A-Za-z0-9]+)$")
_OF_CACHE = re.compile(r"^Nim_OfCheck_CACHE(?P<counter>\d+)$")
_OBJECT_TYPE = "colonObjectType_"
_STDCALL = re.compile(r"^(?P<name>[^@?]+)@\d+$")
_NIM_C_TYPE = re.compile(r"^ty(?P<kind>[A-Z][A-Za-z]*)_(?P<name>[A-Za-z0-9_]*?)_?_" + _HASH_SYMBOL + r"{20,24}$")
_INIT_KINDS = MappingProxyType({"Init000": KIND_INIT, "DatInit000": KIND_DATINIT, "HcrInit000": KIND_HCRINIT})
#: The characters ``typeToC`` writes as letters of its own.
_TYPE_TO_C_CHARS = MappingProxyType({"O": ".", "L": "[", "T": "]", "_": ", "})
#: Types that Nim's own ``--debugger:native`` encoder writes by name (a C++ compiler would use builtin codes).
_NIM_TYPE_NAMES = frozenset({
    "string", "cstring", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
    "float", "float32", "float64", "float128", "bool", "char", "pointer", "void", "seq", "ref", "ptr", "var",
    "lent", "sink", "openArray", "array", "set", "tuple", "proc", "varargs", "uncheckedArray", "typeDesc", "static",
    "nil", "empty", "anything", "or", "and", "builtInTypeClass",
})
_NIM_C_TYPE_NAMES = MappingProxyType({"NimStringV2": "string", "NimStringDesc": "string", "NimStringDesc*": "string",
                                      "NI": "int", "NU": "uint", "NIM_BOOL": "bool", "NIM_CHAR": "char",
                                      "NCSTRING": "cstring"})


@dataclass(frozen=True)
class NimSymbol:
    """A demangled Nim symbol.

    ``name`` is the Nim identifier (operators decoded: ``$``, ``[]=``,
    ``breed=``); ``module`` the classified module path when the symbol
    names one.  ``encoded_module`` is the module as written in the symbol
    (a unique module name or a mangled path), ``counter`` the disambiguator
    (``u56``, ``c3``, ``56``) or signature hash, ``scheme`` one of the
    ``SCHEME_*`` constants and ``wrapper`` ``"itanium"`` or ``"msvc"`` when
    a C++ compiler's mangling was removed (``params`` then holds its
    parameter types).  ``owner`` is the owning module or routine of a
    ``--debugger:native`` name; ``type_name`` the type a type-information
    symbol describes, when the symbol spells it.
    """

    raw: str
    kind: str
    name: str
    scheme: str
    module: Optional[ModulePath] = None
    encoded_module: str = ""
    counter: str = ""
    wrapper: str = ""
    params: Tuple[str, ...] = ()
    suffix: str = ""
    owner: Optional[str] = None
    operator: bool = False
    exact: bool = True
    type_name: Optional[str] = None

    @property
    def module_name(self) -> str:
        """The module (or owner) the symbol belongs to, for display; empty if unknown."""
        if self.module is not None:
            return self.module.name
        return self.owner or ""

    @property
    def qualified(self) -> str:
        """``module::name`` (just ``name`` when the module is unknown)."""
        prefix = self.module_name
        return f"{prefix}::{self.name}" if prefix else self.name


# --------------------------------------------------------------------------- helpers


def decode_type_to_c(text: str) -> str:
    """Invert the compiler's ``typeToC`` (``dog58objecttype`` -> ``dog:objecttype``).

    ``typeToC`` lower-cases letters, drops spaces, writes ``,`` as ``_``,
    ``.`` as ``O``, brackets as ``L``/``T`` and every other byte (digits
    and the UTF-8 bytes of non-ASCII names included) as its decimal code,
    so the case of the original name is lost.  The bytes 128-255 of a name
    are collected and read as UTF-8 (``caf195169`` is ``café``); a byte
    that is not part of a valid sequence is shown as ``\\xNN``.
    """
    out: List[str] = []
    pending = bytearray()  # consecutive codes of non-ASCII bytes

    def flush() -> None:
        if pending:
            out.append(pending.decode("utf-8", "backslashreplace"))
            pending.clear()

    i = 0
    while i < len(text):
        c = text[i]
        if "0" <= c <= "9":
            width = 3 if c in "12" else 2
            chunk = text[i:i + width]
            # isascii: str.isdigit also accepts characters such as "²" that int() rejects
            if len(chunk) == width and chunk.isascii() and chunk.isdigit():
                value = int(chunk)
                if 128 <= value <= 255:
                    pending.append(value)
                    i += width
                    continue
                if 32 <= value <= 126:
                    flush()
                    out.append(chr(value))
                    i += width
                    continue
        flush()
        out.append(_TYPE_TO_C_CHARS.get(c, c))  # lower-case letters (and anything unexpected) stand for themselves
        i += 1
    flush()
    return "".join(out)


def _decode_identifier(text: str) -> Tuple[str, bool, bool]:
    try:
        result = unmangle(text)
    except ParseError:
        return text, False, False
    return result.name, result.operator, result.exact


def _type_identifier(text: str) -> str:
    """A mangled type name for display; ``Dog:ObjectType`` (the object behind ``ref Dog``) becomes ``Dog``."""
    if text.endswith(_OBJECT_TYPE) and len(text) > len(_OBJECT_TYPE):
        return _decode_identifier(text[:-len(_OBJECT_TYPE)])[0]
    return _decode_identifier(text)[0]


def nim_type_display(text: str) -> str:
    """A Nim-like spelling of a C or ``--debugger:native`` type name (best effort, for display)."""
    stripped = text.replace(" const", "").strip()
    if stripped in _NIM_C_TYPE_NAMES:
        return _NIM_C_TYPE_NAMES[stripped]
    pointer = ""
    while stripped.endswith(("*", "&")):
        pointer = stripped[-1] + pointer
        stripped = stripped[:-1]
    match = _NIM_C_TYPE.match(stripped)
    if match:
        kind = match.group("kind")
        name = match.group("name")
        base = {"Sequence": "seq", "Proc": "proc", "Tuple": "tuple", "Ref": "ref", "Ptr": "ptr", "Array": "array",
                "OpenArray": "openArray", "Set": "set", "Range": "range"}.get(kind, kind.lower())
        if name:
            decoded = _type_identifier(name)
            base = decoded if kind in ("Object", "Enum", "Distinct") else f"{base}[{decoded}]"
        return base + pointer

    def piece(match: "re.Match[str]") -> str:
        return _type_identifier(match.group())

    rendered = re.sub(r"[A-Za-z_][A-Za-z0-9_]*", piece, stripped)
    return rendered.replace("::", ".").replace("<", "[").replace(">", "]") + pointer


def _module_from_unique(text: str, style: Optional[str]) -> Optional[ModulePath]:
    if not is_unique_name(text):
        return None
    try:
        return simplify(decode_unique(text, style), unique=True)
    except ParseError:
        return None


def _strip_decorations(symbol: str) -> Tuple[str, str]:
    """``(core, suffix)``: clone suffixes and the 32-bit Windows ``@<n>`` decoration removed."""
    core, suffix = split_vendor_suffix(symbol)
    if not core.startswith("?"):
        if core.startswith("@") and "@" in core[1:]:
            core = core[1:]  # __fastcall
        match = _STDCALL.match(core)
        if match:
            suffix = core[len(match.group("name")):] + suffix
            core = match.group("name")
    return core, suffix


# --------------------------------------------------------------------------- the forms


def _plain(symbol: str, core: str, suffix: str, style: Optional[str], allow_160: bool) -> Optional[NimSymbol]:
    """The non-C++ forms of ``core`` (``symbol`` is the original text for :attr:`NimSymbol.raw`)."""
    if not core or not is_mangled_identifier(core):
        return None
    if core in MAIN_PROCS or (len(core) > 7 and any(core.endswith(m) and core[:-len(m)].isidentifier()
                                                     for m in ("NimMain", "NimMainInner", "NimMainModule",
                                                               "PreMain", "PreMainInner"))):
        return NimSymbol(symbol, KIND_MAIN, core, SCHEME_FIXED, suffix=suffix)
    if core in RUNTIME_PROCS or core in RUNTIME_GLOBALS:
        module = simplify("system", unique=True)
        return NimSymbol(symbol, KIND_RUNTIME, core, SCHEME_FIXED, module=module, suffix=suffix)
    generated = _generated(symbol, core, suffix)
    if generated is not None:
        return generated
    init = _init(symbol, core, suffix)
    if init is not None:
        return init
    for form, scheme in ((_FORM_V24, SCHEME_V24), (_FORM_V16, SCHEME_V16)):
        match = form.match(core)
        if match is None:
            continue
        module = _module_from_unique(match.group("module"), style)
        if module is None:
            continue
        if allow_160 and scheme == SCHEME_V16 and not match.group("marker"):
            older = _v160_alternative(core)
            if older is not None:
                result = _v160_symbol(symbol, older, suffix, style)
                if result is not None:
                    return result
        name, operator, exact = _decode_identifier(match.group("name"))
        counter = match.group("marker") + match.group("counter")
        return NimSymbol(symbol, KIND_PROC, name, scheme, module, match.group("module"), counter, suffix=suffix,
                         operator=operator, exact=exact)
    match = _FORM_HASH.match(core)
    if match is not None:
        name, operator, exact = _decode_identifier(match.group("name"))
        module = None
        if match.group("module"):
            # up to 1.4 the suffix (inline procedures) is the module's plain name, not a unique module name: it
            # is looked up like a name relative to a search path ("strutils" is lib/pure/strutils)
            try:
                module = simplify(match.group("module"), prefix="@p")
            except ParseError:  # pragma: no cover - a non-empty name of letters and digits is always a path
                module = None
        return NimSymbol(symbol, KIND_PROC, name, SCHEME_HASH, module, match.group("module") or "",
                         match.group("hash"), suffix=suffix, operator=operator, exact=exact)
    extern = _extern(symbol, core, suffix)
    if extern is not None:
        return extern
    if allow_160:
        match = _FORM_V160.match(core)
        if match is not None:
            return _v160_symbol(symbol, match, suffix, style)
    return None


def _v160_alternative(core: str) -> Optional["re.Match[str]"]:
    """The Nim 1.6.0 reading of ``core``, a name of the 1.6.2+ shape without the ``u`` marker, when it is one.

    Nim 1.6.0 writes ``<mangled name>_<module>_<n>``, and the mangling ends a name with ``_`` when it wrote an
    operator word or a hex escape.  So ``$`` of module ``main`` is ``dollar__main_7`` and ``=destroy`` is
    ``eqdestroy__..._23``: the shape of a 1.6.2+ name ``dollar`` (or ``eqdestroy``).  The 1.6.0 reading is
    returned when its name is such a mangled name (an operator, a hook, an identifier with escaped bytes).
    """
    match = _FORM_V160.match(core)
    if match is None:
        return None
    name = match.group("name")
    # a mangled name ends in exactly one "_": no Nim identifier or operator ends in "_"
    if not name.endswith("_") or name.endswith("__"):
        return None
    return match if _decode_identifier(name)[2] else None


def _v160_symbol(symbol: str, match: "re.Match[str]", suffix: str, style: Optional[str]) -> Optional[NimSymbol]:
    """The symbol of a :data:`_FORM_V160` match (``None`` when its module is no unique module name)."""
    module = _module_from_unique(match.group("module"), style)
    if module is None:
        return None
    name, operator, exact = _decode_identifier(match.group("name"))
    return NimSymbol(symbol, KIND_PROC, name, SCHEME_V160, module, match.group("module"), match.group("counter"),
                     suffix=suffix, operator=operator, exact=exact)


def _generated(symbol: str, core: str, suffix: str) -> Optional[NimSymbol]:
    match = _NTI_V2.match(core)
    if match:
        return NimSymbol(symbol, KIND_RTTI, "NTIv2", SCHEME_GENERATED, counter=match.group("hash"), suffix=suffix)
    match = _NTI_V1.match(core)
    if match:
        type_name = decode_type_to_c(match.group("type")) if match.group("type") else None
        return NimSymbol(symbol, KIND_RTTI, "NTI", SCHEME_GENERATED, counter=match.group("hash"), suffix=suffix,
                         type_name=type_name)
    match = _LITERAL.match(core)
    if match:
        return NimSymbol(symbol, KIND_LITERAL, f"TM{match.group('counter')}", SCHEME_GENERATED,
                         counter=match.group("hash"), suffix=suffix)
    match = _OF_CACHE.match(core)
    if match:
        return NimSymbol(symbol, KIND_RTTI, "OfCheckCache", SCHEME_GENERATED, counter=match.group("counter"),
                         suffix=suffix)
    match = _MARKER.match(core)
    if match:
        return NimSymbol(symbol, KIND_MARKER, "Marker", SCHEME_GENERATED, counter=match.group("hash"),
                         suffix=suffix, type_name=match.group("type")[2:].lower() or None)
    return None


def _init(symbol: str, core: str, suffix: str) -> Optional[NimSymbol]:
    match = _INIT.match(core)
    if match is None:
        return None
    kind_name = match.group("kind")
    encoded = match.group("module")
    if kind_name == "Init000" and encoded.endswith(("Dat", "Hcr")):
        # the shortest module part made "DatInit000" read as module "...Dat" + "Init000"
        kind_name = encoded[-3:] + kind_name
        encoded = encoded[:-3]
        if not encoded:
            return None
    kind = _INIT_KINDS[kind_name]
    if encoded.startswith("at") and encoded.endswith("_"):
        try:
            prefix, path = decode_init_path(encoded)
            module = simplify(path, prefix=prefix)
        except ParseError:
            return None
        return NimSymbol(symbol, kind, kind_name, SCHEME_INIT, module, encoded, suffix=suffix)
    # up to Nim 1.4: <package>_<module> (no package for the system and main modules), names mangled
    if not encoded or encoded.endswith("_") and not encoded.endswith("__"):
        return None
    package, _sep, name = encoded.partition("_")
    if not name:
        package, name = "", encoded
    decoded, _operator, _exact = _decode_identifier(name)
    try:
        if package == "stdlib" or (not package and decoded == "system"):
            module = simplify(decoded, prefix="@p")
            if module.category != "stdlib":
                module = replace(module, category="stdlib")
        elif package and package != "unknown":
            module = ModulePath(encoded, "nimble", decoded, decoded.split("/")[-1], package)
        else:
            module = simplify(decoded)
    except ParseError:
        return None
    return NimSymbol(symbol, kind, kind_name, SCHEME_INIT_LEGACY, module, encoded, suffix=suffix)


def _extern(symbol: str, core: str, suffix: str) -> Optional[NimSymbol]:
    for length in (5, 4, 3, 2):
        prefix = core[:length]
        if prefix not in EXTERN_PREFIXES or len(core) <= length + 2:
            continue
        rest = core[length:]
        if not rest[0].isalpha() or (prefix == "nt" and not rest[0].isupper()):
            continue
        module = simplify(EXTERN_PREFIXES[prefix], unique=True)
        name = rest[0].lower() + rest[1:]
        return NimSymbol(symbol, KIND_PROC, name, SCHEME_FIXED, module, prefix, suffix=suffix)
    return None


def _from_itanium(symbol: str, cpp: CppName, core: str, suffix: str, style: Optional[str],
                  allow_160: bool) -> Optional[NimSymbol]:
    suffix = cpp.suffix + suffix
    if len(cpp.names) == 1:
        inner = _plain(symbol, cpp.names[0], suffix, style, allow_160)
        if inner is None:
            return None
        return replace(inner, wrapper="itanium", params=tuple(nim_type_display(p) for p in cpp.params))
    # nested: Nim's own --debugger:native encoding (owner::name, Nim type names), or a C++ name around a Nim one
    last = cpp.names[-1]
    if "<" in last or not is_mangled_identifier(last):
        return None
    inner = _plain(symbol, last, suffix, style, allow_160)
    # the runtime procedures and the entry points are free functions: "app::PreMain" is a C++ method of that name
    if inner is not None and inner.kind not in (KIND_RUNTIME, KIND_MAIN):
        owner = "::".join(cpp.names[:-1])
        return replace(inner, wrapper="itanium", owner=owner,
                       params=tuple(nim_type_display(p) for p in cpp.params))
    if not _nim_itanium_params(cpp, core):
        return None
    owner = cpp.names[-2]
    if not is_mangled_identifier(owner) or owner.startswith("_") or last.startswith("_"):
        return None
    name, operator, exact = _decode_identifier(last)
    owner_name = _decode_identifier(owner)[0]
    match = _FORM_V16.match(last) or _FORM_V16_ITANIUM.match(last)
    module: Optional[ModulePath] = None
    counter = ""
    if match is not None:
        module = _module_from_unique(match.group("module"), style)
        if module is not None:
            name, operator, exact = _decode_identifier(match.group("name"))
            counter = match.groupdict().get("marker", "u") + match.group("counter")
    return NimSymbol(symbol, KIND_PROC, name, SCHEME_ITANIUM, module, "", counter, "",
                     tuple(nim_type_display(p) for p in cpp.params), suffix, owner_name, operator, exact)


#: Nim's ``encodeType`` writes types as source names (``6string``, ``3int``, ``3refI...E``, ``25range0_9``); a C++
#: compiler writes builtin codes (``i``, ``c``) instead.
_NIM_TYPE_SOURCE = re.compile(r"(?<![0-9])(?:" + "|".join(sorted((f"{len(n)}{n}" for n in _NIM_TYPE_NAMES), key=len,
                                                                  reverse=True)) + r")|\d+range\d")


def _nim_itanium_params(cpp: CppName, core: str) -> bool:
    """The nested name ``core`` looks like Nim's ``--debugger:native`` encoding rather than a C++ compiler's.

    A C++ compiler always encodes at least ``v`` for a function; Nim writes
    nothing when there are no parameters.  Otherwise a parameter must be
    one of Nim's type names written as a source name, a type of the owner's
    own namespace, or the owner must be a module of the standard library.
    """
    if not cpp.is_function:
        return True
    owner = cpp.names[-2]
    if owner in STDLIB_BY_NAME or _NIM_TYPE_SOURCE.search(core, cpp.params_at):
        return True
    return any(param.startswith(owner + "::") for param in cpp.params)


# --------------------------------------------------------------------------- entry point


def demangle(symbol: str, *, style: Optional[str] = None, allow_160: bool = False) -> Optional[NimSymbol]:
    """The Nim reading of ``symbol``, or ``None`` if it is not a Nim name.

    ``style`` is the unique-module-name style of the binary
    (:data:`~.modulename.STYLE_ORDS` for Nim up to 2.0,
    :data:`~.modulename.STYLE_DIGITS` from 2.2 on; see
    :class:`~.modulename.StyleVotes`); without it each name picks the more
    plausible reading.  ``allow_160`` also accepts the single-underscore
    form of Nim 1.6.0, which plain C names can resemble, and reads a name
    of the 1.6.2+ form without the ``u`` marker in the 1.6.0 form when that
    gives a mangled operator or hook (``dollar__main_7`` is ``$``).
    """
    if not isinstance(symbol, str) or not symbol or len(symbol) > MAX_SYMBOL:
        return None
    core, suffix = _strip_decorations(symbol)
    if core.startswith("__Z"):
        core = core[1:]  # Mach-O adds "_" to C++ names
    if core.startswith("_Z"):
        try:
            cpp = demangle_itanium(core)
        except ParseError:
            return None
        return _from_itanium(symbol, cpp, split_vendor_suffix(core)[0], suffix, style, allow_160)
    if core.startswith("?"):
        try:
            cpp = demangle_msvc(core)
        except ParseError:
            return None
        inner = _plain(symbol, cpp.names[-1], suffix, style, allow_160)
        if inner is None:
            return None
        owner = "::".join(cpp.names[:-1]) or None
        if owner and inner.kind in (KIND_RUNTIME, KIND_MAIN):
            return None  # free functions in Nim's output, so "Allocator::dealloc" is a C++ method of that name
        return replace(inner, wrapper="msvc", owner=owner or inner.owner)
    if core.startswith("_") and not core.startswith("__") and len(core) > 1:
        # Nim names never start with "_": this is the C prefix of Mach-O and 32-bit Windows
        stripped = _plain(symbol, core[1:], suffix, style, allow_160)
        if stripped is not None:
            return stripped
    return _plain(symbol, core, suffix, style, allow_160)


def styles_of(symbols: Iterable[str]) -> Tuple[int, int]:
    """``(names only Nim <= 2.0 writes, names only Nim >= 2.2 writes)`` among ``symbols`` (for diagnostics)."""
    old = new = 0
    for symbol in symbols:
        match = _FORM_V16.match(symbol) or _FORM_V24.match(symbol)
        if match is None:
            continue
        try:
            decode_unique_ords(match.group("module"))
            old += 1
        except ParseError:
            new += 1
    return old, new
