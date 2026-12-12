"""Just enough C++ name demangling to see the Nim names inside C++ symbols.

Two kinds of symbols wrap Nim names in a C++ encoding:

* Nim's C++ backend (``nim cpp``) emits every procedure as a C++ function,
  so the C++ compiler mangles the Nim name again: GCC and Clang with the
  Itanium ABI (``_Z15greet__main_u5611NimStringV2``), MSVC with its own
  scheme (``?greet__main_u56@@YA...``).
* With ``--debugger:native`` (plus ``--mangle:cpp`` from Nim 2.2 on) the
  compiler itself writes Itanium-style names for a debugger
  (``_ZN4main5greetE6string``): the owner and the mangled procedure name as
  a nested name, then the parameter types as names with template arguments
  (``3refIN4main19DogcolonObjectType_EE``).

:func:`demangle_itanium` parses the subset of the Itanium grammar these
need (nested and unscoped names, template arguments, builtin, qualified,
pointer, reference, array and function types, and substitutions) and
:func:`demangle_msvc` takes the name and scopes off an MSVC symbol.  Both
raise :class:`~.errors.ParseError` for anything else.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import List, Optional, Tuple

from .errors import LimitError, ParseError

__all__ = ["CppName", "demangle_itanium", "demangle_msvc", "split_vendor_suffix"]

#: Longest symbol the demanglers accept, and the deepest type nesting.
MAX_SYMBOL = 8192
MAX_DEPTH = 64
#: Longest name or type the Itanium parser builds, and the most characters it builds for one symbol.  A
#: substitution repeats an earlier component, so without a budget each dozen characters of a crafted symbol
#: could double the output (a few hundred characters would need gigabytes).
MAX_OUTPUT = 32768
MAX_PRODUCED = 1 << 20

_BUILTINS = MappingProxyType({
    "v": "void", "w": "wchar_t", "b": "bool", "c": "char", "a": "signed char", "h": "unsigned char", "s": "short",
    "t": "unsigned short", "i": "int", "j": "unsigned int", "l": "long", "m": "unsigned long", "x": "long long",
    "y": "unsigned long long", "n": "__int128", "o": "unsigned __int128", "f": "float", "d": "double",
    "e": "long double", "g": "__float128", "z": "...",
})
_D_BUILTINS = MappingProxyType({"d": "decimal64", "e": "decimal128", "f": "decimal32", "h": "half", "i": "char32_t",
                                "s": "char16_t", "u": "char8_t", "a": "auto", "c": "decltype(auto)",
                                "n": "decltype(nullptr)"})
_STD_ABBREVIATIONS = MappingProxyType({"t": "std", "a": "std::allocator", "b": "std::basic_string", "s": "std::string",
                                       "i": "std::istream", "o": "std::ostream", "d": "std::iostream"})
#: One dot-separated piece of a vendor or compiler clone suffix (``.cold``, ``.isra.0``, ``.constprop.1``,
#: ``.part.2``, ...): an identifier or a number.
_SUFFIX_PIECE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")


def _digit(char: str) -> bool:
    """An ASCII digit (``str.isdigit`` also accepts characters such as ``²`` that ``int`` rejects)."""
    return "0" <= char <= "9" and len(char) == 1


def _upper(char: str) -> bool:
    return "A" <= char <= "Z" and len(char) == 1


@dataclass(frozen=True)
class CppName:
    """A demangled C++ symbol: ``names`` from outermost to innermost, the parameter types and the suffix."""

    scheme: str
    names: Tuple[str, ...]
    params: Tuple[str, ...] = ()
    is_function: bool = False
    suffix: str = ""
    #: Where the parameter encoding starts in the symbol (Itanium only).
    params_at: int = 0

    @property
    def name(self) -> str:
        return self.names[-1]


def split_vendor_suffix(symbol: str) -> Tuple[str, str]:
    """``(symbol without suffix, suffix)`` for compiler clone suffixes such as ``.cold`` or ``.isra.0``.

    The suffix is the longest run of ``.identifier`` and ``.number`` pieces
    at the end of ``symbol``, found with one right-to-left pass over the
    pieces (a regular expression for it backtracks exponentially on a
    crafted symbol such as ``f.a.1.a.1...!``).
    """
    start = len(symbol)
    for piece in reversed(symbol.split(".")[1:]):
        if not _SUFFIX_PIECE.fullmatch(piece):
            break
        start -= len(piece) + 1
    if start in (0, len(symbol)):
        return symbol, ""
    return symbol[:start], symbol[start:]


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.subs: List[str] = []
        self.depth = 0
        self.produced = 0

    # -- low level
    def peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.text[index] if index < len(self.text) else ""

    def at(self, chars: str, offset: int = 0) -> bool:
        """The character ``offset`` ahead is one of ``chars`` (never at the end: ``"" in chars`` is always true)."""
        char = self.peek(offset)
        return char != "" and char in chars

    def take(self, expected: str) -> None:
        if not self.text.startswith(expected, self.pos):
            raise ParseError(f"expected {expected!r}", self.pos)
        self.pos += len(expected)

    def number(self) -> int:
        start = self.pos
        while _digit(self.peek()):
            self.pos += 1
        if start == self.pos:
            raise ParseError("expected a number", self.pos)
        if self.pos - start > 6:
            raise LimitError("number is too long", start)
        return int(self.text[start:self.pos])

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise LimitError("names nest too deeply", self.pos)

    def leave(self) -> None:
        self.depth -= 1

    def made(self, text: str) -> str:
        """Account for a name or type just built from smaller ones (see :data:`MAX_OUTPUT`)."""
        self.produced += len(text)
        if len(text) > MAX_OUTPUT or self.produced > MAX_PRODUCED:
            raise LimitError("demangled name is too long", self.pos)
        return text

    def remember(self, text: str) -> None:
        """Add a substitution candidate (``S_``, ``S0_``, ...) to the table."""
        self.subs.append(self.made(text))

    def collect(self, items: List[str], item: str, total: int) -> int:
        """Append ``item`` to template arguments or parameters whose text is ``total`` long; the new length."""
        items.append(item)
        total += len(item) + 2
        if total > MAX_OUTPUT:
            raise LimitError("demangled name is too long", self.pos)
        return total

    # -- names
    def source_name(self) -> str:
        length = self.number()
        if length <= 0 or self.pos + length > len(self.text):
            raise ParseError("source name runs past the end", self.pos)
        name = self.text[self.pos:self.pos + length]
        self.pos += length
        return name

    def seq_id(self) -> int:
        """The index a substitution ``S<seq-id>_`` refers to (``S_`` is 0)."""
        if self.peek() == "_":
            self.pos += 1
            return 0
        start = self.pos
        while _digit(self.peek()) or _upper(self.peek()):
            self.pos += 1
        if start == self.pos or self.pos - start > 6:
            raise ParseError("bad substitution", start)
        self.take("_")
        value = 0
        for char in self.text[start:self.pos - 1]:
            value = value * 36 + (int(char) if _digit(char) else ord(char) - ord("A") + 10)
        return value + 1

    def substitution(self) -> str:
        self.take("S")
        letter = self.peek()
        if letter in _STD_ABBREVIATIONS:
            self.pos += 1
            return _STD_ABBREVIATIONS[letter]
        index = self.seq_id()
        if index >= len(self.subs):
            raise ParseError("substitution refers past the table", self.pos)
        return self.subs[index]

    def template_args(self) -> str:
        self.enter()
        self.take("I")
        args: List[str] = []
        total = 0
        while self.peek() != "E":
            if not self.peek():
                raise ParseError("unterminated template arguments", self.pos)
            if self.peek() == "L":
                total = self.collect(args, self.literal(), total)
            else:
                total = self.collect(args, self.type(), total)
        self.take("E")
        self.leave()
        return self.made("<" + ", ".join(args) + ">")

    def literal(self) -> str:
        self.take("L")
        start = self.pos
        while self.peek() and self.peek() != "E":
            self.pos += 1
        value = self.text[start:self.pos]
        self.take("E")
        return value

    def unqualified(self) -> str:
        char = self.peek()
        if _digit(char):
            return self.source_name()
        if self.at("CD") and self.at("012345", 1):
            self.pos += 2
            return "{ctor}" if char == "C" else "{dtor}"
        raise ParseError("unsupported name", self.pos)

    def nested_name(self) -> List[str]:
        self.take("N")
        while self.at("rVK"):
            self.pos += 1
        if self.at("RO"):
            self.pos += 1
        parts: List[str] = []
        while True:
            char = self.peek()
            if char == "E":
                self.pos += 1
                break
            if not char:
                raise ParseError("unterminated nested name", self.pos)
            if char == "S" and not parts:
                parts.append(self.substitution())
                continue
            if char == "I":
                if not parts:
                    raise ParseError("template arguments without a name", self.pos)
                self.remember("::".join(parts))
                parts[-1] += self.template_args()
            else:
                if parts:
                    self.remember("::".join(parts))
                parts.append(self.unqualified())
        if not parts:
            raise ParseError("empty nested name", self.pos)
        self.made("::".join(parts))
        return parts

    def name(self) -> Tuple[List[str], bool]:
        """``(components, is nested)`` of a function or type name."""
        char = self.peek()
        if char == "N":
            return self.nested_name(), True
        if char == "S":
            base = self.substitution()
            if _digit(self.peek()):
                parts = [base, self.source_name()]
            else:
                parts = [base]
            if self.peek() == "I":
                self.remember("::".join(parts))
                parts[-1] += self.template_args()
            self.made("::".join(parts))
            return parts, False
        if char == "Z":
            raise ParseError("local names are not supported", self.pos)
        if char == "L":
            self.pos += 1  # internal linkage (a static function or variable)
        parts = [self.unqualified()]
        if self.peek() == "I":
            self.remember(parts[0])
            parts[0] += self.template_args()
            self.made(parts[0])
        return parts, False

    # -- types
    def type(self) -> str:
        self.enter()
        try:
            return self._type()
        finally:
            self.leave()

    def _type(self) -> str:
        char = self.peek()
        if char in _BUILTINS:
            self.pos += 1
            return _BUILTINS[char]
        if char == "D" and self.peek(1) in _D_BUILTINS:
            self.pos += 2
            return _D_BUILTINS[self.text[self.pos - 1]]
        if char == "u":
            self.pos += 1
            return self.source_name()
        if self.at("PROKVr"):
            self.pos += 1
            inner = self.type()
            text = {"P": f"{inner}*", "R": f"{inner}&", "O": f"{inner}&&", "K": f"{inner} const",
                    "V": f"{inner} volatile", "r": f"{inner} restrict"}[char]
            self.remember(text)
            return text
        if char == "F":
            self.pos += 1
            if self.peek() == "Y":
                self.pos += 1
            result = self.type()
            params = self.bare_params("E")
            self.take("E")
            if params == ["void"]:
                params = []
            text = f"{result} ({', '.join(params)})"
            self.remember(text)
            return text
        if char == "A":
            self.pos += 1
            size = str(self.number()) if _digit(self.peek()) else ""
            self.take("_")
            element = self.type()
            text = f"{element}[{size}]"
            self.remember(text)
            return text
        if char == "S":
            if self.peek(1) and self.peek(1) in _STD_ABBREVIATIONS:
                parts, _nested = self.name()
                text = "::".join(parts)
                self.remember(text)
                return text
            text = self.substitution()
            if self.peek() == "I":
                text += self.template_args()
                self.remember(text)
            return text
        if char == "T":
            self.pos += 1
            index = self.seq_id()
            return f"T{index}"
        if char == "N" or _digit(char):
            parts, _nested = self.name()
            text = "::".join(parts)
            self.remember(text)
            return text
        raise ParseError(f"unsupported type code {char!r}", self.pos)

    def bare_params(self, stop: str = "") -> List[str]:
        params: List[str] = []
        total = 0
        while self.peek() and self.peek() != stop and self.peek() != ".":
            total = self.collect(params, self.type(), total)
        return params


def demangle_itanium(symbol: str) -> CppName:
    """Demangle an Itanium ``_Z`` symbol (the subset described in the module docstring)."""
    if len(symbol) > MAX_SYMBOL:
        raise LimitError("symbol is too long")
    core, suffix = split_vendor_suffix(symbol)
    if not core.startswith("_Z") or len(core) < 3:
        raise ParseError("not an Itanium symbol")
    parser = _Parser(core)
    parser.pos = 2
    parts, nested = parser.name()
    params_at = parser.pos
    params: Tuple[str, ...] = ()
    is_function = parser.pos < len(core)
    if is_function:
        # a templated function name encodes its return type first
        if parts[-1].endswith(">"):
            parser.type()
        params = tuple(parser.bare_params())
        if params == ("void",):
            params = ()
    if parser.pos != len(core):
        raise ParseError("trailing characters after the symbol", parser.pos)
    return CppName("itanium", tuple(parts), params, is_function, suffix, params_at)


_MSVC_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def demangle_msvc(symbol: str) -> CppName:
    """The name and scopes of an MSVC-decorated symbol (``?name@scope@@...``); parameters are not decoded."""
    if len(symbol) > MAX_SYMBOL:
        raise LimitError("symbol is too long")
    if not symbol.startswith("?") or symbol.startswith(("??", "?$")):
        raise ParseError("not a supported MSVC symbol")
    pos = 1
    names: List[str] = []
    while True:
        match = _MSVC_NAME.match(symbol, pos)
        if match is None:
            raise ParseError("bad MSVC name", pos)
        names.append(match.group())
        pos = match.end()
        if not symbol.startswith("@", pos):
            raise ParseError("unterminated MSVC name", pos)
        pos += 1
        if symbol.startswith("@", pos):
            pos += 1
            break
        if len(names) > MAX_DEPTH:
            raise LimitError("too many MSVC scopes", pos)
    if pos >= len(symbol):
        raise ParseError("MSVC symbol has no type", pos)
    # digits introduce variables (global, static member, static local); letters functions
    return CppName("msvc", tuple(reversed(names)), (), not _digit(symbol[pos]), "")


def nested_owner(name: CppName) -> Optional[str]:
    """The component in front of the innermost name, if any."""
    return name.names[-2] if len(name.names) >= 2 else None
