"""Nim module names in symbols: decoding and simplification.

Two encodings of a module's path appear in Nim symbol names:

* the *unique module name* that every procedure and global carries
  (``uniqueModuleName``, in ``msgs.nim`` up to Nim 2.0 and in
  ``modulegraphs.nim`` from 2.2 on): the path relative to the standard
  library directory (for library modules) or to the project directory,
  without ``.nim``, with lower-case letters kept, ``/`` written as ``Z``,
  ``.`` as ``O`` and every other byte as its decimal code.  Up to Nim 2.0
  digits are encoded too (``util2`` -> ``util50``); from 2.2 on they are
  kept, and a module of a ``pkgs2`` nimble package is written as
  ``pkg/<path inside the package>``.
* the module *file* name in the names of the module initialisation
  procedures (``mangleModuleName`` in ``modulepaths.nim``, then the
  identifier mangling of ``ccgutils.nim``): ``@m`` plus the path relative to
  the project (from 2.2 on ``@p``/``@n`` and the path relative to a search
  path or the nimble directory, whichever is shortest), with ``/`` as
  ``@s``, ``#`` as ``@h``, ``:`` as ``@c``, ``@`` as ``@@`` and (from 2.4)
  ``..`` as ``@d``.

:func:`decode_unique` and :func:`decode_init_path` invert these;
:func:`simplify` classifies the decoded path (standard library, project,
nimble package) for display and grouping.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from .errors import ParseError
from .known import STDLIB_BY_NAME, STDLIB_MODULES
from .mangle import SPECIAL_WORDS, utf8_escape_run

__all__ = [
    "CATEGORY_NIMBLE", "CATEGORY_PROJECT", "CATEGORY_STDLIB", "MAX_ENCODED", "STYLE_DIGITS", "STYLE_ORDS",
    "ModulePath", "StyleVotes", "decode_init_path", "decode_unique", "decode_unique_digits", "decode_unique_ords",
    "encode_unique", "is_unique_name", "simplify",
]

#: Up to Nim 2.0 every byte other than ``a``-``z``, ``/`` and ``.`` is written as its decimal code.
STYLE_ORDS = "ords"
#: From Nim 2.2 on digits are kept as well.
STYLE_DIGITS = "digits"

CATEGORY_STDLIB = "stdlib"
CATEGORY_PROJECT = "project"
CATEGORY_NIMBLE = "nimble"

#: Longest encoded module name the decoders accept.
MAX_ENCODED = 1024

_UNIQUE_RE = re.compile(r"^[a-zZO0-9]+\Z")  # \Z: "$" would also accept a trailing newline
#: Top-level directories of the Nim standard library (``lib/``).
STDLIB_DIRS = frozenset({"system", "pure", "std", "core", "impure", "wrappers", "windows", "posix", "js",
                         "deprecated", "packages", "experimental", "arch", "genode", "nintendoswitch"})
#: Path components with a known spelling, used to choose between readings of a mangled path.
_KNOWN_COMPONENTS = frozenset({
    "..", ".nimble", ".choosenim", ".cache", ".local", "nimble", "pkgs", "pkgs2", "lib", "src", "toolchains",
    "choosenim", "tests", "nimcache", "share", "Nim", "nim",
} | STDLIB_DIRS)
_VERSION_RE = re.compile(r"^(?P<name>.+?)-(?P<version>\d+(?:\.\d+){1,3}|#[A-Za-z0-9_.]+)(?:-(?P<hash>[0-9a-f]{7,64}))?$")
_NIM_DIR = re.compile(r"^[Nn]im-?(?P<version>\d+\.\d+(?:\.\d+)?)$")
_MODULE_FILE = re.compile(r"^[A-Za-z\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*\.nim$")


# --------------------------------------------------------------------------- unique module names


def is_unique_name(text: str) -> bool:
    """True if ``text`` only has the characters of a unique module name."""
    return bool(_UNIQUE_RE.match(text)) and len(text) <= MAX_ENCODED


def encode_unique(path: str, style: str = STYLE_DIGITS) -> str:
    """The unique module name the compiler derives from the relative ``path`` (with or without ``.nim``)."""
    if path.endswith(".nim"):
        path = path[:-4]
    out: List[str] = []
    for byte in path.encode("utf-8"):
        c = chr(byte)
        if "a" <= c <= "z" or (style == STYLE_DIGITS and "0" <= c <= "9"):
            out.append(c)
        elif c in "/\\":
            out.append("Z")
        elif c == ".":
            out.append("O")
        else:
            out.append(str(byte))
    return "".join(out)


def _finish(raw: bytearray) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError("module name is not valid UTF-8") from None


def decode_unique_ords(text: str) -> str:
    """Decode a unique module name written by Nim up to 2.0 (digits encoded as their codes).

    A code starting with ``1`` or ``2`` has three digits (100-255), any
    other two (32-99): control characters never occur in paths, so the
    reading is unambiguous.  Codes of lower-case letters are rejected (those
    are written as themselves).  Raises :class:`ParseError` if ``text`` is
    not such a name.
    """
    if not is_unique_name(text):
        raise ParseError(f"not a unique module name: {text[:40]!r}")
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if "a" <= c <= "z":
            out.append(ord(c))
            i += 1
        elif c == "Z":
            out.append(0x2F)
            i += 1
        elif c == "O":
            out.append(0x2E)
            i += 1
        else:
            width = 3 if c in "12" else 2
            chunk = text[i:i + width]
            if len(chunk) < width or not chunk.isdigit():
                raise ParseError("truncated character code in module name", i)
            value = int(chunk)
            if value > 255 or value == 127 or 0x61 <= value <= 0x7A or value < 32:
                raise ParseError(f"invalid character code {value} in module name", i)
            out.append(value)
            i += width
    return _finish(out)


# per-character plausibility of an encoded byte in a 2.2+ name, by kind
_CODE_SCORE_OTHER = -2.0
_MAX_DIGIT_RUN = 48


def _kind(c: str) -> str:
    if "a" <= c <= "z":
        return "lower"
    if "A" <= c <= "Z":
        return "upper"
    if "0" <= c <= "9":
        return "digit"
    if c and c in "/.":  # c is "" before the first and after the last character
        return "sep"
    return "other"


def _digits_run_options(run: str) -> List[List[Tuple[str, bool]]]:
    """Every reading of a digit run as literal digits and character codes (codes of non-digits only)."""
    results: List[List[Tuple[str, bool]]] = []
    memo: Dict[int, List[List[Tuple[str, bool]]]] = {}

    def walk(i: int) -> List[List[Tuple[str, bool]]]:
        if i == len(run):
            return [[]]
        if i in memo:
            return memo[i]
        found: List[List[Tuple[str, bool]]] = []
        for rest in walk(i + 1):
            found.append([(run[i], False)] + rest)
        for width in (2, 3):
            chunk = run[i:i + width]
            if len(chunk) != width or chunk[0] == "0":
                continue
            value = int(chunk)
            if (width == 2 and 32 <= value <= 99) or (width == 3 and 100 <= value <= 255):
                if 0x30 <= value <= 0x39 or 0x61 <= value <= 0x7A or value in (0x2E, 0x2F, 0x5C, 0x7F):
                    continue
                for rest in walk(i + width):
                    found.append([(chr(value) if value < 0x80 else f"\\x{value:02x}", True)] + rest)
        memo[i] = found[:256]
        return memo[i]

    results = walk(0)
    return results


def _score_reading(prev: str, reading: List[Tuple[str, bool]], nxt: str) -> float:
    score = 0.0
    chars = [prev] + [c for c, _code in reading] + [nxt]
    for index, (c, coded) in enumerate(reading, start=1):
        before, after = chars[index - 1], chars[index + 1]
        if not coded:
            score += 1.0
        elif "A" <= c <= "Z":
            score += 3.0 if _kind(after) == "lower" else (2.0 if _kind(after) == "upper" or
                                                            _kind(before) == "upper" else 1.0)
        elif c in "_-":
            sides = (_kind(before), _kind(after))
            words = all(k in ("lower", "upper") for k in sides)
            word_and_number = all(k in ("lower", "upper", "digit") for k in sides) and sides != ("digit", "digit")
            if words or word_and_number:
                score += 3.0  # between words, or a word and a number ("repr_v2", "my-project", "v_1")
            else:
                score += 0.5 if c == "_" else 0.0
        elif c.startswith("\\x"):
            score += 1.0
        elif c == " ":
            score += 0.5
        else:
            score += _CODE_SCORE_OTHER
    return score


def decode_unique_digits(text: str) -> str:
    """Decode a unique module name written by Nim 2.2 or later (digits kept).

    Digit runs are ambiguous (``83hapes`` is ``Shapes``, ``util2`` is
    ``util2``, ``repr95v2`` is ``repr_v2``), so each run is read in the way
    that scores best: an upper-case letter before a lower-case one, ``_``
    and ``-`` between letters or digits, otherwise literal digits.  Raises
    :class:`ParseError` if ``text`` is not a unique module name.
    """
    if not is_unique_name(text):
        raise ParseError(f"not a unique module name: {text[:40]!r}")
    parts: List[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "Z":
            parts.append("/")
            i += 1
        elif c == "O":
            parts.append(".")
            i += 1
        elif "a" <= c <= "z":
            parts.append(c)
            i += 1
        else:
            j = i
            while j < len(text) and text[j].isdigit():
                j += 1
            if j == i:  # no progress: a character is_unique_name should have rejected
                raise ParseError(f"not a unique module name: {text[:40]!r}")
            run = text[i:j]
            prev = parts[-1][-1:] if parts else ""
            nxt = text[j:j + 1]
            nxt = {"Z": "/", "O": "."}.get(nxt, nxt)
            if len(run) > _MAX_DIGIT_RUN:
                parts.append(run)
            else:
                best = max(_digits_run_options(run), key=lambda reading: _score_reading(prev, reading, nxt))
                parts.append("".join(ch for ch, _coded in best))
            i = j
    joined = "".join(parts)
    if "\\x" in joined:
        raw = bytearray()
        k = 0
        while k < len(joined):
            if joined.startswith("\\x", k) and k + 4 <= len(joined):
                raw.append(int(joined[k + 2:k + 4], 16))
                k += 4
            else:
                raw += joined[k].encode("utf-8")
                k += 1
        return _finish(raw)
    return joined


def decode_unique(text: str, style: Optional[str] = None) -> str:
    """Decode a unique module name in ``style`` (:data:`STYLE_ORDS` or :data:`STYLE_DIGITS`).

    Without a style the older encoding is tried first and the newer one is
    used when the name cannot be read in it (or only with implausible
    characters).  Raises :class:`ParseError` for text that is not a unique
    module name.
    """
    if style == STYLE_ORDS:
        return decode_unique_ords(text)
    if style == STYLE_DIGITS:
        return decode_unique_digits(text)
    try:
        decoded = decode_unique_ords(text)
    except ParseError:
        return decode_unique_digits(text)
    if any(_kind(c) == "other" and c not in "_-+ ~#@" and ord(c) < 0x80 for c in decoded) or "@" in decoded:
        return decode_unique_digits(text)
    return decoded


@dataclass
class StyleVotes:
    """Evidence for the unique-name style of one binary; see :meth:`style`."""

    ords: float = 0.0
    digits: float = 0.0

    def add_unique(self, text: str) -> None:
        try:
            decoded = decode_unique_ords(text)
        except ParseError:
            self.digits += 2.0  # Nim <= 2.0 cannot have written it
            return
        if any(c in decoded for c in "@&$%!=;<>?^`{|}\"'*,"):
            self.digits += 1.0
        elif any("0" <= c <= "9" for c in decoded):
            self.ords += 1.0

    def style(self) -> Optional[str]:
        if self.digits > self.ords:
            return STYLE_DIGITS
        if self.ords > self.digits:
            return STYLE_ORDS
        return None


# --------------------------------------------------------------------------- init procedure names

_ESCAPES = MappingProxyType({"s": "/", "h": "#", "c": ":", "@": "@", "d": ".."})
_PREFIXES = MappingProxyType({"m": "@m", "p": "@p", "n": "@n"})
_CHAR_OF = MappingProxyType({word: char for char, word in SPECIAL_WORDS})
_WORDS_BY_INITIAL: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    initial: tuple(sorted((w for w in _CHAR_OF if w[0] == initial), key=len, reverse=True))
    for initial in {w[0] for w in _CHAR_OF}
})
_HEXDIGITS = "0123456789ABCDEF"
_BEAM = 96
#: Longest decoded path component (the file-name limit of common file systems); it also bounds the cost of
#: copying the current component for every partial reading.
_MAX_COMPONENT = 255
#: An unescaped "@" in a valid path always starts an escape, mostly the "@s" separator: a small bonus, so
#: that "ats" reads as a separator unless that leaves implausible components.
_AT_COST = -0.4
_WORD_COST = 1.0
#: A "." or "-" between a letter or digit and a digit (``nim-1.6.20``, ``pkg-0.1.0-<hash>``).
_VERSION_PUNCT_COST = -0.2
#: The "." that starts a component (``..``, ``.nimble``).
_LEADING_DOT_COST = 0.3
#: A "-" between two words of letters.
_WORD_HYPHEN_COST = -0.1
#: A hex escape (a space, a bracket, a UTF-8 character): "X" and two hex digits are rarely meant literally.
_ESCAPE_COST = -0.1
#: Characters the identifier mangling writes as words, never as escapes.
_WORD_CHARS = frozenset(char for char, _word in SPECIAL_WORDS)
_LONG_COMPONENT = 32


def _component_cost(component: str, last: bool) -> float:
    """Adjustment for one finished path component (negative = plausible)."""
    if component == "":
        return 10.0
    specials = sum(1 for c in component if c in ".-+~=!$%&^*?<>|")
    if component == "..":
        return -1.0
    if component == ".":
        return 3.0
    if last:
        if _MODULE_FILE.match(component):
            return -1.5
        return 4.0 if component.endswith(".nim") else 6.0
    if component in _KNOWN_COMPONENTS:
        return -1.0
    if _VERSION_RE.match(component) or _NIM_DIR.match(component):
        return -0.3
    cost = 0.0
    if len(component) == 1:
        cost += 0.6
    elif len(component) == 2:
        cost += 0.25
    if component.startswith(".") and specials > 1:
        cost += 1.0
    if len(component) > _LONG_COMPONENT:
        cost += 0.05 * (len(component) - _LONG_COMPONENT)
    return cost


@dataclass(frozen=True)
class _State:
    """A partial reading: the prefix, the finished components and the current one.

    ``phase`` is 0 before the leading ``@``, 1 before the prefix letter and
    2 inside the path; ``pending`` is True right after an unescaped ``@``.
    ``cost`` includes the adjustments of the finished components.
    """

    phase: int
    prefix: str
    pending: bool
    done: Tuple[str, ...]
    current: str
    cost: float

    def key(self) -> Tuple[int, str, bool, str, int]:
        return self.phase, self.prefix, self.pending, self.current, len(self.done)


def _word_cost(state: _State, char: str, following: str) -> float:
    """Cost of reading an operator word as ``char`` here (version punctuation and leading dots are cheap)."""
    previous = state.current[-1:]
    if char in ".-" and previous.isalnum() and following[:1].isdigit():
        return _VERSION_PUNCT_COST
    if char == "-" and len(state.current) >= 2 and state.current[-2:].isalpha() and following[:2].isalpha():
        return _WORD_HYPHEN_COST  # "my-project", "nim-recover": directory names often join words with "-"
    if char == "." and (state.current in ("", ".")):
        return _LEADING_DOT_COST if state.current == "" else 0.0
    return _WORD_COST


def _advance(state: _State, char: str, token_cost: float, following: str = "") -> Optional[_State]:
    """``state`` after the decoded character ``char`` (``None`` when the grammar forbids it).

    ``token_cost`` is the cost of the token that produced ``char``; an
    operator word is re-priced by :func:`_word_cost`, which looks at the
    decoded text before it and at ``following``, the next character of the
    mangled name.
    """
    if state.phase == 0:
        return _State(1, "", False, (), "", state.cost + token_cost) if char == "@" else None
    if state.phase == 1:
        if char not in _PREFIXES:
            return None
        return _State(2, _PREFIXES[char], False, (), "", state.cost + token_cost)
    if state.pending:
        cost = state.cost + token_cost
        if char not in _ESCAPES:
            return None
        if char == "s":
            cost += _component_cost(state.current, False)
            return _State(2, state.prefix, False, state.done + (state.current,), "", cost)
        if char == "h":
            # "#" mostly appears in nimble's "<package>-#head" / "<package>-#<commit>" directories
            cost += 0.2 if state.current.endswith("-") else 2.6
        elif char == "c":
            cost += -0.2 if not state.done and len(state.current) == 1 and state.current.isalpha() else 3.0
        elif char == "@":
            cost += 3.6
        else:
            cost += 0.4
        if len(state.current) >= _MAX_COMPONENT:
            return None
        return _State(2, state.prefix, False, state.done, state.current + _ESCAPES[char], cost)
    if char == "@":
        # an unescaped "@" always starts an escape (mostly the "@s" separator)
        return _State(2, state.prefix, True, state.done, state.current, state.cost + _AT_COST)
    if len(state.current) >= _MAX_COMPONENT:
        return None
    if token_cost == _WORD_COST:
        token_cost = _word_cost(state, char, following)
    return _State(2, state.prefix, False, state.done, state.current + char, state.cost + token_cost)


def _tokens(mangled: str, i: int) -> List[Tuple[int, str, float]]:
    """``(end, decoded character, cost)`` for every token that can start at ``i``."""
    out: List[Tuple[int, str, float]] = []
    c = mangled[i]
    for word in _WORDS_BY_INITIAL.get(c, ()):
        if mangled.startswith(word, i):
            out.append((i + len(word), _CHAR_OF[word], _WORD_COST))
    if c == "X" and i + 2 < len(mangled) and mangled[i + 1] in _HEXDIGITS and mangled[i + 2] in _HEXDIGITS:
        value = int(mangled[i + 1:i + 3], 16)
        char = chr(value)
        if 0x20 <= value < 0x7F and not char.isalnum() and char != "_" and char not in _WORD_CHARS:
            out.append((i + 3, char, _ESCAPE_COST))
        elif value >= 0x80:
            run = utf8_escape_run(mangled, i)
            if run is not None:
                out.append((run[0], run[1].decode("utf-8"), _ESCAPE_COST))
    out.append((i + 1, c, 0.0))
    return out


def decode_init_path(mangled: str) -> Tuple[str, str]:
    """``(prefix, path)`` of the mangled module file name of an initialisation procedure.

    ``mangled`` is the part before ``Init000``/``DatInit000``/``HcrInit000``
    (including the trailing ``_`` of the identifier mangling), for example
    ``atmdotdotatslibatspureatsstrutilsdotnim_`` -> ``("@m",
    "../lib/pure/strutils.nim")``.  The prefix is ``@m`` (relative to the
    project), ``@p`` (to a search path) or ``@n`` (to the nimble directory).
    Raises :class:`ParseError` if no reading fits.
    """
    if len(mangled) > MAX_ENCODED * 2:
        raise ParseError("mangled module path is too long")
    if not mangled.endswith("_") or not mangled.startswith("at") or len(mangled) < 5:
        raise ParseError("not a mangled module path")
    body = mangled[:-1]
    if not all(ch.isascii() and (ch.isalnum() or ch == "_") for ch in body):
        raise ParseError("not a mangled module path")
    # states[pos] = the cheapest partial readings that consumed body[:pos], one per distinct future
    states: List[Dict[Tuple[int, str, bool, str, int], _State]] = [dict() for _ in range(len(body) + 1)]
    start = _State(0, "", False, (), "", 0.0)
    states[0][start.key()] = start
    for pos in range(len(body)):
        bucket = states[pos]
        states[pos] = {}  # a processed bucket is never read again: free its readings
        if not bucket:
            continue
        kept = sorted(bucket.values(), key=lambda s: s.cost)[:_BEAM]
        del bucket
        for state in kept:
            for end, char, token_cost in _tokens(body, pos):
                nxt = _advance(state, char, token_cost, body[end:end + 1])
                if nxt is None:
                    continue
                key = nxt.key()
                old = states[end].get(key)
                if old is None or nxt.cost < old.cost:
                    states[end][key] = nxt
    finals = []
    for state in states[len(body)].values():
        if state.phase == 2 and not state.pending:
            finals.append((state.cost + _component_cost(state.current, True), state))
    if not finals:
        raise ParseError("no reading of the mangled module path fits")
    _cost, best = min(finals, key=lambda item: item[0])
    return best.prefix, "/".join(best.done + (best.current,))


# --------------------------------------------------------------------------- classification


@dataclass(frozen=True)
class ModulePath:
    """A decoded module path, classified.

    ``category`` is :data:`CATEGORY_STDLIB`, :data:`CATEGORY_NIMBLE` or
    :data:`CATEGORY_PROJECT`; ``path`` is the module's path inside its root
    (the library directory, the nimble package or the project) without
    ``.nim``; ``name`` its last component.  ``raw`` is the path as decoded,
    ``nim_version`` the compiler version when the path reveals it (the
    location of the standard library of Nim up to 2.0).
    """

    raw: str
    category: str
    path: str
    name: str
    package: Optional[str] = None
    nim_version: Optional[str] = None
    outside: bool = False

    @property
    def key(self) -> Tuple[str, ...]:
        """Identity for grouping: library modules by name, nimble modules by package and path."""
        if self.category == CATEGORY_STDLIB:
            return (CATEGORY_STDLIB, self.name)
        if self.category == CATEGORY_NIMBLE:
            return (CATEGORY_NIMBLE, self.package or "", self.path)
        return (CATEGORY_PROJECT, self.path)

    @property
    def display(self) -> str:
        """``package/path`` for nimble modules, the path for everything else."""
        if self.category == CATEGORY_NIMBLE and self.package and not self.path.startswith(self.package + "/") \
                and self.path != self.package:
            return f"{self.package}/{self.path}"
        return self.path


def _strip_nim(path: str) -> str:
    return path[:-4] if path.endswith(".nim") else path


def _package_of(directory: str) -> str:
    match = _VERSION_RE.match(directory)
    return match.group("name") if match else directory


def simplify(raw: str, *, prefix: Optional[str] = None, unique: bool = False) -> ModulePath:
    """Classify a decoded module path.

    ``prefix`` is the ``mangleModuleName`` prefix of an initialisation
    procedure (``@m``, ``@p`` or ``@n``); ``unique`` says the path comes
    from a unique module name (relative to the library directory for library
    modules).  The rules follow where the compiler takes paths from: a
    ``lib`` directory next to a ``nim-<version>`` directory or a known
    library directory at the start is the standard library, a
    ``pkgs``/``pkgs2`` directory or the ``@n``/``pkg/`` forms are nimble
    packages, anything else belongs to the project.
    """
    path = _strip_nim(raw.replace("\\", "/"))
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts:
        raise ParseError("empty module path")
    outside = parts[0] == ".."
    nim_version = None
    for part in parts:
        match = _NIM_DIR.match(part)
        if match:
            nim_version = match.group("version")

    def made(category: str, inner: Sequence[str], package: Optional[str] = None) -> ModulePath:
        inner = [p for p in inner if p != ".."] or [parts[-1]]
        return ModulePath(raw, category, "/".join(inner), inner[-1], package, nim_version, outside)

    if prefix == "@n" and len(parts) >= 2:
        return made(CATEGORY_NIMBLE, parts[1:], _package_of(parts[0]))
    if unique and parts[0] == "pkg" and len(parts) >= 2:
        return made(CATEGORY_NIMBLE, parts[1:], parts[1])
    for index, part in enumerate(parts[:-2]):
        if part in ("pkgs", "pkgs2"):
            return made(CATEGORY_NIMBLE, parts[index + 2:], _package_of(parts[index + 1]))
    for index, part in enumerate(parts[:-1]):
        if part == "lib" and index > 0 and (_NIM_DIR.match(parts[index - 1]) or parts[index - 1].lower() == "nim"
                                            or "/".join(parts[index + 1:]) in STDLIB_MODULES):
            return made(CATEGORY_STDLIB, parts[index + 1:])
    joined = "/".join(parts)
    if unique or prefix == "@p":
        if joined in STDLIB_MODULES or parts[0] in STDLIB_DIRS:
            return made(CATEGORY_STDLIB, parts)
        if prefix == "@p" and len(parts) == 1 and parts[0] in STDLIB_BY_NAME:
            # relative to one of the library's own search paths (lib/pure, lib/std, ...)
            return made(CATEGORY_STDLIB, STDLIB_BY_NAME[parts[0]].split("/"))
    return made(CATEGORY_PROJECT, parts)
