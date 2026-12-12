"""The Nim compiler's identifier mangling (``mangle`` in ``ccgutils.nim``/``mangleutils.nim``) and its inverse.

The compiler turns a Nim identifier into a C identifier like this:

* letters, digits and ``_`` are kept, except that a ``_`` followed by a digit
  is dropped (``foo_9`` style names are reserved for scope disambiguation);
* each operator character becomes a word (``$`` -> ``dollar``, ``=`` ->
  ``eq``, ``.`` -> ``dot``, ...) and every other byte becomes ``X`` plus two
  upper-case hex digits (``[`` -> ``X5B``, the UTF-8 bytes of ``é`` ->
  ``XC3XA9``);
* when any word or hex escape was used, a ``_`` is appended;
* a leading digit is prefixed with ``X``.

The inverse is ambiguous in general (``dataeq_`` could be ``data=`` or
``d@a=``), so :func:`unmangle` picks the reading a Nim programmer would have
written: an operator made of operator characters only (``dotdotlt_`` ->
``..<``), otherwise one identifier with operator characters only before and
after it (``eqdestroy_`` -> ``=destroy``, ``breedeq_`` -> ``breed=``,
``colonanonymous_`` -> ``:anonymous``), using as few words as possible.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Tuple

from .errors import ParseError

__all__ = ["SPECIAL_WORDS", "Unmangled", "is_mangled_identifier", "mangle", "unmangle"]

#: Operator character -> the word the compiler writes for it (in the compiler's order).
SPECIAL_WORDS: Tuple[Tuple[str, str], ...] = (
    ("$", "dollar"), ("%", "percent"), ("&", "amp"), ("^", "roof"), ("!", "emark"), ("?", "qmark"),
    ("*", "star"), ("+", "plus"), ("-", "minus"), ("/", "slash"), ("\\", "backslash"), ("=", "eq"),
    ("<", "lt"), (">", "gt"), ("~", "tilde"), (":", "colon"), (".", "dot"), ("@", "at"), ("|", "bar"),
)
_WORD_OF: Mapping[str, str] = MappingProxyType(dict(SPECIAL_WORDS))
_CHAR_OF: Mapping[str, str] = MappingProxyType({word: char for char, word in SPECIAL_WORDS})
#: Words by first letter, longest first (``backslash`` before ``bar``).
_BY_INITIAL: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    initial: tuple(sorted((w for w in _CHAR_OF if w[0] == initial), key=len, reverse=True))
    for initial in {w[0] for w in _CHAR_OF}
})
_HEX = "0123456789ABCDEF"
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
#: Escaped ASCII bytes that occur in operators (``[]``, ``{}=``, ``()``) rather than in identifiers.
_OPERATOR_ESCAPES = frozenset(b"[](){}`")
#: Longest mangled identifier :func:`unmangle` decodes.
MAX_MANGLED = 4096

_INF = 1 << 30


def mangle(name: str) -> str:
    """The C identifier the Nim compiler generates for the Nim identifier ``name``.

    ``name`` is taken as UTF-8 (each byte outside ``[A-Za-z0-9_]`` and the
    operator characters becomes a hex escape, as in the compiler).
    """
    raw = name.encode("utf-8")
    if not raw:
        return ""
    out: List[str] = []
    start = 0
    if 0x30 <= raw[0] <= 0x39:
        out.append("X" + chr(raw[0]))
        start = 1
    requires_underscore = False
    for i in range(start, len(raw)):
        c = chr(raw[i])
        if c in _IDENT_CHARS and c != "_":
            out.append(c)
        elif c == "_":
            if not (0 < i < len(raw) - 1 and 0x30 <= raw[i + 1] <= 0x39):
                out.append(c)
        elif c in _WORD_OF:
            out.append(_WORD_OF[c])
            requires_underscore = True
        else:
            out.append(f"X{raw[i]:02X}")
            requires_underscore = True
    if requires_underscore:
        out.append("_")
    return "".join(out)


def is_mangled_identifier(text: str) -> bool:
    """True if ``text`` only has the characters :func:`mangle` produces."""
    return bool(text) and all(c in _IDENT_CHARS for c in text)


@dataclass(frozen=True)
class Unmangled:
    """The decoded identifier; ``operator`` when it consists of operator characters only.

    ``exact`` is False when ``text`` was not a well-formed mangled
    identifier and ``name`` is the input unchanged.
    """

    name: str
    operator: bool = False
    exact: bool = True


#: A token of a mangled identifier: (end position, decoded bytes, class, is a word).  Class "S" is an
#: operator character (a word or an escaped bracket), "M" an escaped identifier byte (UTF-8, space, ...)
#: and "L" a literal letter, digit or underscore.
_Token = Tuple[int, bytes, str, bool]


def _escape_at(body: str, i: int) -> Optional[int]:
    """The byte written as ``X<hex><hex>`` at ``i``, or ``None``."""
    if body[i] == "X" and i + 2 < len(body) and body[i + 1] in _HEX and body[i + 2] in _HEX:
        return int(body[i + 1:i + 3], 16)
    return None


def utf8_escape_run(body: str, i: int) -> Optional[Tuple[int, bytes]]:
    """``(end, bytes)`` of one complete UTF-8 character written as hex escapes at ``i``, or ``None``.

    A lone or truncated non-ASCII escape is never valid UTF-8, so such
    letters are read as letters (an identifier may contain ``XE9`` itself).
    """
    lead = _escape_at(body, i)
    if lead is None or lead < 0xC2 or lead > 0xF4:
        return None
    width = 2 if lead < 0xE0 else (3 if lead < 0xF0 else 4)
    raw = bytearray([lead])
    pos = i + 3
    for _ in range(width - 1):
        nxt = _escape_at(body, pos) if pos < len(body) else None
        if nxt is None or not 0x80 <= nxt <= 0xBF:
            return None
        raw.append(nxt)
        pos += 3
    try:
        bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return None
    return pos, bytes(raw)


def _tokens_at(body: str, i: int) -> List[_Token]:
    found: List[_Token] = []
    for word in _BY_INITIAL.get(body[i], ()):
        if body.startswith(word, i):
            found.append((i + len(word), _CHAR_OF[word].encode(), "S", True))
    value = _escape_at(body, i)
    if value is not None:
        if value >= 0x80:
            run = utf8_escape_run(body, i)
            if run is not None:
                found.append((run[0], run[1], "M", False))
        elif 0x20 <= value < 0x7F and chr(value) not in _IDENT_CHARS and chr(value) not in _WORD_OF:
            # mangle escapes only what it neither keeps (letters, digits, "_") nor writes as a word
            found.append((i + 3, bytes([value]), "S" if value in _OPERATOR_ESCAPES else "M", False))
    found.append((i + 1, body[i].encode(), "L", False))
    return found


def _decode_operator(body: str) -> Optional[bytes]:
    """``body`` read as operator characters only (words and escaped brackets), or ``None``."""
    best: List[Optional[bytes]] = [None] * (len(body) + 1)
    best[0] = b""
    for i in range(len(body)):
        prefix = best[i]
        if prefix is None:
            continue
        for end, value, cls, _word in _tokens_at(body, i):
            if cls == "S" and best[end] is None:
                best[end] = prefix + value
    return best[len(body)]


#: Operator characters that commonly lead an identifier (``=destroy``, ``=copy``, ``:anonymous``,
#: ``:env``) or end it (setters such as ``name=``); other mixes are rare and cost more.
_PREFIX_CHARS = frozenset(b"=:")
_SUFFIX_CHARS = frozenset(b"=")
_COMMON_COST = 1
_RARE_COST = 3


def _decode_identifier(body: str) -> Optional[bytes]:
    """``body`` read as ``<operators><identifier><operators>`` at the lowest cost.

    The states are 0 (before the identifier), 1 (inside it) and 2 (after
    it).  Each word costs 1 when it is a common prefix (``=``, ``:``) or
    suffix (``=``) and 3 otherwise; of equally cheap readings the one with
    the most hex escapes wins (an escape is never the letter ``X``).  The
    reading must contain at least one word or escape, since the compiler only
    appends the ``_`` then.
    """
    n = len(body)
    # best[(position, state, escaped)] = ((cost, -escapes), decoded bytes)
    best: Dict[Tuple[int, int, bool], Tuple[Tuple[int, int], bytes]] = {(0, 0, False): ((0, 0), b"")}
    for i in range(n):
        for state in (0, 1, 2):
            for escaped in (False, True):
                entry = best.get((i, state, escaped))
                if entry is None:
                    continue
                (cost, neg_escapes), decoded = entry
                for end, value, cls, is_word in _tokens_at(body, i):
                    step = 0
                    if cls == "S":
                        new_state = 0 if state == 0 else 2
                        common = _PREFIX_CHARS if new_state == 0 else _SUFFIX_CHARS
                        if is_word:
                            step = _COMMON_COST if value[0] in common else _RARE_COST
                        key = (end, new_state, True)
                    elif state == 2:
                        continue  # identifier characters after the trailing operator part
                    else:
                        key = (end, 1, escaped or cls == "M")
                    candidate = ((cost + step, neg_escapes - (not is_word and cls != "L")), decoded + value)
                    old = best.get(key)
                    if old is None or candidate[0] < old[0]:
                        best[key] = candidate
    finals = [best[(n, state, True)] for state in (1, 2) if (n, state, True) in best]
    if not finals:
        return None
    return min(finals, key=lambda entry: entry[0])[1]


def _text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return "".join(chr(b) if b < 0x80 else f"\\x{b:02x}" for b in raw)


def unmangle(text: str) -> Unmangled:
    """The Nim identifier that :func:`mangle` turned into ``text``.

    Names without the trailing ``_`` are returned unchanged.  Raises
    :class:`ParseError` for text that is not a C identifier or is longer
    than :data:`MAX_MANGLED`.  A name ending in ``_`` that cannot be read
    is returned unchanged with ``exact`` False.
    """
    if len(text) > MAX_MANGLED:
        raise ParseError("mangled identifier is too long")
    if not is_mangled_identifier(text):
        raise ParseError(f"not a mangled identifier: {text[:40]!r}")
    if len(text) < 2 or not text.endswith("_"):
        return Unmangled(text)
    body = text[:-1]
    operator = _decode_operator(body)
    if operator is not None:
        return Unmangled(_text(operator), operator=True)
    identifier = _decode_identifier(body)
    if identifier is None:
        return Unmangled(text, exact=False)
    return Unmangled(_text(identifier))
