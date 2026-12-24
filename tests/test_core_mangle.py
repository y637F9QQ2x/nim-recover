"""The compiler's identifier mangling and its inverse (ccgutils.nim / mangleutils.nim ``mangle``)."""

import random

import pytest

from nim_recover.core.errors import ParseError
from nim_recover.core.mangle import MAX_MANGLED, SPECIAL_WORDS, is_mangled_identifier, mangle, unmangle

# (Nim identifier, C identifier) pairs; every C name was produced by a real Nim compiler (see the fixtures)
KNOWN = [
    ("greet", "greet"),
    ("$", "dollar_"),
    ("==", "eqeq_"),
    ("[]", "X5BX5D_"),
    ("[]=", "X5BX5Deq_"),
    ("<=>", "lteqgt_"),
    ("breed=", "breedeq_"),
    (":anonymous", "colonanonymous_"),
    ("=destroy", "eqdestroy_"),
    ("=trace", "eqtrace_"),
    ("unicodeNamé", "unicodeNamXC3XA9_"),
    ("\u5b57", "XE5XADX97_"),
    ("..<", "dotdotlt_"),
    ("->", "minusgt_"),
    ("@", "at_"),
    ("%*", "percentstar_"),
    ("=copy", "eqcopy_"),
    ("=sink", "eqsink_"),
    ("=wasMoved", "eqwasMoved_"),
    ("=dup", "eqdup_"),
    (":env", "colonenv_"),
    (":state", "colonstate_"),
    ("{}", "X7BX7D_"),
    ("()", "X28X29_"),
    ("\\", "backslash_"),
    ("/", "slash_"),
    ("|", "bar_"),
    ("~", "tilde_"),
    ("!=", "emarkeq_"),
    ("?", "qmark_"),
    ("^", "roof_"),
    ("&", "amp_"),
    ("+=", "pluseq_"),
]


@pytest.mark.parametrize("nim, c", KNOWN)
def test_mangle_matches_the_compiler(nim, c):
    assert mangle(nim) == c


@pytest.mark.parametrize("nim, c", KNOWN)
def test_unmangle_inverts(nim, c):
    result = unmangle(c)
    assert result.name == nim and result.exact
    assert result.operator == (all(ch in "$%&^!?*+-/\\=<>~:.@|[](){}" for ch in nim))


def test_mangle_details():
    assert mangle("") == ""
    assert mangle("9lives") == "X9lives"          # a leading digit gets an X (no trailing underscore)
    assert mangle("foo_9") == "foo9"               # "_" before a digit is dropped
    assert mangle("foo_bar") == "foo_bar" and mangle("_x") == "_x"
    assert mangle("a b") == "aX20b_"
    assert mangle("x\x7f") == "xX7F_"


def test_setters_and_prefixes_prefer_the_common_reading():
    # equally short readings: the one with "=" as a setter suffix or "="/":" as prefix wins
    assert unmangle("atomicLoadeq_").name == "atomicLoad="
    assert unmangle("barkeq_").name == "bark="
    assert unmangle("statuseq_").name == "status="
    assert unmangle("dataeq_").name == "data="
    assert unmangle("colontmp123_").name == ":tmp123"
    assert unmangle("myX20proc_").name == "my proc"
    assert unmangle("X20_").name == " "


def test_hex_escapes_win_over_the_letter_x():
    assert unmangle("XE5XADX97_").name == "\u5b57"
    assert unmangle("cafXC3XA9eq_").name in ("café=", "caféeq")  # ambiguous: both readings are valid
    # an escape that would be a control character is read as letters
    assert unmangle("X11initeq_").name == "X11init="


def test_escapes_that_cannot_come_from_mangle_are_letters():
    # 0xFF never starts a UTF-8 character and a lone continuation byte is incomplete: both read as letters
    assert unmangle("fooXFF_").name == "fooXFF_" and not unmangle("fooXFF_").exact
    assert unmangle("fooXA9eq_").name == "fooXA9="
    assert unmangle("XE5XADeq_").name == "XE5XAD="     # a truncated three-byte character
    # mangle never escapes letters, digits, "_" or operator characters (those become words)
    assert unmangle("V20cX32Ureq_").name == "V20cX32Ur="
    assert unmangle("X24eq_").name == "X24="


def test_names_without_trailing_underscore_are_unchanged():
    for name in ("greet", "X9lives", "dollar", "_", "a", "eqeq"):
        result = unmangle(name)
        assert result.name == name and result.exact and not result.operator


def test_unreadable_names_are_returned_unchanged():
    result = unmangle("foo_")
    assert result.name == "foo_" and not result.exact


@pytest.mark.parametrize("bad", ["", "foo bar", "a-b", "x.y", "é"])
def test_rejects_non_identifiers(bad):
    with pytest.raises(ParseError):
        unmangle(bad)


def test_length_limit():
    with pytest.raises(ParseError, match="too long"):
        unmangle("a" * (MAX_MANGLED + 1))


def test_is_mangled_identifier():
    assert is_mangled_identifier("greet__main_u56")
    assert not is_mangled_identifier("") and not is_mangled_identifier("a.b")


def test_special_word_table_is_complete():
    assert len(SPECIAL_WORDS) == 19 and len({w for _c, w in SPECIAL_WORDS}) == 19


def test_round_trip_of_random_operators_and_identifiers():
    rng = random.Random(1234)
    operators = "$%&^!?*+-/\\=<>~:.@|"
    letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    for _ in range(600):
        if rng.random() < 0.4:
            name = "".join(rng.choice(operators) for _ in range(rng.randint(1, 4)))
        else:
            core = rng.choice(letters) + "".join(rng.choice(letters + "0123456789") for _ in range(rng.randint(0, 8)))
            name = rng.choice(["", "=", ":"]) + core + rng.choice(["", "", "="])
        encoded = mangle(name)
        decoded = unmangle(encoded)
        # every reading unmangle picks mangles back to the same C name
        assert mangle(decoded.name) == encoded, (name, encoded, decoded)
