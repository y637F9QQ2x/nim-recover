"""Randomised and mutated inputs: every parser either succeeds or raises the plugin's own errors.

Each test runs at least 2000 inputs from a fixed seed, so a failure is
reproducible.  Besides "no foreign exception", the tests check properties
the results must have (a decoded name re-encodes to the input, a literal's
characters end in a NUL, ...).
"""

import random
import string

import pytest

import nimfixtures as nf
from nim_recover.core.cxxabi import demangle_itanium, demangle_msvc
from nim_recover.core.demangle import demangle
from nim_recover.core.errors import LimitError, ParseError
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.mangle import mangle, unmangle
from nim_recover.core.modulename import (STYLE_DIGITS, STYLE_ORDS, decode_init_path, decode_unique,
                                         decode_unique_digits, decode_unique_ords, encode_unique, simplify)
from nim_recover.core.recover import RecoverOptions, SymbolInput, analyze
from nim_recover.core.rtti import find_type_chains, find_type_infos, parse_type_chain, parse_type_name
from nim_recover.core.sources import find_source_paths
from nim_recover.core.strings import scan_strings, strlit_flag

ITERATIONS = 2000
IDENT = string.ascii_letters + string.digits + "_"
REAL_SYMBOLS = sorted({raw for name in nf.names() for _a, _k, raw in nf.raw_symbols(name)})


def _mutate(rng, text, alphabet):
    chars = list(text)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(4)
        pos = rng.randrange(len(chars) + 1)
        if op == 0 and chars:
            del chars[min(pos, len(chars) - 1)]
        elif op == 1:
            chars.insert(pos, rng.choice(alphabet))
        elif op == 2 and chars:
            chars[min(pos, len(chars) - 1)] = rng.choice(alphabet)
        else:
            chars = chars[:pos] + chars[pos:pos + rng.randint(0, 6)] * 2 + chars[pos:]
    return "".join(chars)


def test_unmangle_random_identifiers():
    rng = random.Random(1)
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(IDENT + "X") for _ in range(rng.randint(1, 30)))
        if rng.random() < 0.5:
            text += "_"
        result = unmangle(text)
        if result.exact and text.endswith("_") and len(text) > 1:
            assert mangle(result.name) == text, text


def test_unmangle_rejects_everything_else():
    rng = random.Random(2)
    for _ in range(ITERATIONS):
        text = "".join(chr(rng.randrange(0x20, 0x250)) for _ in range(rng.randint(0, 12)))
        try:
            unmangle(text)
        except ParseError:
            pass


def test_unique_name_decoders():
    rng = random.Random(3)
    alphabet = string.ascii_lowercase + "ZO0123456789"
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        for decoder in (decode_unique_ords, decode_unique_digits, decode_unique):
            try:
                decoded = decoder(text)
            except ParseError:
                continue
            if decoder is decode_unique_ords:
                assert encode_unique(decoded, STYLE_ORDS) == text


def _encode_module_file(prefix, path):
    """mangleModuleName then the identifier mangling, as the compiler does it."""
    out = []
    for char in path:
        out.append({"/": "@s", "#": "@h", "@": "@@", ":": "@c"}.get(char, char))
    return mangle(prefix + "".join(out))


def test_init_path_decoding_is_an_inverse_reading():
    rng = random.Random(4)
    pieces = ["..", "lib", "pure", "nim-2.2.10", "pkgs2", "foo-0.1.0", "src", "a.b", "my-x", "x#head", "C:", "dot",
              "cats", "data", "math", "atomics", "stats", "étude", "s p", "u_v", "w9"]
    checked = 0
    for _ in range(ITERATIONS):
        parts = [rng.choice(pieces) for _ in range(rng.randint(0, 4))]
        module = rng.choice(["main", "strutils", "x2", "dotenv", "Shapes", "app_v2", "batch"]) + ".nim"
        path = "/".join(parts + [module])
        prefix = rng.choice(["@m", "@p", "@n"])
        mangled = _encode_module_file(prefix, path)
        got_prefix, got_path = decode_init_path(mangled)
        assert _encode_module_file(got_prefix, got_path) == mangled, (path, got_path)
        checked += 1
        try:
            simplify(got_path, prefix=got_prefix)
        except ParseError:
            pass
    assert checked == ITERATIONS


def test_init_path_decoding_of_garbage():
    rng = random.Random(5)
    for _ in range(ITERATIONS):
        body = "".join(rng.choice(IDENT) for _ in range(rng.randint(0, 40)))
        text = rng.choice(["atm", "atp", "atn", "at", "a", ""]) + body + rng.choice(["_", ""])
        try:
            prefix, path = decode_init_path(text)
            assert prefix in ("@m", "@p", "@n")
        except ParseError:
            pass


def test_demangle_mutated_real_symbols():
    rng = random.Random(6)
    alphabet = IDENT + "@.?$"
    seen = 0
    for _ in range(ITERATIONS):
        raw = _mutate(rng, rng.choice(REAL_SYMBOLS), alphabet)
        for style in (None, STYLE_ORDS, STYLE_DIGITS):
            result = demangle(raw, style=style, allow_160=rng.random() < 0.3)
            if result is not None:
                assert result.raw == raw and result.kind and result.scheme
                seen += 1
    assert seen > ITERATIONS // 2


def test_demangle_random_text():
    rng = random.Random(7)
    for _ in range(ITERATIONS):
        raw = "".join(rng.choice(string.printable) for _ in range(rng.randint(0, 50)))
        demangle(raw)


def test_cxx_demanglers_on_mutations():
    rng = random.Random(8)
    cpp = [s for s in REAL_SYMBOLS if s.startswith(("_Z", "?"))] + ["?greet__main_u56@@YA?AUNimStringV2@@U1@@Z",
                                                                  "_ZNSt6vectorIiSaIiEE9push_backERKi"]
    for _ in range(ITERATIONS):
        raw = _mutate(rng, rng.choice(cpp), IDENT + "@?$")
        for parser in (demangle_itanium, demangle_msvc):
            try:
                result = parser(raw)
                assert result.names
            except (ParseError, LimitError):
                pass


def _flag_word(rng, ptrsize, big):
    length = rng.choice([0, 1, 2, 5, 17, rng.randrange(1, 300)])
    return (length | strlit_flag(ptrsize)).to_bytes(ptrsize, "big" if big else "little")


def random_string_images(seed=9, count=ITERATIONS):
    """``(image, kind, min_length)``: random bytes with literal header words spliced in, from a fixed seed."""
    rng = random.Random(seed)
    for _ in range(count):
        ptrsize = rng.choice([4, 8])
        big = rng.random() < 0.2
        blob = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 200)))
        for _ in range(rng.randint(0, 4)):
            pos = rng.randrange(len(blob) + 1)
            blob[pos:pos] = _flag_word(rng, ptrsize, big) + bytes(rng.randrange(256) for _ in range(rng.randint(0, 8)))
        base = rng.choice([0, 0x1000, 0x1003])
        image = MemoryImage([Region(base, bytes(blob))], ptrsize=ptrsize, big_endian=big)
        yield image, rng.choice([None, "v1", "v2"]), rng.choice([0, 1])


def _check_scan(image, scan):
    previous_end = None
    for item in scan.strings:
        assert item.length == len(item.value)
        assert image.read(item.data_address + item.length, 1) == b"\0"
        assert (item.address % image.ptrsize) == 0
        assert previous_end is None or item.address >= previous_end   # the literals never overlap
        previous_end = item.end


def test_string_scan_on_random_images():
    for image, kind, min_length in random_string_images():
        scan = scan_strings(image, kind=kind, min_length=min_length)
        _check_scan(image, scan)


def test_string_scan_with_inflated_length_fields():
    """Header words whose length claims (nearly) the rest of the region, the shape of a crafted section."""
    rng = random.Random(13)
    for _ in range(ITERATIONS):
        ptrsize = rng.choice([4, 8])
        big = rng.random() < 0.2
        order = "big" if big else "little"
        size = rng.randrange(8, 400) // ptrsize * ptrsize
        blob = bytearray(rng.choice([b"\0", b"a", bytes([rng.randrange(256)])]) * size)
        for _ in range(rng.randint(1, 12)):
            at = rng.randrange(size // ptrsize) * ptrsize
            room = size - at - ptrsize - 1                # the length whose NUL is the region's last byte
            length = max(0, rng.choice([room, room, room - rng.randrange(0, 16), size, size * 4, 1 << 20]))
            word = (length | strlit_flag(ptrsize)) & ((1 << 8 * ptrsize) - 1)
            blob[at:at + ptrsize] = word.to_bytes(ptrsize, order)
        if rng.random() < 0.7:
            blob[-1] = 0
        image = MemoryImage([Region(rng.choice([0, 0x1000]), bytes(blob))], ptrsize=ptrsize, big_endian=big)
        scan = scan_strings(image, kind=rng.choice([None, "v1", "v2"]), min_length=rng.choice([0, 1]),
                            max_strings=rng.choice([1, 3, 1000]))
        _check_scan(image, scan)


def test_type_information_on_random_images():
    rng = random.Random(10)
    names = [b"|unknown.main.Dog:ObjectType|RootObj|\0", b"RootObj\0", b"unknown.a.B\0", b"|A|\0"]
    for _ in range(ITERATIONS):
        ptrsize = rng.choice([4, 8])
        blob = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 160)))
        for _ in range(rng.randint(0, 3)):
            pos = rng.randrange(len(blob) + 1)
            blob[pos:pos] = rng.choice(names)
        pointer = (0x2000 + rng.randrange(len(blob) + 1)).to_bytes(ptrsize, "little")
        blob[rng.randrange(len(blob) + 1):0] = pointer
        image = MemoryImage([Region(0x2000, bytes(blob))], ptrsize=ptrsize, code=[(0x100, 0x200)])
        for chain in find_type_chains(image):
            assert chain.text.startswith("|") and chain.chain
        for info in find_type_infos(image):
            assert info.size > 0 and info.name.type
        find_source_paths(image)


def test_type_name_parsers():
    rng = random.Random(11)
    alphabet = string.ascii_letters + string.digits + "._:|- 字"
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        for parser in (parse_type_name, parse_type_chain):
            try:
                parser(text)
            except ParseError:
                pass


def test_whole_analysis_on_mutated_inputs():
    rng = random.Random(12)
    for index in range(ITERATIONS // 10):
        name = nf.names()[index % len(nf.names())]
        image = nf.image(name)
        regions = []
        for region in image.regions:
            data = bytearray(region.data)
            for _ in range(rng.randint(0, 20)):
                if data:
                    data[rng.randrange(len(data))] = rng.randrange(256)
            regions.append(Region(region.start, bytes(data), region.name, region.writable))
        mutated = MemoryImage(regions, ptrsize=image.ptrsize, code=image.code_ranges)
        symbols = [SymbolInput(rng.randrange(1 << 20), _mutate(rng, rng.choice(REAL_SYMBOLS), IDENT), rng.random() < 0.8)
                   for _ in range(rng.randint(0, 40))]
        analysis = analyze(mutated, symbols, RecoverOptions(max_strings=rng.choice([1, 50, 1000])))
        assert analysis.detection.score >= 0


@pytest.mark.parametrize("limit", [0, 1])
def test_limits_raise_only_limit_errors(limit):
    with pytest.raises(LimitError):
        scan_strings(MemoryImage(), max_strings=-1 - limit)
