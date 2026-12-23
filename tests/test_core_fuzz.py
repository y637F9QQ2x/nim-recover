"""Randomised and mutated inputs: every parser either succeeds or raises the plugin's own errors.

Each test runs at least 2000 inputs from a fixed seed, so a failure is
reproducible.  Besides "no foreign exception", the tests check properties
the results must have (a decoded name re-encodes to the input, a literal's
characters end in a NUL, ...).
"""

import functools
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
from nim_recover.core.report import _STATE_FIELDS, METADATA_FORMAT, METADATA_VERSION, merge_state, read_state
from nim_recover.core.rtti import (find_type_chains, find_type_infos, parse_type_chain, parse_type_name,
                                   type_info_layout)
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
    for index in range(ITERATIONS):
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


# --------------------------------------------------------------------------- mutated fixture regions


@functools.lru_cache(maxsize=None)
def _landmarks(name):
    """Offsets worth cutting or overwriting in each region of a fixture: ``{region index: {kind: [offsets]}}``.

    ``nul``: the terminating NUL of a literal; ``header``: a literal's header words; ``ref``: the length word of
    a NimStringV2 constant; ``info``: the start of a TNimTypeV2 record; ``name``: a type name string.
    """
    image = nf.image(name)
    marks = {index: {"nul": [], "header": [], "ref": [], "info": [], "name": []} for index in range(len(image.regions))}

    def mark(kind, address):
        region = image.region_at(address)
        if region is not None:
            marks[image.regions.index(region)][kind].append(address - region.start)

    scan = scan_strings(image)
    for item in scan.strings:
        mark("nul", item.data_address + item.length)
        mark("header", item.address)
        if item.kind == "v1":
            mark("header", item.address + image.ptrsize)
    for ref in scan.refs:
        mark("ref", ref.address)
    for info in find_type_infos(image):
        mark("info", info.address)
        mark("name", info.name.address)
    for chain in find_type_chains(image):
        mark("name", chain.address)
    return marks


def _mutated_fixture(rng, name):
    """A fixture image with bit flips, regions cut at random or telling offsets, and inflated length words."""
    image = nf.image(name)
    p = image.ptrsize
    order = "big" if image.big_endian else "little"
    marks = _landmarks(name)
    layout = type_info_layout(p)
    regions = []
    for index, region in enumerate(image.regions):
        data = bytearray(region.data)
        spots = marks[index]
        for _ in range(rng.randint(0, 3)):                       # inflated header, length and size words
            kind = rng.choice(["header", "ref", "info"])
            if not spots[kind]:
                continue
            at = rng.choice(spots[kind])
            if kind == "info":
                at += rng.choice([layout["size"], layout["name"], layout["display"], layout["align"]])
            room = len(data) - at - p - 1
            length = rng.choice([room, room + 1, len(data), 1 << 20, (1 << 24) - 1, 1 << 26, (1 << 26) + 1,
                                 strlit_flag(p) - 1, rng.randrange(1 << (8 * p - 2))])
            word = max(0, length) | (strlit_flag(p) if kind != "info" or rng.random() < 0.5 else 0)
            data[at:at + p] = (word & ((1 << 8 * p) - 1)).to_bytes(p, order)[:max(0, len(data) - at)]
            del data[len(region.data):]
        for _ in range(rng.randint(0, 12)):                      # bit flips
            if data:
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        if rng.random() < 0.5:                                   # truncation
            cuts = [rng.randrange(len(data) + 1)]
            cuts += [at + delta for at in spots["nul"] for delta in (0, 1)]                 # at or just past a NUL
            cuts += [at + layout["name"] + rng.randrange(p) for at in spots["info"]]      # inside the name field
            cuts += [at + rng.randrange(1, 8) for at in spots["name"]]                     # inside a type name
            data = data[:min(len(data), max(0, rng.choice(cuts)))]
        regions.append(Region(region.start, bytes(data), region.name, region.writable))
    return MemoryImage(regions, ptrsize=p, big_endian=image.big_endian, code=image.code_ranges)


def _fixture_mutations(seed):
    rng = random.Random(seed)
    names = nf.names()
    for index in range(ITERATIONS):
        yield _mutated_fixture(rng, names[index % len(names)])


def test_string_scan_on_mutated_fixtures():
    found = 0
    for image in _fixture_mutations(14):
        try:
            scan = scan_strings(image, kind=None)
        except (ParseError, LimitError):
            continue
        _check_scan(image, scan)
        for ref in scan.refs:
            assert image.word(ref.address) == ref.length and image.word(ref.address + image.ptrsize) == ref.payload
        found += len(scan.strings)
    assert found > ITERATIONS                                    # most mutations keep most literals


def test_type_information_scans_on_mutated_fixtures():
    found = 0
    for image in _fixture_mutations(15):
        try:
            infos = find_type_infos(image)
            chains = find_type_chains(image)
        except (ParseError, LimitError):
            continue
        for info in infos:
            assert 0 < info.size <= 1 << 28 and info.align in (1, 2, 4, 8, 16, 32, 64, 128) and info.depth <= 64
            assert image.read(info.address, type_info_layout(image.ptrsize)["end"]) and info.name.type
            assert image.cstring(info.name.address).decode("utf-8") == info.name.text
        for chain in chains:
            assert chain.text.startswith("|") and chain.text.endswith("|") and chain.chain
            assert image.cstring(chain.address).decode("utf-8") == chain.text
        found += len(infos) + len(chains)
    assert found > 0


def test_source_path_scan_on_mutated_fixtures():
    found = 0
    for image in _fixture_mutations(16):
        try:
            paths = find_source_paths(image)
        except (ParseError, LimitError):
            continue
        assert len({p.path for p in paths}) == len(paths)
        for path in paths:
            raw = path.path.encode("utf-8")
            assert path.path.endswith(".nim") and len(path.path) >= 5
            assert image.read(path.address, len(raw)) == raw
        found += len(paths)
    assert found > ITERATIONS


# --------------------------------------------------------------------------- stored view state


def _random_json_like(rng, depth=0):
    kind = rng.randrange(12 if depth < 3 else 9)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        return rng.choice([0, 1, -1, 7, 2 ** 63, -(2 ** 63), 10 ** 400, rng.randrange(-1000, 1000)])
    if kind == 3:
        return rng.choice([0.0, -0.0, 2.5, -3.75, float("nan"), float("inf"), float("-inf"), 1e308, rng.random()])
    if kind in (4, 5):
        return rng.choice(["", "x", METADATA_FORMAT, "nim-recover-state ", "1", "symbols", "\0", "é字", "a" * 300])
    if kind == 6:
        return rng.choice([b"", b"\xff", bytearray(b"x")])
    if kind == 7:
        return (rng.random(), "t")
    if kind == 8:
        return rng.choice([METADATA_VERSION, 0, 99, "1", True, None])
    if kind in (9, 10):
        return [_random_json_like(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    keys = [rng.choice([*FIELD_TYPES, "format", "version", "extra", 1, 2.5, None, True, ("t",)])
            for _ in range(rng.randint(0, 6))]
    return {key: _random_json_like(rng, depth + 1) for key in keys}


FIELD_TYPES = {name: kind for name, kind, _default in _STATE_FIELDS}


def _random_state(rng):
    """A summary with random fields, a summary with a random layout marker, or any JSON-like value."""
    choice = rng.randrange(4)
    if choice == 0:
        return _random_json_like(rng)
    value = {"format": METADATA_FORMAT, "version": METADATA_VERSION} if choice < 3 else {}
    if choice == 2:
        value["version"] = _random_json_like(rng)
    for name in FIELD_TYPES:
        if rng.random() < 0.8:
            value[name] = _random_json_like(rng)
    for _ in range(rng.randint(0, 3)):
        value[rng.choice([1, None, 2.5, True, "extra", ("t",)])] = _random_json_like(rng)
    return value


def test_read_state_on_random_values():
    """Whatever the view's metadata holds, read_state gives None or a summary with exactly the known field types."""
    rng = random.Random(17)
    read = 0
    for _ in range(ITERATIONS):
        value = _random_state(rng)
        state = read_state(value)
        if state is None:
            continue
        read += 1
        assert set(state) == {"format", "version", *FIELD_TYPES}
        assert state["format"] == METADATA_FORMAT and type(state["version"]) is int
        assert state["version"] >= METADATA_VERSION
        for name, kind in FIELD_TYPES.items():
            field = state[name]
            assert type(field) is kind, (name, field)
            if kind is float:
                assert field - field == 0                        # finite
            elif kind is int:
                assert field >= 0
            elif kind is list:
                assert all(type(item) is str for item in field) and field == sorted(set(field))
        assert read_state(state) == state                        # a summary it gave reads back unchanged
        merge_state(state, state)
    assert read > ITERATIONS // 4


def test_read_state_on_random_truncation_flags():
    """The optional *_truncated flags: a stored one always reads as a bool, a missing one stays missing."""
    from nim_recover.core.report import _FLAG_FIELDS

    rng = random.Random(23)
    read = 0
    for _ in range(ITERATIONS):
        value = _random_state(rng)
        if not isinstance(value, dict):
            continue
        for name in _FLAG_FIELDS:
            if rng.random() < 0.6:
                value[name] = rng.choice([True, False, _random_json_like(rng)])
        state = read_state(value)
        if state is None:
            continue
        read += 1
        for name in _FLAG_FIELDS:
            if name in value:
                assert type(state[name]) is bool and state[name] is (value[name] is True), (name, value[name])
            else:
                assert name not in state
        assert read_state(state) == state
        other = read_state(_random_state(rng)) if rng.random() < 0.5 else None
        merged = merge_state(other, state)
        assert all(type(merged[name]) is bool for name in _FLAG_FIELDS if name in merged)
        merged = merge_state(state, dict(state, decoded=[]))
        for name in _FLAG_FIELDS:
            assert (name in merged) == (name in state)
    assert read > ITERATIONS // 4


@pytest.mark.parametrize("limit", [0, 1])
def test_limits_raise_only_limit_errors(limit):
    with pytest.raises(LimitError):
        scan_strings(MemoryImage(), max_strings=-1 - limit)
