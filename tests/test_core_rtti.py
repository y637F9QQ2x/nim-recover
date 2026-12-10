"""Run-time type names: Nim 1.6 type chains and Nim 2 nimTypeNames records (rtti.py)."""

import pytest

from nim_recover.core.errors import AnalysisCancelled, ParseError
from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.rtti import (KIND_CHAIN, KIND_NAME, MAX_CHAIN, RttiName, TypeRef, chains_by_type,
                                   find_type_chains, find_type_infos, parse_type_chain, parse_type_name,
                                   type_info_layout)


def test_parse_type_name():
    t = parse_type_name("unknown.main.Dog:ObjectType")
    assert (t.package, t.module, t.name, t.short, t.qualified, t.is_object_type) == (
        "unknown", "main", "Dog:ObjectType", "Dog", "main.Dog", True)
    t = parse_type_name("RootObj")
    assert (t.module, t.qualified, t.is_object_type, t.hashed) == ("", "RootObj", False, False)
    t = parse_type_name("unknown.main.Env_main.nim_makeCounter")
    assert t.module == "main" and t.name == "Env_main.nim_makeCounter"
    t = parse_type_name("my-pkg.mod.T")
    assert t.package == "my-pkg"
    t = parse_type_name("zN9aj4N7MKAZ9ahJemRf7HsA")
    assert t.hashed and t.qualified == "zN9aj4N7MKAZ9ahJemRf7HsA"
    assert parse_type_name("Kanji字").name == "Kanji字"


@pytest.mark.parametrize("bad", ["", "a b", "1abc", "x" * 5000, "has|bar", "\x01"])
def test_parse_type_name_rejects(bad):
    with pytest.raises(ParseError):
        parse_type_name(bad)


def test_parse_type_chain():
    chain = parse_type_chain("|unknown.main.Dog:ObjectType|unknown.main.Animal:ObjectType|RootObj|")
    assert [t.qualified for t in chain] == ["main.Dog", "main.Animal", "RootObj"]
    for bad in ("RootObj", "|", "||", "|A||B|", "|A", "A|", "|bad type|", "|" + "A|" * (MAX_CHAIN + 1)):
        with pytest.raises(ParseError):
            parse_type_chain(bad)


def _blob(*strings):
    out = bytearray()
    addresses = []
    for text in strings:
        addresses.append(len(out))
        out += text + b"\0"
    return bytes(out), addresses


def test_find_type_chains():
    blob, offsets = _blob(b"|RangeDefect|Defect|Exception|RootObj|", b"not a chain", b"|A|",
                          b"|unknown.Shapes.Square:ObjectType|unknown.Shapes.Shape:ObjectType|RootObj|",
                          b"|bad name|x|y|", b"\xff\xfe|Bad|Utf|", b"|unknown.main.Plain:ObjectType|",
                          b"|x|y|", b"|RootObj|", b"|unknown.main.Base|", b"AB|C|RootObj|",
                          b"|jS5zA7JpL9aN9bQq9cR8kXwA|RootObj|", b"|A|zN9aj4N7MKAZ9ahJemRf7HsA|")
    image = MemoryImage([Region(0x5000, blob)])
    found = find_type_chains(image)
    assert [n.text for n in found] == ["|RangeDefect|Defect|Exception|RootObj|",
                                      "|unknown.Shapes.Square:ObjectType|unknown.Shapes.Shape:ObjectType|RootObj|",
                                      "|unknown.main.Plain:ObjectType|", "|unknown.main.Base|",
                                      "|jS5zA7JpL9aN9bQq9cR8kXwA|RootObj|", "|A|zN9aj4N7MKAZ9ahJemRf7HsA|"]
    assert found[0].address == 0x5000 and found[0].kind == KIND_CHAIN and found[0].type.qualified == "RangeDefect"
    assert found[1].address == 0x5000 + offsets[3] and found[1].type.qualified == "Shapes.Square"
    assert found[4].type.qualified == "jS5zA7JpL9aN9bQq9cR8kXwA" and found[5].chain[-1].hashed
    assert chains_by_type(found)["Shapes.Square"] is found[1]


def test_find_type_chains_cancel():
    blob = b"|A|B|\0" * 70000
    with pytest.raises(AnalysisCancelled):
        find_type_chains(MemoryImage([Region(0, blob)]), cancelled=lambda: True)


def _word(value, p, big=False):
    return value.to_bytes(p, "big" if big else "little")


def _type_info(p, *, size=64, align=8, depth=2, display=0, name=0, destructor=0, trace=0, flags=0, big=False):
    order = "big" if big else "little"
    raw = bytearray(8 * p)
    layout = type_info_layout(p)
    raw[0:p] = _word(destructor, p, big)
    raw[layout["size"]:layout["size"] + p] = _word(size, p, big)
    raw[layout["align"]:layout["align"] + 2] = align.to_bytes(2, order)
    raw[layout["depth"]:layout["depth"] + 2] = depth.to_bytes(2, order)
    raw[layout["display"]:layout["display"] + p] = _word(display, p, big)
    raw[layout["name"]:layout["name"] + p] = _word(name, p, big)
    raw[layout["traceImpl"]:layout["traceImpl"] + p] = _word(trace, p, big)
    raw[layout["flags"]:layout["flags"] + p] = _word(flags, p, big)
    return bytes(raw)


@pytest.mark.parametrize("p, big", [(8, False), (4, False), (8, True)])
def test_find_type_infos(p, big):
    names, offsets = _blob(b"unknown.main.Dog:ObjectType", b"ValueError", b"bad name with spaces")
    names_at = 0x20000
    display_at = 0x21000
    code = (0x1000, 0x2000)
    records = (_type_info(p, name=names_at + offsets[0], display=display_at, destructor=0x1100, big=big) +
               _type_info(p, name=names_at + offsets[1], depth=3, size=72, big=big) +
               _type_info(p, name=names_at + offsets[2], big=big) +                       # name does not parse
               _type_info(p, name=names_at + offsets[0], size=0, big=big) +                # size 0
               _type_info(p, name=names_at + offsets[0], align=3, big=big) +               # odd alignment
               _type_info(p, name=names_at + offsets[0], display=0x999999, big=big) +      # display not mapped
               _type_info(p, name=names_at + offsets[0], destructor=0x5000, big=big) +     # destructor not code
               _type_info(p, name=names_at + offsets[0], flags=1 << 20, big=big))          # flags too big
    image = MemoryImage([Region(0x30000, records), Region(names_at, names), Region(display_at, b"\0" * 16)],
                        ptrsize=p, big_endian=big, code=[code])
    infos = find_type_infos(image)
    assert [(i.address, i.name.type.qualified, i.size, i.depth) for i in infos] == [
        (0x30000, "main.Dog", 64, 2), (0x30000 + 8 * p, "ValueError", 72, 3)]
    first = infos[0]
    assert first.name.kind == KIND_NAME and first.name.type_info == 0x30000 and first.destructor == 0x1100
    assert first.display == display_at and first.align == 8 and first.trace == 0
    assert len(find_type_infos(image, max_infos=1)) == 1


def test_find_type_infos_without_code_ranges_accepts_any_pointer():
    names, offsets = _blob(b"RootObj")
    image = MemoryImage([Region(0x100, _type_info(8, name=0x900, destructor=0x1234)), Region(0x900, names)])
    assert len(find_type_infos(image)) == 1


def test_find_type_infos_edge_cases_and_cancel():
    names, _ = _blob(b"RootObj")
    # the name pointer sits too close to the start of the region for a whole record
    image = MemoryImage([Region(0x100, _word(0x900, 8) + b"\0" * 8), Region(0x900, names)])
    assert find_type_infos(image) == []
    records = _word(0x900, 8) * 300000
    with pytest.raises(AnalysisCancelled):
        find_type_infos(MemoryImage([Region(0x100000, records), Region(0x900, names)]), cancelled=lambda: True)


def test_records_are_frozen():
    name = RttiName(1, "A", (TypeRef("A"),), KIND_NAME)
    with pytest.raises(Exception):
        name.address = 2  # type: ignore[misc]
