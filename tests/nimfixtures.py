"""Access to the byte fixtures reduced from real Nim builds (see ``tests/data/PROVENANCE.md``).

Each ``tests/data/fixtures/<name>.json.gz`` holds the data sections (with the
loader's relocations applied), the address ranges of code and ``.bss``, the
Nim symbols and what the generated C (nimcache) says the binary contains.
Only what the Nim compiler generated is kept: ``tests/data/nim-src/sanitize.py``
zeroes the bytes and drops the symbols of the C runtime and the other linked
libraries.  The name spells the build: ``nim<version>-<mm>-<backend>-<target>[-variant]``.
"""

from __future__ import annotations

import base64
import functools
import gzip
import json
from pathlib import Path
from typing import Dict, List, Tuple

from nim_recover.core.image import MemoryImage, Region
from nim_recover.core.recover import SymbolInput

FIXTURES = Path(__file__).resolve().parent / "data" / "fixtures"


def names() -> List[str]:
    return sorted(p.name[:-len(".json.gz")] for p in FIXTURES.glob("*.json.gz"))


@functools.lru_cache(maxsize=None)
def load(name: str) -> Dict:
    return json.loads(gzip.decompress((FIXTURES / f"{name}.json.gz").read_bytes()))


def build(name: str) -> Dict[str, str]:
    return load(name)["build"]


def ptrsize(name: str) -> int:
    return load(name)["file"]["ptr"]


def regions(name: str) -> List[Dict]:
    return load(name)["regions"]


@functools.lru_cache(maxsize=None)
def image(name: str) -> MemoryImage:
    data = [Region(r["addr"], base64.b64decode(r["data"]), r["name"], "w" in r["flags"])
            for r in regions(name) if r["data"]]
    code = [(r["addr"], r["addr"] + r["size"]) for r in regions(name) if "x" in r["flags"]]
    fx = load(name)
    return MemoryImage(data, ptrsize=fx["file"]["ptr"], big_endian=fx["file"]["endian"] == "big", code=code)


def raw_symbols(name: str) -> List[Tuple[int, str, str]]:
    """``(address, kind, name)`` of the defined symbols (versioned ELF import names cut at ``@``)."""
    out = []
    for address, kind, _size, _bind, _table, defined, text in load(name)["symbols"]:
        if defined and kind in ("FUNC", "OBJECT", "NOTYPE"):
            out.append((address, kind, text.split("@GLIBC")[0]))
    return out


def symbols(name: str) -> List[SymbolInput]:
    return [SymbolInput(address, text, kind == "FUNC") for address, kind, text in raw_symbols(name)]


def expected_literals(name: str) -> List[Tuple[str, bytes]]:
    """``(kind, value)`` of every string literal in the generated C."""
    return [(kind, value.encode("latin-1")) for kind, value in load(name)["expected"]["literals"]]


def expected_rtti(name: str) -> List[str]:
    return [text for _owner, text in load(name)["expected"]["rtti"]]


def view(name: str, *, with_symbols: bool = True, with_functions: bool = True, with_sections: bool = True,
         filename: str = ""):
    """A fake Binary Ninja view of the fixture: segments, sections, symbols and functions."""
    import binaryninja as bn

    fx = load(name)
    spans = regions(name)
    lo = min(r["addr"] for r in spans)
    hi = max(r["addr"] + r["size"] for r in spans)
    data = bytearray(hi - lo)
    segments = []
    sections = []
    for r in spans:
        if r["data"]:
            raw = base64.b64decode(r["data"])
            data[r["addr"] - lo:r["addr"] - lo + len(raw)] = raw
        flags = bn.SegmentFlag.SegmentReadable
        if "w" in r["flags"]:
            flags |= bn.SegmentFlag.SegmentWritable
        if "x" in r["flags"]:
            flags |= bn.SegmentFlag.SegmentExecutable
        segments.append(bn.Segment(r["addr"], r["size"], flags))
        if "x" in r["flags"]:
            semantics = bn.SectionSemantics.ReadOnlyCodeSectionSemantics
        elif "w" in r["flags"]:
            semantics = bn.SectionSemantics.ReadWriteDataSectionSemantics
        else:
            semantics = bn.SectionSemantics.ReadOnlyDataSectionSemantics
        sections.append(bn.Section(r["name"], r["addr"], r["size"], semantics))
    size = fx["file"]["ptr"]
    arch = bn.Architecture("x86_64" if size == 8 else "x86", size, bn.Endianness.LittleEndian)
    platform = bn.Platform(f"test-{arch.name}", arch)
    bv = bn.BinaryView(bytes(data), start=lo, arch=arch, platform=platform, segments=segments,
                       sections=sections if with_sections else None, view_type=fx["file"]["format"],
                       filename=filename or f"/samples/{name}")
    if with_symbols:
        taken = set()
        for address, kind, text in raw_symbols(name):
            sym_type = bn.SymbolType.FunctionSymbol if kind == "FUNC" else bn.SymbolType.DataSymbol
            symbol = bn.auto_symbol(sym_type, address, text)
            if address in taken:
                bv.extra_symbols.append(symbol)
                continue
            taken.add(address)
            bv.define_auto_symbol(symbol)
            if kind == "FUNC" and with_functions:
                bv.add_fake_function(address)
    return bv
