#!/usr/bin/env python3
"""Reduce the fixture binaries built by build.sh to small JSON byte fixtures.

Usage: extract.py <build dir of build.sh> <output dir>

For every binary in ``<build>/bin`` this writes ``<output>/<name>.json.gz`` with

* the data sections (ELF ``.rodata``, ``.data``, ``.data.rel.ro``; PE
  ``.rdata``, ``.data``) with the dynamic relocations applied, so the bytes
  are what a loader (and Binary Ninja) shows at those addresses;
* the address ranges of ``.bss`` and of the executable sections (no bytes);
* the symbol table (ELF ``.symtab``/``.dynsym``, PE COFF symbols);
* what the generated C in the nimcache directory says the binary contains:
  every string literal, the run-time type names, the exception names and
  the C name and source module of every generated function.

Before a fixture is written, :func:`sanitize.sanitize` keeps only what the
Nim compiler generated from the test program and the MIT-licensed parts of
the Nim standard library: the bytes and symbols of the C runtime and the
other linked libraries are removed and build-machine paths are replaced
(see ``sanitize.py``).

Only the standard library is used.
"""

import base64
import hashlib
import os
import re
import struct
import sys

from sanitize import dump, sanitize

DATA_SECTIONS_ELF = (".rodata", ".data", ".data.rel.ro")
DATA_SECTIONS_PE = (".rdata", ".data")


# --------------------------------------------------------------------------- ELF


def parse_elf(data):
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    if is64:
        (e_type, e_machine, _v, _entry, _phoff, shoff, _flags, _ehsize, _phentsize, _phnum, shentsize, shnum,
         shstrndx) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
    else:
        (e_type, e_machine, _v, _entry, _phoff, shoff, _flags, _ehsize, _phentsize, _phnum, shentsize, shnum,
         shstrndx) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
    sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if is64:
            name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
                endian + "IIQQQQIIQQ", data, off)
        else:
            name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
                endian + "IIIIIIIIII", data, off)
        sections.append(dict(name_off=name, type=typ, flags=flags, addr=addr, offset=offset, size=size, link=link,
                             info=info, entsize=entsize))
    strtab = sections[shstrndx]
    for s in sections:
        start = strtab["offset"] + s["name_off"]
        s["name"] = data[start:data.index(b"\0", start)].decode()
    return dict(format="ELF", is64=is64, endian=endian, machine=e_machine, sections=sections, ptr=8 if is64 else 4)


def elf_symbols(data, elf):
    endian = elf["endian"]
    out = []
    for s in elf["sections"]:
        if s["type"] not in (2, 11):  # SYMTAB, DYNSYM
            continue
        strsec = elf["sections"][s["link"]]
        count = s["size"] // s["entsize"]
        for i in range(count):
            off = s["offset"] + i * s["entsize"]
            if elf["is64"]:
                name, info, _other, shndx, value, size = struct.unpack_from(endian + "IBBHQQ", data, off)
            else:
                name, value, size, info, _other, shndx = struct.unpack_from(endian + "IIIBBH", data, off)
            if not name:
                continue
            start = strsec["offset"] + name
            text = data[start:data.index(b"\0", start)].decode("utf-8", "surrogateescape")
            kind = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 6: "TLS"}.get(info & 0xF, "OTHER")
            if kind in ("SECTION", "FILE"):
                continue
            bind = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(info >> 4, "OTHER")
            out.append([value, kind, size, bind, "dynsym" if s["type"] == 11 else "symtab", shndx != 0, text])
    return out


def elf_apply_relocations(data, elf, image):
    """Apply RELATIVE (and defined-symbol absolute) dynamic relocations to ``image`` (addr -> bytearray)."""
    endian = elf["endian"]
    applied = 0
    syms = {}
    for s in elf["sections"]:
        if s["type"] == 11:
            count = s["size"] // s["entsize"]
            for i in range(count):
                off = s["offset"] + i * s["entsize"]
                if elf["is64"]:
                    _n, _info, _o, shndx, value, _size = struct.unpack_from(endian + "IBBHQQ", data, off)
                else:
                    _n, value, _size, _info, _o, shndx = struct.unpack_from(endian + "IIIBBH", data, off)
                syms[(s["offset"], i)] = (value, shndx)
    dynsym = next((s for s in elf["sections"] if s["type"] == 11), None)
    for s in elf["sections"]:
        if s["type"] not in (4, 9):  # RELA, REL
            continue
        rela = s["type"] == 4
        count = s["size"] // s["entsize"]
        for i in range(count):
            off = s["offset"] + i * s["entsize"]
            if elf["is64"]:
                if rela:
                    r_offset, r_info, addend = struct.unpack_from(endian + "QQq", data, off)
                else:
                    r_offset, r_info = struct.unpack_from(endian + "QQ", data, off)
                    addend = None
                rtype, rsym = r_info & 0xFFFFFFFF, r_info >> 32
            else:
                if rela:
                    r_offset, r_info, addend = struct.unpack_from(endian + "IIi", data, off)
                else:
                    r_offset, r_info = struct.unpack_from(endian + "II", data, off)
                    addend = None
                rtype, rsym = r_info & 0xFF, r_info >> 8
            size = 8 if elf["is64"] else 4
            target = None
            for base, buf in image.items():
                if base <= r_offset and r_offset + size <= base + len(buf):
                    target = (base, buf)
                    break
            if target is None:
                continue
            base, buf = target
            fmt = endian + ("Q" if size == 8 else "I")
            current = struct.unpack_from(fmt, buf, r_offset - base)[0]
            a = addend if addend is not None else current
            if rtype == 8:  # R_X86_64_RELATIVE / R_386_RELATIVE (load base 0)
                value = a
            elif rtype == 1 and dynsym is not None:  # R_X86_64_64 / R_386_32
                symval, shndx = syms.get((dynsym["offset"], rsym), (0, 0))
                if not shndx:
                    continue
                value = symval + a
            else:
                continue
            struct.pack_into(fmt, buf, r_offset - base, value & ((1 << (8 * size)) - 1))
            applied += 1
    return applied


def elf_regions(data, elf):
    regions = []
    image = {}
    for s in elf["sections"]:
        if not s["flags"] & 2:  # SHF_ALLOC
            continue
        if s["flags"] & 4:  # SHF_EXECINSTR
            regions.append(dict(name=s["name"], addr=s["addr"], size=s["size"], flags="rx", data=None))
        elif s["name"] in DATA_SECTIONS_ELF and s["type"] == 1:
            buf = bytearray(data[s["offset"]:s["offset"] + s["size"]])
            image[s["addr"]] = buf
            regions.append(dict(name=s["name"], addr=s["addr"], size=s["size"],
                                flags="rw" if s["flags"] & 1 else "r", data=buf))
        elif s["name"] == ".bss":
            regions.append(dict(name=s["name"], addr=s["addr"], size=s["size"], flags="rw", data=None))
    applied = elf_apply_relocations(data, elf, image)
    return regions, applied


# --------------------------------------------------------------------------- PE


def parse_pe(data):
    if data[:2] != b"MZ":
        raise ValueError("not PE")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    machine, nsec, _ts, symptr, nsyms, optsize, _ch = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        ptr = 8
    else:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        ptr = 4
    sections = []
    sec = opt + optsize
    strtab_off = symptr + nsyms * 18
    for i in range(nsec):
        raw = data[sec + i * 40:sec + i * 40 + 8]
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + i * 40 + 8)
        chars = struct.unpack_from("<I", data, sec + i * 40 + 36)[0]
        name = raw.rstrip(b"\0").decode()
        if name.startswith("/") and symptr:
            o = strtab_off + int(name[1:])
            name = data[o:data.index(b"\0", o)].decode()
        sections.append(dict(name=name, va=va, vsize=vsize, rawsize=rawsize, rawptr=rawptr, chars=chars))
    return dict(format="PE", machine=machine, ptr=ptr, image_base=image_base, sections=sections, symptr=symptr,
                nsyms=nsyms, endian="<")


def pe_symbols(data, pe):
    out = []
    if not pe["symptr"]:
        return out
    strtab = pe["symptr"] + pe["nsyms"] * 18
    i = 0
    while i < pe["nsyms"]:
        off = pe["symptr"] + i * 18
        raw = data[off:off + 8]
        value, secnum, typ, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        if raw[:4] == b"\0\0\0\0":
            o = strtab + struct.unpack_from("<I", raw, 4)[0]
            name = data[o:data.index(b"\0", o)].decode("utf-8", "surrogateescape")
        else:
            name = raw.rstrip(b"\0").decode("utf-8", "surrogateescape")
        i += 1 + naux
        if secnum <= 0 or sclass not in (2, 3, 6):
            continue
        section = pe["sections"][secnum - 1]
        if name == section["name"] or name.startswith("."):
            continue
        addr = pe["image_base"] + section["va"] + value
        kind = "FUNC" if (typ >> 4) == 2 else ("OBJECT" if not section["chars"] & 0x20000000 else "NOTYPE")
        out.append([addr, kind, 0, "GLOBAL" if sclass == 2 else "LOCAL", "coff", True, name])
    return out


def pe_regions(data, pe):
    regions = []
    for s in pe["sections"]:
        addr = pe["image_base"] + s["va"]
        if s["chars"] & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            regions.append(dict(name=s["name"], addr=addr, size=s["vsize"], flags="rx", data=None))
        elif s["name"] in DATA_SECTIONS_PE:
            buf = bytearray(s["vsize"])
            chunk = data[s["rawptr"]:s["rawptr"] + min(s["rawsize"], s["vsize"])]
            buf[:len(chunk)] = chunk
            regions.append(dict(name=s["name"], addr=addr, size=s["vsize"],
                                flags="rw" if s["chars"] & 0x80000000 else "r", data=buf))
        elif s["name"] == ".bss":
            regions.append(dict(name=s["name"], addr=addr, size=s["vsize"], flags="rw", data=None))
    return regions, 0


# --------------------------------------------------------------------------- generated C


_ESCAPES = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, "'": 39, '"': 34, "?": 63}
_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def c_string(body):
    out = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in "01234567":
            j = i + 1
            while j < len(body) and j < i + 4 and body[j] in "01234567":
                j += 1
            out.append(int(body[i + 1:j], 8) & 0xFF)
            i = j
        elif nxt == "x":
            j = i + 2
            while j < len(body) and body[j] in "0123456789abcdefABCDEF":
                j += 1
            out.append(int(body[i + 2:j], 16) & 0xFF)
            i = j
        else:
            out.append(_ESCAPES[nxt])
            i += 2
    return bytes(out)


_AFTER = re.compile(r'[\s)},]*((?:"(?:[^"\\\n]|\\.)*"\s*)+)')


def literal_after(text, pos):
    """The (concatenated) C string literal right after ``pos`` (skipping closing parentheses, braces, commas)."""
    match = _AFTER.match(text, pos)
    if match is None:
        return None
    return b"".join(c_string(p) for p in _LITERAL.findall(match.group(1)))


_STRLIT = re.compile(r"(\d+)\)?\s*\|\s*NIM_STRLIT_FLAG")
_MACRO_LITERAL = re.compile(r'^STRING_LITERAL\((\w+),\s*((?:"(?:[^"\\\n]|\\.)*"\s*)+),\s*(\d+)\);', re.M)
_DEF = re.compile(r"^(?:static\s+)?(?:N_LIB_(?:PRIVATE|EXPORT|IMPORT)\s+)?(?:N_[A-Z_]+\s+)?N_[A-Z_]+\(\s*"
                  r"(?:[^,()]|\([^()]*\))*,\s*([A-Za-z_][A-Za-z0-9_]*)\)\s*\(.*\)\s*\{", re.M)
_MAIN_DEF = re.compile(r"^(?:N_LIB_(?:PRIVATE|EXPORT)\s+)?(?:N_CDECL\(\s*)?int\s*,?\s*(main|WinMain|wWinMain)\)?\s*\(", re.M)
_NTI_NAME = re.compile(r'\b(NTIv2__\w+)\.name\s*=\s*"((?:[^"\\\n]|\\.)*)"')
_STATIC_NTI = re.compile(r'TNimTypeV2\s+(NTIv2__\w+)\s*=\s*\{[^;]*?\.name\s*=\s*"((?:[^"\\\n]|\\.)*)"')
_CHAIN_LITERAL = re.compile(r'(?<!name = )"(\|(?:[^"\\\n|]+\|){2,})"')
_NODE_NAME = re.compile(r'\bTM__\w+\[\d+\]\.name\s*=\s*"((?:[^"\\\n]|\\.)*)"')
_EXC_NAME = re.compile(r'\)\.(?:Sup\.)*name\s*=\s*"((?:[^"\\\n]|\\.)*)"')


def demangle_module_file(fname):
    stem = fname
    for ext in (".c", ".cpp", ".m"):
        if stem.endswith(ext):
            stem = stem[:-len(ext)]
    prefix = stem[:2]
    out = []
    i = 2
    while i < len(stem):
        if stem[i] == "@" and i + 1 < len(stem):
            nxt = stem[i + 1]
            out.append({"@": "@", "h": "#", "s": "/", "c": ":", "d": ".."}.get(nxt, "@" + nxt))
            i += 2
        else:
            out.append(stem[i])
            i += 1
    path = "".join(out)
    if path.endswith(".nim"):
        path = path[:-4]
    return prefix, path


def nimcache_facts(cache):
    literals = []
    rtti = []
    nodes = []
    exceptions = []
    functions = []
    for fname in sorted(os.listdir(cache)):
        if not fname.endswith((".c", ".cpp")):
            continue
        text = open(os.path.join(cache, fname), encoding="utf-8", errors="surrogateescape").read()
        prefix, module = demangle_module_file(fname)
        for match in _STRLIT.finditer(text):
            start = text.rfind("struct {", 0, match.start())
            decl = text[start:match.start()] if start >= 0 else ""
            if "NIM_CHAR data[" not in decl:
                continue  # a constant seq payload, not a string
            value = literal_after(text, match.end())
            if value is None or len(value) != int(match.group(1)):
                raise ValueError(f"{fname}: literal {value!r} does not have the declared length {match.group(1)}")
            literals.append(["v1" if "TGenericSeq" in decl else "v2", value.decode("latin-1")])
        for match in _MACRO_LITERAL.finditer(text):
            value = b"".join(c_string(p) for p in _LITERAL.findall(match.group(2)))
            if len(value) != int(match.group(3)):
                raise ValueError(f"{fname}: literal length {len(value)} != declared {match.group(3)}")
            literals.append(["v1", value.decode("latin-1")])
        for match in _NTI_NAME.finditer(text):
            rtti.append([match.group(1), c_string(match.group(2)).decode("latin-1")])
        for match in _CHAIN_LITERAL.finditer(text):
            rtti.append(["of-check", c_string(match.group(1)).decode("latin-1")])
        for match in _STATIC_NTI.finditer(text):
            rtti.append([match.group(1), c_string(match.group(2)).decode("latin-1")])
        for match in _NODE_NAME.finditer(text):
            nodes.append(c_string(match.group(1)).decode("latin-1"))
        for match in _EXC_NAME.finditer(text):
            exceptions.append(c_string(match.group(1)).decode("latin-1"))
        for match in _DEF.finditer(text):
            functions.append([match.group(1), prefix, module])
        for match in _MAIN_DEF.finditer(text):
            functions.append([match.group(1), prefix, module])
    return dict(literals=literals, rtti=rtti, node_names=sorted(set(nodes)), exception_names=sorted(set(exceptions)),
                functions=functions)


# --------------------------------------------------------------------------- main


def describe(name):
    # nim<version>-<mm>-<backend>-<target>[-variant]
    parts = name.split("-")
    return dict(nim=parts[0][3:], mm=parts[1], backend=parts[2], target=parts[3], variant="-".join(parts[4:]))


def main(build, out):
    os.makedirs(out, exist_ok=True)
    summary = []
    for name in sorted(os.listdir(os.path.join(build, "bin"))):
        path = os.path.join(build, "bin", name)
        data = open(path, "rb").read()
        if data[:4] == b"\x7fELF":
            info = parse_elf(data)
            regions, applied = elf_regions(data, info)
            symbols = elf_symbols(data, info)
            fmt = dict(format="ELF", machine=info["machine"], ptr=info["ptr"],
                       endian="little" if info["endian"] == "<" else "big", image_base=0)
        else:
            info = parse_pe(data)
            regions, applied = pe_regions(data, info)
            symbols = pe_symbols(data, info)
            fmt = dict(format="PE", machine=info["machine"], ptr=info["ptr"], endian="little",
                       image_base=info["image_base"])
        facts = nimcache_facts(os.path.join(build, "cache", name))
        fixture = dict(
            fixture_format=1, name=name, build=describe(name), file=dict(sha256=hashlib.sha256(data).hexdigest(),
                                                                         size=len(data), **fmt),
            relocations_applied=applied,
            regions=[dict(name=r["name"], addr=r["addr"], size=r["size"], flags=r["flags"],
                          data=base64.b64encode(bytes(r["data"])).decode() if r["data"] is not None else None)
                     for r in regions],
            symbols=sorted(symbols), expected=facts)
        fixture = sanitize(fixture)
        target = os.path.join(out, name + ".json.gz")
        with open(target, "wb") as handle:
            handle.write(dump(fixture))
        summary.append((name, len(data), os.path.getsize(target), len(fixture["symbols"]),
                        len(fixture["expected"]["literals"]), len(fixture["expected"]["rtti"]), applied))
    for row in summary:
        print("%-40s bin=%7d fixture=%6d syms=%5d lits=%4d rtti=%3d relocs=%d" % row)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
