#!/usr/bin/env python3
"""Keep only what the Nim compiler generated in a fixture written by extract.py.

Usage: sanitize.py <fixture.json.gz> [...]

Each file is rewritten in place; sanitizing a sanitized fixture changes
nothing.  extract.py calls :func:`sanitize` before it writes a fixture.

A build links more than the Nim compiler's output for the test program: the
C runtime start files, libgcc, libstdc++ (C++ builds), the MinGW-w64 runtime
(Windows builds) and, from Nim 2.2 on, ``std/private/dragonbox`` of the Nim
standard library, which is under the Boost Software License 1.0 rather than
Nim's MIT license.  None of that ships with the tests.  A sanitized fixture
keeps

* the data bytes that a rule below attributes to the Nim compiler's output
  for the test program and the MIT-licensed parts of the Nim standard
  library: the string literal objects and ``NimStringV2`` constants the
  generated C defines, the type information records, the type, exception and
  field names, the ``.nim`` file names and the few runtime messages listed in
  :data:`RUNTIME_STRINGS`.  Every other byte of a data section becomes zero;
  section addresses and sizes do not change;
* the defined symbols that name Nim-generated functions and data (no
  imported symbols, no symbols of the C runtime or other libraries, nothing
  of ``dragonbox`` or ``schubfach``);
* the facts of the generated C, without the functions of those two modules.

Absolute paths of the build machine (the debug builds keep the full path of
every module) become placeholder paths of the same length, so lengths and
addresses stay intact: ``/opt/fixtures/xxxx/nim-2.2.10/lib/system.nim``.

Only the standard library is used.
"""

import base64
import gzip
import json
import re
import struct
import sys

#: Increased whenever the rules change; tests check that every fixture carries the current value.
SANITIZE_VERSION = 1

#: Nim standard library modules that are not under Nim's MIT license (Boost Software License 1.0).
EXCLUDED_MODULES = ("dragonbox", "schubfach")

#: Runtime messages and names of the ``system`` module of the Nim standard library, kept as C strings.
RUNTIME_STRINGS = (
    b"fatal.nim",
    b"sysFatal",
    b"Error: unhandled exception: ",
    b"No stack traceback available\n",
    b"Traceback (most recent call last)\n",
    b"SIGSEGV: Illegal storage access. (Attempt to read from nil?)\n",
    b"SIGABRT: Abnormal termination.\n",
    b"SIGFPE: Arithmetic error.\n",
    b"SIGILL: Illegal operation.\n",
    b"SIGINT: Interrupted by Ctrl-C.\n",
    b"SIGPIPE: Pipe closed.\n",
    b"unknown signal\n",
    b"out of memory\n",
)

#: Data symbols the Nim compiler generates: literals and constants, type information, ``of`` caches, refc GC
#: markers, dynamic library handles and module globals (``name__module_u<n>`` up to 2.2, ``name_u<n>__module``
#: from 2.4).
_NIM_DATA = re.compile(r"^(?:TM__[A-Za-z0-9]+_\d+(?:_\d+)*|NTI[A-Za-z0-9_]*__[A-Za-z0-9]+_|NTIv2__[A-Za-z0-9]+_"
                       r"|Nim_OfCheck_CACHE\d+|Marker_ty[A-Za-z0-9_]+|Dl_\d+_|[A-Za-z0-9_]+?__[A-Za-z0-9]+_u\d+"
                       r"|[A-Za-z0-9_]+?_u\d+__[A-Za-z0-9]+)$")
#: Entry points the code generator writes and runtime globals of the standard library, under fixed names.
_NIM_FIXED = frozenset({"NimMain", "NimMainInner", "NimMainModule", "NimDestroyGlobals", "PreMain", "PreMainInner",
                        "cmdCount", "cmdLine", "gEnv", "nim_program_result", "nimSeqVersion", "nimStrVersion",
                        "nimTypeRoot", "globalMarkers", "globalMarkersLen", "threadLocalMarkers",
                        "threadLocalMarkersLen"})
_ITANIUM_PLAIN = re.compile(r"^_ZL?(\d+)")
_ITANIUM_LOCAL = re.compile(r"^_ZZ(\d+)")
_ITANIUM_LOCAL_NAME = re.compile(r"E(\d+)")
#: The start of an absolute path that leads to the Nim library or to the test program's sources.
_MACHINE_PATH = re.compile(rb"(?<![A-Za-z0-9_./~-])/[^\x00-\x20\"'`()]*?(?=/[Nn]im-\d+(?:\.\d+)+/lib/|/src/proj/"
                           rb"|/src/nimble/)")
_PLACEHOLDER_ROOT = b"/opt/fixtures"
_NIM_FILE = re.compile(rb"[\x21-\x7e]+\.nim(?=\x00)")


def placeholder(length: int) -> bytes:
    """A neutral absolute path of exactly ``length`` bytes."""
    if length >= len(_PLACEHOLDER_ROOT) + 2:
        return _PLACEHOLDER_ROOT + b"/" + b"x" * (length - len(_PLACEHOLDER_ROOT) - 1)
    return b"/" + b"x" * (length - 1)


def _machine_prefixes(blobs):
    found = set()
    for blob in blobs:
        for match in _MACHINE_PATH.finditer(blob):
            if len(match.group()) > 1:
                found.add(match.group())
    return sorted(found, key=len, reverse=True)


def _replace_all(blob: bytes, prefixes) -> bytes:
    for prefix in prefixes:
        blob = blob.replace(prefix, placeholder(len(prefix)))
    return blob


def _text_replace(text: str, prefixes) -> str:
    return _replace_all(text.encode("latin-1"), prefixes).decode("latin-1")


def _excluded(text: str) -> bool:
    return any(module in text for module in EXCLUDED_MODULES)


def _core(name: str) -> str:
    """The symbol without an ELF version (``@GLIBC_2.2.5``) and GCC clone suffixes (``.isra.0``, ``.cold``)."""
    return name.split("@")[0].split(".")[0]


def _nim_name(core: str, cnames) -> bool:
    if core in cnames or core in _NIM_FIXED or _NIM_DATA.match(core):
        return True
    match = _ITANIUM_PLAIN.match(core)
    if match and not core.startswith("_ZZ"):
        inner = core[match.end():match.end() + int(match.group(1))]
        return inner in cnames or inner in _NIM_FIXED or bool(_NIM_DATA.match(inner))
    match = _ITANIUM_LOCAL.match(core)
    if match:
        owner = core[match.end():match.end() + int(match.group(1))]
        local = _ITANIUM_LOCAL_NAME.search(core, match.end() + int(match.group(1)))
        if local is None:
            return False
        name = core[local.end():local.end() + int(local.group(1))]
        return owner in cnames and bool(_NIM_DATA.match(name))
    return False


def keep_symbol(symbol, cnames) -> bool:
    """A defined symbol that names a Nim-generated function or datum (of an MIT-licensed module)."""
    _address, _kind, _size, _bind, _table, defined, text = symbol
    core = _core(text)
    return bool(defined) and not _excluded(text) and _nim_name(core, cnames)


def _mark(mask: bytearray, start: int, end: int) -> None:
    mask[start:end] = b"\x01" * (end - start)


def _find_all(data: bytes, needle: bytes):
    position = data.find(needle)
    while position >= 0:
        yield position
        position = data.find(needle, position + 1)


def _literal_masks(regions, ptr, literals):
    """Mark the literal objects of ``literals``; returns ``{payload address: length}`` of the marked ones."""
    word = "<Q" if ptr == 8 else "<I"
    flag = 1 << (8 * ptr - 2)
    payloads = {}
    for kind, value in literals:
        if kind == "v1":
            header = struct.pack(word, len(value)) + struct.pack(word, len(value) | flag)
        else:
            header = struct.pack(word, len(value) | flag)
        pattern = header + value + b"\x00"
        for region in regions:
            data = region["bytes"]
            for offset in _find_all(data, pattern):
                if (region["addr"] + offset) % ptr:
                    continue
                _mark(region["mask"], offset, offset + len(pattern))
                payloads[region["addr"] + offset] = len(value)
    return payloads


def _pair_masks(regions, ptr, payloads) -> None:
    """Mark the ``NimStringV2`` constants ``{len, p}`` that point at a marked payload."""
    word = "<Q" if ptr == 8 else "<I"
    for region in regions:
        data = region["bytes"]
        start = (-region["addr"]) % ptr
        for offset in range(start, len(data) - 2 * ptr + 1, ptr):
            length, target = struct.unpack_from(word + word[1], data, offset)
            if target in payloads and payloads[target] == length:
                _mark(region["mask"], offset, offset + 2 * ptr)


def _cstring_masks(regions, texts, whole) -> None:
    """Mark every ``text`` NUL-terminated (``whole``: only where a NUL or the section start precedes it)."""
    for text in texts:
        if not text:
            continue
        needle = text + b"\x00"
        for region in regions:
            data = region["bytes"]
            for offset in _find_all(data, needle):
                if whole and offset and data[offset - 1] != 0:
                    continue
                _mark(region["mask"], offset, offset + len(needle))


def _file_name_masks(regions) -> None:
    for region in regions:
        for match in _NIM_FILE.finditer(region["bytes"]):
            if not _excluded(match.group().decode("latin-1")):
                _mark(region["mask"], match.start(), match.end() + 1)


def _record_masks(regions, symbols) -> None:
    """Mark the type information records (``NTI``/``NTIv2__`` symbols with a size)."""
    for address, kind, size, _bind, _table, _defined, text in symbols:
        if kind != "OBJECT" or not size or not _core(text).startswith("NTI") or _excluded(text):
            continue
        for region in regions:
            if region["addr"] <= address and address + size <= region["addr"] + len(region["bytes"]):
                _mark(region["mask"], address - region["addr"], address - region["addr"] + size)


def sanitize(fixture: dict) -> dict:
    """The fixture with only Nim-generated data and symbols left (see the module docstring)."""
    expected = fixture["expected"]
    raw_regions = [base64.b64decode(r["data"]) for r in fixture["regions"] if r["data"]]
    texts = [value.encode("latin-1") for _kind, value in expected["literals"]]
    texts += [text.encode("latin-1") for _owner, text in expected["rtti"]]
    prefixes = _machine_prefixes(raw_regions + texts)

    literals = [(kind, _text_replace(value, prefixes)) for kind, value in expected["literals"]]
    literals = [(kind, value) for kind, value in literals if not _excluded(value)]
    functions = [entry for entry in expected["functions"] if not _excluded(entry[2]) and not _excluded(entry[0])]
    cnames = {entry[0] for entry in functions}
    symbols = [list(s) for s in fixture["symbols"] if keep_symbol(s, cnames)]

    regions = []
    for r in fixture["regions"]:
        if r["data"]:
            data = _replace_all(base64.b64decode(r["data"]), prefixes)
            regions.append({"addr": r["addr"], "bytes": data, "mask": bytearray(len(data))})
    ptr = fixture["file"]["ptr"]
    payloads = _literal_masks(regions, ptr, [(kind, value.encode("latin-1")) for kind, value in literals])
    if any(kind == "v2" for kind, _value in literals):
        _pair_masks(regions, ptr, payloads)
    rtti = [[owner, _text_replace(text, prefixes)] for owner, text in expected["rtti"]]
    _cstring_masks(regions, [text.encode("latin-1") for _owner, text in rtti] + list(RUNTIME_STRINGS), False)
    names = [n.encode("latin-1") for n in expected["exception_names"] + expected["node_names"] if len(n) >= 3]
    _cstring_masks(regions, names, True)
    _file_name_masks(regions)
    _record_masks(regions, symbols)

    out_regions = []
    sanitized = iter(regions)
    for r in fixture["regions"]:
        entry = dict(r)
        if r["data"]:
            region = next(sanitized)
            kept = bytes(b if m else 0 for b, m in zip(region["bytes"], region["mask"]))
            entry["data"] = base64.b64encode(kept).decode()
        out_regions.append(entry)
    result = dict(fixture)
    result["regions"] = out_regions
    result["symbols"] = sorted(symbols)
    result["expected"] = dict(
        expected, literals=[[kind, value] for kind, value in literals], rtti=rtti, functions=functions,
        exception_names=[_text_replace(n, prefixes) for n in expected["exception_names"]],
        node_names=[_text_replace(n, prefixes) for n in expected["node_names"]])
    result["sanitized"] = SANITIZE_VERSION
    return result


def dump(fixture: dict) -> bytes:
    """The bytes of a fixture file (the encoding extract.py uses)."""
    blob = json.dumps(fixture, indent=None, separators=(",", ":"), sort_keys=True).encode()
    return gzip.compress(blob, 9, mtime=0)


def main(paths) -> None:
    for path in paths:
        with open(path, "rb") as handle:
            fixture = json.loads(gzip.decompress(handle.read()))
        with open(path, "wb") as handle:
            handle.write(dump(sanitize(fixture)))


if __name__ == "__main__":
    main(sys.argv[1:])
