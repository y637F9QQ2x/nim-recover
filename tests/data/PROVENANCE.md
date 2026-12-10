# Test data provenance

## `fixtures/*.json.gz`

Each file is one build of the program in `nim-src/` (`proj/main.nim`,
`proj/lib/util2.nim`, `proj/Shapes.nim` and the nimble-style package
`nimble/pkgs2/fakepkg-0.1.0-<hash>/fakepkg.nim`), reduced to what the tests
need. The program exercises operator procedures (`$`, `==`, `[]`, `[]=`,
`<=>`), a setter (`breed=`), closures, iterators, methods, exceptions,
non-ASCII identifiers (`unicodeNamé`, `字`), an `exportc` procedure, string
literals with escapes and an embedded NUL, and an object hierarchy.

`nim-src/build.sh` builds the binaries and `nim-src/extract.py` reduces them:

```
build.sh <dir with nim-1.6.20/ nim-2.0.16/ nim-2.2.10/ nim-2.4.2/> <build dir>
extract.py <build dir> tests/data/fixtures
```

The compilers are the official Linux x86-64 release archives from
nim-lang.org (`nim-<version>-linux_x64.tar.xz`); the C compilers were GCC and
G++ 15.2 (Ubuntu 26.04, with multilib for the i386 builds) and MinGW-w64 GCC
13 for the Windows builds. Every build uses `-d:release` except the
`-debug` variants (stack traces on); the variants add `--debugger:native`
(`-native`), `--debugger:native --mangle:cpp` (`-itanium`) or
`-d:nimTypeNames` (`-typenames`). A fixture name spells the build:
`nim<version>-<memory management>-<backend>-<target>[-<variant>]`.

A fixture holds:

- the data sections (ELF `.rodata`, `.data`, `.data.rel.ro`; PE `.rdata`,
  `.data`) with the dynamic relocations applied, as a loader maps them;
- the address ranges of the executable sections and of `.bss` (no bytes);
- the symbol table (ELF `.symtab`/`.dynsym`, PE COFF symbols);
- facts from the generated C (the build's nimcache), which the tests use as
  the expected values: every string literal, the run-time type names, the
  exception and field names, and the C name and source module of every
  generated function.

| Fixture | Format | Binary size | SHA-256 of the binary (first 16 digits) |
|---|---|---:|---|
| `nim1.6.20-arc-c-linux64` | ELF 64-bit | 96592 | `fbc5b58cf5de5fc0` |
| `nim1.6.20-orc-c-linux64` | ELF 64-bit | 114272 | `7e5e636c4b81369f` |
| `nim1.6.20-orc-c-linux64-native` | ELF 64-bit | 880944 | `d929b98585a94dcf` |
| `nim1.6.20-orc-c-win64` | PE 64-bit | 381336 | `5cf9fd1cc175b2e6` |
| `nim1.6.20-orc-cpp-linux64` | ELF 64-bit | 134776 | `ef9b1e9e5c7a1c03` |
| `nim1.6.20-refc-c-linux32` | ELF 32-bit | 144936 | `9b4d6a1deb5450f1` |
| `nim1.6.20-refc-c-linux64` | ELF 64-bit | 140704 | `480da0a7fd66bf98` |
| `nim1.6.20-refc-c-linux64-debug` | ELF 64-bit | 191424 | `e66b7bdbce52363c` |
| `nim1.6.20-refc-c-win64` | PE 64-bit | 407729 | `33e846f500e4b52f` |
| `nim1.6.20-refc-cpp-linux64` | ELF 64-bit | 154584 | `861b3507861dcf7c` |
| `nim2.0.16-orc-c-linux64` | ELF 64-bit | 120672 | `3275b426ad5c4219` |
| `nim2.0.16-orc-c-linux64-native` | ELF 64-bit | 987880 | `2380bf706492acb9` |
| `nim2.0.16-orc-cpp-linux64` | ELF 64-bit | 150168 | `214690bdbaa6ea8d` |
| `nim2.0.16-refc-c-linux64` | ELF 64-bit | 134376 | `437ec4fd4405b73d` |
| `nim2.2.10-orc-c-linux32` | ELF 32-bit | 153780 | `3be0400a6cdcfd46` |
| `nim2.2.10-orc-c-linux64` | ELF 64-bit | 141296 | `fae114385974f935` |
| `nim2.2.10-orc-c-linux64-debug` | ELF 64-bit | 225248 | `7d5db2b0014d8bfb` |
| `nim2.2.10-orc-c-linux64-itanium` | ELF 64-bit | 1042096 | `f2ca4c670b6dc7e9` |
| `nim2.2.10-orc-c-linux64-typenames` | ELF 64-bit | 145432 | `df7a3ca66403d3dd` |
| `nim2.2.10-orc-c-win64` | PE 64-bit | 407997 | `c790f7d5a450f89d` |
| `nim2.2.10-orc-cpp-linux64` | ELF 64-bit | 151584 | `893a9af61e7f606e` |
| `nim2.2.10-refc-c-linux64` | ELF 64-bit | 153608 | `e2a23fcc24267e3d` |
| `nim2.2.10-refc-cpp-linux64` | ELF 64-bit | 170912 | `278722aee58cdc72` |
| `nim2.4.2-orc-c-linux64` | ELF 64-bit | 141464 | `924f093f21d35eea` |
| `nim2.4.2-orc-c-win64` | PE 64-bit | 404765 | `ee6785c31ec92e61` |
| `nim2.4.2-orc-cpp-linux64` | ELF 64-bit | 160928 | `b69d8dc8fd05a208` |
| `nim2.4.2-refc-c-linux32` | ELF 32-bit | 148948 | `55ad9b676434a0a4` |
| `nim2.4.2-refc-c-linux64` | ELF 64-bit | 153064 | `6cdf5f85642fee09` |

`-d:nimsso` (the string layout of Nim 2.4's experimental small-string
optimisation) does not build with the 2.4.2 release's C backend, so there is
no fixture for it and it is not supported.

The program sources in `nim-src/` and the fixtures are covered by this
repository's MIT license. The data sections also contain code and data of
the Nim standard library, which is distributed under this license:

```
Nim -- a Compiler for Nim. https://nim-lang.org/

Copyright (C) 2006-2026 Andreas Rumpf. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```
