# Nim Recover

Recovers what the Nim compiler leaves in a binary, in Binary Ninja: demangled
procedure and module names, the module and package structure, NimStringV1 and
NimStringV2 string literals, run-time type names and source paths. It detects
Nim binaries and reports the compiler version range, memory management and
backend the evidence supports.

All commands are in the `Plugins > Nim Recover` menu; the settings are under
`Settings > Nim Recover` (keys `nim_recover.*`); log messages come from the
`Nim Recover` logger.

## Why

Nim is a common choice for malware and red-team tooling because it compiles
to C or C++ and its binaries look unfamiliar to analysts. Every procedure name
carries a mangled module path and a counter (`dollar___systemZdollars_u3`),
string literals are length-prefixed objects that string scans miss or split,
and the runtime and standard library make up most of the functions. Binary
Ninja does not decode Nim names or literals by itself. The established Nim
tools serve IDA Pro, Ghidra or standalone use (see [Prior art](#prior-art));
this extension is a small helper that tries to offer a similar kind of
recovery inside Binary Ninja, so that the project's own code stands out from
the runtime.

## Installation

- **Extension Manager:** `Plugins > Manage Extensions`, search for
  `Nim Recover` and install it (once it is listed there).
- **Manually:** clone or unpack this repository into the Binary Ninja user
  plugin folder (`Plugins > Open Plugin Folder...`) and restart Binary Ninja:

  ```
  git clone https://github.com/y637F9QQ2x/nim-recover
  ```

Requires Binary Ninja build 10601 or newer with Python 3. There are no Python
dependencies outside the standard library.

## Features

- **Detection.** Scores the generated entry points (`NimMain`,
  `NimMainModule`, `PreMainInner`), module initialisation procedures, runtime
  procedures, Nim-mangled names, the strings every Nim runtime contains
  (`fatal.nim`, `sysFatal`, the `SIGSEGV: Illegal storage access` message,
  the `...Defect` names), the string literal layouts and the type chains.
  Stripped binaries are detected from the last three alone. Only literals
  that hold text (or that a `NimStringV2` constant points at) count, since
  the layout also matches binary data in large programs written in other
  languages, and a lone `PreMain`-like function name counts for little.
- **Demangling** of the Nim naming schemes listed below, following the compiler sources
  (`msgs.nim`, `modulegraphs.nim`, `ccgtypes.nim`, `ccgutils.nim`,
  `mangleutils.nim`, `modulepaths.nim`, `cgen.nim`):

  | Scheme | Example | Compiler |
  |---|---|---|
  | name, module, counter | `greet__main_u56`, `dollar___systemZdollars_u3` | 1.6.2 to 2.2 (`_u` from 1.6.20) |
  | name, counter, module | `greet_u0__main` | 2.4 |
  | name, module, counter (one `_`) | `greet_main_56` | 1.6.0 (enabled when a binary's names fit it) |
  | name and signature hash | `newSeq__9bx6ivtd9b8Z9bHJ5C9bNZaIqg` | up to 1.4 |
  | module initialisation | `atmdotdotatslibatspureatsstrutilsdotnim_DatInit000`, `stdlib_strutilsInit000` | all |
  | `--debugger:native` | `_ZN4main5greetE6string` | 1.6.20+ (2.2+: with `--mangle:cpp`) |
  | type information, literals, GC markers | `NTIv2__..._`, `NTIdog58objecttype__..._`, `TM__..._3`, `Marker_tyRef__...` | all |

  Operators, hooks, setters, generated names and non-ASCII identifiers are
  decoded (`dollar_` -> `$`, `X5BX5Deq_` -> `[]=`, `eqdestroy_` -> `=destroy`,
  `breedeq_` -> `breed=`, `colonanonymous_` -> `:anonymous`, `XE5XADX97_` ->
  `字`). The unique module name is decoded in the style of the compiler
  that wrote it (up to Nim 2.0 digits are encoded, from 2.2 on they are
  kept), which is decided per binary from the names themselves.
- **C++ double mangling.** For `nim cpp` builds the C++ compiler's mangling
  is removed first (Itanium ABI, including substitutions and internal-linkage
  names such as `_ZL22sysFatal__system_u463511NimStringV2`, and the name and
  scopes of MSVC symbols); the C++ parameter types are kept for the report.
  GCC clone suffixes (`.cold`, `.isra.0`), the 32-bit Windows `@<n>`
  decoration and a leading `_` are handled as well.
- **Module paths.** Paths are classified as standard library, nimble package
  or project (`../../../tc/nim-1.6.20/lib/pure/strutils` -> standard library
  module `pure/strutils`, compiler 1.6.20; `pkg/winim/lean` and
  `../.nimble/pkgs2/winim-3.9.4-<hash>/winim/lean` -> package `winim`).
- **Renaming.** Functions become `module::name` (`main::greet`,
  `strutils::split`, `main::DatInit000`); the mangled name stays the symbol's
  raw name. Names you gave are kept.
- **Components.** Functions are grouped into `Nim` / `Project`,
  `Nimble packages` (by package), `Standard library` (one component per
  module) and `Runtime`.
- **String literals.** NimStringV1 (`TGenericSeq` + characters) and
  NimStringV2 (`NimStrPayload` + characters, and the `NimStringV2 {len, p}`
  constants that point at it) are found by their header word, which carries
  `NIM_STRLIT_FLAG` (bit 62 of a 64-bit `NI`, bit 30 of a 32-bit one), in
  either byte order. Each literal gets its header type, a character array and
  a `nimstr_<text>` label. Optionally the decompiler shows the text where code
  takes a literal's address (see `stringRecognizer`).
- **Type information.** Nim 1.6 ARC/ORC type chains
  (`|unknown.main.Dog:ObjectType|unknown.main.Animal:ObjectType|RootObj|`) are
  labelled `nimrtti_<type>` and commented with the inheritance chain; Nim 2
  `-d:nimTypeNames` records are typed as `TNimTypeV2` and named; refc
  `TNimType` records are typed and commented with the type their symbol
  spells (`NTIdog58objecttype__...` -> `dog:objecttype`).
- **Source paths.** The `.nim` paths a build left behind (debug builds keep
  the full path of every module) are listed, and the location of the standard
  library gives the exact compiler version.
- **Report and export.** A Markdown report (evidence, build hints, modules,
  type information, source paths, string literals) and a JSON export of
  everything.

## Usage

| Command | What it does |
|---|---|
| `Plugins > Nim Recover > Recover All` | Everything below that changes the view. |
| `Plugins > Nim Recover > Rename Functions` | Demangles the Nim function names to `module::name`. |
| `Plugins > Nim Recover > Group Functions into Components` | Groups the Nim functions by package and module. |
| `Plugins > Nim Recover > Define String Literals` | Types and labels the string literals and NimStringV2 constants. |
| `Plugins > Nim Recover > Label Type Information` | Labels the type names and types the type information records. |
| `Plugins > Nim Recover > Show Report (No Changes)` | Detects Nim and reports what was found without changing the view. |
| `Plugins > Nim Recover > Export Analysis...` | Saves the demangled symbols, modules, strings, type names and source paths as JSON. |
| `Plugins > Nim Recover > Demangle Name...` | Demangles one name you type (uses the decoding style of the current view once analyzed). |
| `Plugins > Nim Recover > Remove Nim Components` | Removes the `Nim` component tree. |

Notes:

- Commands that read the whole view
  (all except Demangle Name... and Remove Nim Components) run as background
  tasks with progress and Cancel. The renames, data types and labels of one
  command are a single undo step; cancelling while they are applied undoes
  them. Components are created after that step and are removed with Remove
  Nim Components.
- The analysis of a view is kept for the session, so a second command does
  not analyze the view again (unless `maxStrings` was raised after a string
  literal scan that stopped at the old limit).
- A view that is not detected as a Nim binary is not changed (the report is
  still shown); turn off `requireDetection` to apply what was found anyway.
- Running a command twice changes nothing the second time.

Settings:

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `nim_recover.renameFunctions` | Rename functions | true | Rename Nim functions to `module::name`. |
| `nim_recover.createComponents` | Group functions into components | true | Group the functions into components. |
| `nim_recover.defineStrings` | Define string literals | true | Type and label the string literals and NimStringV2 constants. |
| `nim_recover.labelTypes` | Label type information | true | Label type names and type the TNimType/TNimTypeV2 records. |
| `nim_recover.comments` | Comment type names | true | Comment labelled type information with its type or inheritance chain. |
| `nim_recover.requireDetection` | Only change Nim binaries | true | Only change views detected as Nim binaries. |
| `nim_recover.maxStrings` | Maximum string literals | 200000 | Stop after this many string literals (0 disables the scan). |
| `nim_recover.showReport` | Show report | true | Show the report after a command that changes the view. |
| `nim_recover.autoRun` | Run automatically | false | Run Recover All when the initial analysis of a newly opened Nim binary finishes. |
| `nim_recover.stringRecognizer` | Show Nim strings in decompiled code | false | Register a decompiler string recognizer for Nim literals (takes effect after a restart; Python recognizers run for every constant, so leave it off for very large binaries). |

### Scripting

After a command that changed the view, a summary is stored in the view
metadata:

```python
info = bv.query_metadata("nim_recover.state")
info["is_nim"], info["nim_version"], info["version_range"], info["memory"], info["backend"]
```

Keys: `format` (`"nim-recover-state"`), `version` (the layout of the summary,
currently `1`), `is_nim`, `score`, `nim_version`, `version_range`, `memory`,
`backend`, `symbols`, `modules`, `strings`, `string_kind`, `type_chains`,
`type_infos`, `decoded`, and `strings_truncated`, `type_chains_truncated`,
`type_infos_truncated` (true when a cap of the scan, or of the bytes read from
the view, may have cut the count before them short, so the count is a lower
bound; a summary stored before these keys existed does not have them, and they
stay absent, meaning unknown, while that summary's counts are kept). Version 1.0.0 stored the same summary without
`format` and `version` under the key `nim_recover`. Such a database keeps its
state: the plugin reads the old summary as version 0 and carries it over to
the current layout, a view with either key counts as recovered for
`autoRun`, and the next command that changes the view stores its summary
under `nim_recover.state`. Data under these keys that cannot be read is
ignored without an error.

The analysis in `nim_recover.core` uses only the Python standard library and
works without Binary Ninja:

```python
from nim_recover.core.demangle import demangle

symbol = demangle("helperProc__libZutil50_u4")
symbol.name, symbol.module.path, symbol.qualified     # ('helperProc', 'lib/util2', 'util2::helperProc')
```

`nim_recover.core.recover.analyze(image, symbols)` runs the whole analysis on
a `MemoryImage` of the data sections and a list of `SymbolInput`.

## Limitations

- Stripped binaries have no procedure names to demangle; detection, string
  literals, type information and source paths still work.
- Optimised builds fold short string literals into the code (the bytes are
  stored by instructions, not kept in data), so only the literals that exist
  as objects in data are found.
- Nim 2 keeps type names only with `-d:nimTypeNames`. Nim 1.6 ARC/ORC fills
  its `TNimTypeV2` records at run time, so the type chains are labelled but
  not linked to the record that uses them.
- Some mangled names have more than one reading (`dataeq_` could be `data=`
  or `d@a=`); the reading a Nim programmer would write is chosen (operators,
  setters, `=`/`:` prefixes). From Nim 2.2 on a digit run in a module name
  can be digits or character codes, and the more plausible reading is chosen.
- `--debugger:native` names spell only the owning module or routine; the
  directory of a module that nothing else names is not known.
- The string layout of Nim 2.4's experimental `-d:nimsso` is not supported,
  nor are the `name_i<n>` names of shared generic instances that only the
  experimental NIFC backend writes.
- MSVC-mangled names are demangled to their name and scopes (not their
  parameters). Builds made with MSVC or Clang, and Mach-O binaries, are not
  part of the test fixtures.
- On 32-bit builds string literals of 16 MiB or more are not found (on
  64-bit builds the limit is 64 MiB).

## Prior art

This extension builds on the work of others, with sincere thanks to their
authors. The tools below cover this ground for IDA Pro, Ghidra and
standalone use; Nim Recover is only a modest, partial helper for Binary Ninja
users that follows the same public material.

- [nimfilt](https://github.com/eset/nimfilt) by ESET (BSD-2-Clause license)
  demangles Nim names, groups functions by package and types Nim strings in
  IDA Pro and Ghidra. Its approach and its explanation of the naming rules in
  `compiler/msgs.nim` and `compiler/ccgtypes.nim` were a valuable guide while
  this extension was written.
- [Nim-IDA-FLIRT-Generator](https://github.com/Cisco-Talos/Nim-IDA-FLIRT-Generator)
  by Cisco Talos (Apache-2.0 license) builds IDA FLIRT signatures for the Nim
  runtime, which helps with stripped Nim binaries.
- [nimrod](https://github.com/ATRAPSLLC/nimrod) by ATRAPS LLC (Apache-2.0
  license) is a Rust library that detects Nim binaries and recovers their
  names, strings, type information and build details.

No code from these projects is used; this implementation follows the public
Nim compiler sources and documentation of the
[Nim project](https://github.com/nim-lang/Nim) (MIT license), to which the
naming rules, string layouts and type information formats belong, and the
public Itanium C++ ABI specification for the C++ names of `nim cpp` builds.
This extension is not affiliated with or endorsed by ESET, Cisco Talos,
ATRAPS LLC or the Nim project.

## Development

The core in `nim_recover/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest
python -m pytest tests/
```

The tests run against 28 fixtures reduced from real builds by Nim 1.6.20,
2.0.16, 2.2.10 and 2.4.2 (refc and ARC/ORC, C and C++ backends, x86-64 and
x86 ELF, x86-64 PE, release, debug, `--debugger:native` and `nimTypeNames`
variants). Their expectations come from the generated C of each build. A
fixture keeps only what the Nim compiler generated from the test program and
the MIT-licensed part of the Nim standard library: the bytes and symbols of
the C runtime and the other linked libraries are removed and build paths are
replaced (`tests/data/nim-src/sanitize.py`, checked by the tests); see
`tests/data/PROVENANCE.md` for how they were made.

`tests/test_fake_api_conformance.py` checks the fake API against the real
Binary Ninja Python API sources (parsed, never imported, so no license is
needed). It looks in the default installation folders and is skipped when no
installation is found, as on CI; set `BN_PYTHON_API` to the directory that
contains `binaryninja/` to point it at a specific installation:

```
BN_PYTHON_API="/opt/binaryninja/python" python -m pytest tests/
```

Optional environment variables of the tests:

| Variable | Effect |
|---|---|
| `BN_PYTHON_API` | Directory that contains `binaryninja/`: the Python API sources the fake API is checked against (default: the usual installation folders; the check is skipped when none is found). |
| `NIM_RECOVER_PERF` | `1` enables every wall-clock bound in `tests/test_core_hostile.py`: the benchmark that checks that scanning a 64 MiB region does not hold the interpreter for more than 0.25 s at a time, the time limits of the pathological-input cases (they run in a worker thread and fail when it does not finish in time), and the elapsed-time checks of `test_describe_value_of_a_large_binary_literal` and `test_long_printable_runs_are_scanned_in_linear_time`. By default these cases run without a clock limit and check only their results. |

Coverage of the core (line and branch, at least 90% on CI):

```
python -m pip install "coverage[toml]"
python -m coverage run -m pytest tests/ && python -m coverage report
```

## License

The name decoding in `nim_recover/core` was written from the Nim compiler's
sources, and the test fixtures contain data that the Nim compiler generated
from its standard library. The Nim project is distributed under the MIT
license, Copyright (C) 2006-2026 Andreas Rumpf; its full notice is in
`tests/data/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
