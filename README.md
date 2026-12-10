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
Ninja does not decode Nim names or literals by itself, and the existing Nim
tooling targets IDA Pro, Ghidra or standalone use (see [Prior art and credits](#prior-art-and-credits)). This
extension brings the same kind of recovery to Binary Ninja, so the project's
own code stands out from the runtime.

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
- **Demangling** of every Nim naming scheme, following the compiler sources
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
  raw name. Names you gave and names from debug information are kept.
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
| Recover All | Everything below that changes the view. |
| Rename Functions | Demangles the Nim function names to `module::name`. |
| Group Functions into Components | Groups the Nim functions by package and module. |
| Define String Literals | Types and labels the string literals and NimStringV2 constants. |
| Label Type Information | Labels the type names and types the type information records. |
| Show Report (No Changes) | Detects Nim and reports what was found without changing the view. |
| Export Analysis... | Saves the demangled symbols, modules, strings, type names and source paths as JSON. |
| Demangle Name... | Demangles one name you type (uses the decoding style of the current view once analyzed). |
| Remove Nim Components | Removes the `Nim` component tree. |

Notes:

- Every command runs as a background task with progress and Cancel. The
  renames, data types and labels of one command are a single undo step;
  cancelling while they are applied undoes them. Components are created after
  that step and are removed with Remove Nim Components.
- The analysis of a view is kept for the session, so a second command does
  not analyze the view again.
- A view that is not detected as a Nim binary is not changed (the report is
  still shown); turn off `requireDetection` to apply what was found anyway.
- Running a command twice changes nothing the second time.

Settings:

| Setting | Default | Meaning |
|---|---|---|
| `nim_recover.renameFunctions` | true | Rename Nim functions to `module::name`. |
| `nim_recover.createComponents` | true | Group the functions into components. |
| `nim_recover.defineStrings` | true | Type and label the string literals and NimStringV2 constants. |
| `nim_recover.labelTypes` | true | Label type names and type the TNimType/TNimTypeV2 records. |
| `nim_recover.comments` | true | Comment labelled type information with its type or inheritance chain. |
| `nim_recover.requireDetection` | true | Only change views detected as Nim binaries. |
| `nim_recover.maxStrings` | 200000 | Stop after this many string literals (0 disables the scan). |
| `nim_recover.showReport` | true | Show the report after a command that changes the view. |
| `nim_recover.autoRun` | false | Run Recover All when the initial analysis of a newly opened Nim binary finishes. |
| `nim_recover.stringRecognizer` | false | Register a decompiler string recognizer for Nim literals (takes effect after a restart; Python recognizers run for every constant, so leave it off for very large binaries). |

### Scripting

After a command that changed the view, a summary is stored in the view
metadata:

```python
info = bv.query_metadata("nim_recover")
info["is_nim"], info["nim_version"], info["version_range"], info["memory"], info["backend"]
```

Keys: `is_nim`, `score`, `nim_version`, `version_range`, `memory`, `backend`,
`symbols`, `modules`, `strings`, `string_kind`, `type_chains`, `type_infos`,
`decoded`.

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

## Prior art and credits

[nimfilt](https://github.com/eset/nimfilt) by ESET (BSD-2-Clause) demangles
Nim names, groups functions by package and types Nim strings in IDA Pro and
Ghidra; its approach and its description of the naming rules in
`compiler/msgs.nim` and `compiler/ccgtypes.nim` were a reference for this
extension, which implements the rules independently from the compiler
sources and contains no nimfilt code.
[Nim-IDA-FLIRT-Generator](https://github.com/Cisco-Talos/Nim-IDA-FLIRT-Generator)
by Cisco Talos builds IDA signatures for stripped Nim binaries.
[nimrod](https://github.com/ATRAPSLLC/nimrod) by ATRAPS LLC (Apache-2.0) is
a Rust library that likewise detects Nim binaries and recovers their names,
strings, type information and build details; this extension shares no code
with it. The naming rules come from the
[Nim compiler](https://github.com/nim-lang/Nim) (MIT license).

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
variants). Their expectations come from the generated C of each build; see
`tests/data/PROVENANCE.md` for how they were made.

`tests/test_fake_api_conformance.py` checks the fake API against the real
Binary Ninja Python API sources (parsed, never imported, so no license is
needed). It looks in the default installation folders and is skipped when no
installation is found, as on CI; set `BN_PYTHON_API` to the directory that
contains `binaryninja/` to point it at a specific installation:

```
BN_PYTHON_API="/opt/binaryninja/python" python -m pytest tests/
```

Coverage of the core (line and branch, at least 90% on CI):

```
python -m pip install "coverage[toml]"
python -m coverage run -m pytest tests/ && python -m coverage report
```

## License

MIT, see [LICENSE](LICENSE).

The fixtures contain data of the Nim standard library (MIT license, Copyright
(C) 2006-2026 Andreas Rumpf); see `tests/data/PROVENANCE.md`.
