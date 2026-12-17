# Architecture

[Docs index](README.md) · [English README](../README.md) · [中文 README](../README_CN.md)

`libc_tool` is a Python package (`libctool`) plus an optional native core written in
C++23 and built with [mcpp](https://github.com/mcpp-community/mcpp). The Python code owns
CLI parsing, matching, downloads, patch planning and Docker generation; the native
core only accelerates four inner loops. Every native call has a pure-Python
equivalent, so a checkout without a built core remains fully functional.

## Package layout

| Path | Role |
| --- | --- |
| `bin/libc_tool` | Repository launcher. Adds the checkout root to `sys.path` and calls `libctool.cli.main`. |
| `libctool/__main__.py` | Enables `python3 -m libctool`. |
| `libctool/cli.py` | Argument parser, alias/prefix resolution, dispatch to one `command_func` per subcommand. |
| `libctool/commands/` | One module per subcommand: `cmd_find.py`, `cmd_download.py`, `cmd_patch.py`, `cmd_docker.py`, `cmd_restore.py`, `cmd_doctor.py`, `cmd_rebuild_index.py`, `cmd_clear_cache.py`, `cmd_core_info.py`. |
| `libctool/core/` | Reusable logic: ELF analysis, index cache, matching, ABI validation, downloading, patching, cache and path handling. No argv parsing. |
| `libctool/ui/` | Terminal interaction helpers: `args.py` (validation, pwntools gate), `selector.py` and `libc_select.py` (interactive selection). |
| `libctool/docker/` | Docker deployment layer: template profiles, labels, render, bundle assembly, compose/docker invocation, port mapping, managed-resource selection. |
| `libctool/compat.py` | Import shim for pwntools, logging and text helpers shared by both layers. |
| `cpp/` | Native core sources and build description. |

`pyproject.toml` declares the console script `libc-tool = libctool.cli:main`. The three
entry forms (`libc-tool <cmd>`, `python3 -m libctool <cmd>`, `./bin/libc_tool <cmd>`)
converge on `cli.main()`.

`cli.py` fixes the command set (`find`, `download`, `patch`, `docker`, `restore`,
`doctor`, `rebuild-index`, `clear-cache`, `core-info`, `capabilities`), expands the aliases in
`supported_cli_command_aliases()`, and accepts any unambiguous command prefix.
`build_cli_parser()` attaches `command_func=run_*_command` to each subparser, and
`main()` calls it with `(args, parser)`. `capabilities` is derived from the live parser and aliases rather than a separate hard-coded table.

## Layering

```mermaid
flowchart TD
    CLI["libctool/cli.py<br/>parse + dispatch"]
    CMD["libctool/commands/*<br/>one run_*_command per subcommand"]
    CORE["libctool/core/*<br/>index, match, elf, abi, repo, download, patch"]
    UI["libctool/ui/*<br/>validation + interactive selection"]
    DOCKER["libctool/docker/*<br/>templates, bundle, compose"]
    NATIVE["native core<br/>cpp/src/*.cppm -> libc_tool_core"]
    TOOLS["external tools<br/>readelf, objdump, strings, patchelf, eu-unstrip, ar"]

    CLI --> CMD
    CMD --> CORE
    CMD --> UI
    CMD --> DOCKER
    CORE --> NATIVE
    CORE --> TOOLS
    DOCKER --> TOOLS
```

`commands/` imports concrete `core/` modules directly (for example `cmd_find.py`
imports `..core.match.auto_find_libc`); `core/` never imports `cli.py` or a command
module. This keeps the library usable from tests and from the Docker layer without
going through argument parsing.

## Native core

The native core is C++23 modules, not Rust. Sources live in `cpp/src/` (`main.cpp`
plus `abi.cppm`, `cli.cppm`, `digest.cppm`, `elf.cppm`, `index.cppm`, `json.cppm`,
`packages.cppm`); `cpp/mcpp.toml` declares package `libc_tool_core` version `0.2.0`;
the produced executable is `libc_tool_core`. `main.cpp` forwards argv to
`libctool::cli::run`, which dispatches the four subcommands.

### Legacy naming

Python still calls `run_rust_core()` and `find_rust_core_binary()` in
`libctool/core/proc.py`, and `libctool/core/index.py` still has
`build_index_cache_with_rust()`. These names are historical: an earlier native core
was implemented in Rust, and when it was replaced by the C++23 build the command
surface and JSON output were kept unchanged. Read every `*_rust_*` identifier as
"native core". No Rust source or build system exists in the repository.

### Subcommand contract

All four are invoked as `libc_tool_core <subcommand> [args]`, receive bulk input on
stdin, write results to stdout, and use the exit code for success/failure.
`run_rust_core()` returns stdout as `str`, or `None` on missing binary, non-zero exit,
timeout or spawn error.

| Subcommand | Arguments | stdin | stdout | Python caller |
| --- | --- | --- | --- | --- |
| `inspect-elf <path>` | ELF path | empty | one JSON object: `build_id`, `arch`, `has_dynamic`, `has_debug`, `needed` | `libctool/core/proc.py:inspect_elf_fast` (5 s timeout) |
| `extract-abi-tokens [PREFIX...]` | optional prefixes | text to scan | one ABI token per line | `libctool/core/abi.py:extract_abi_version_tokens` |
| `filter-package-urls <repo_root> <arch> <package_csv> [version] [filename]` | repository root, Debian arch, comma-separated package names, optional version and filename filters | Packages control entries | one JSON metadata object (or URL) per line | `libctool/core/repo.py` package index lookup (10 s timeout) |
| `build-index <db_path> <schema_version> <common_symbol_csv>` | database directory, schema version, symbol list | empty | the complete index cache JSON | `libctool/core/index.py:build_index_cache_with_rust` (120 s timeout) |

`inspect_elf_fast` caches results per `(absolute path, mtime_ns, size)`. An
`inspect-elf` failure returns `None`, and the caller then uses the `readelf`/`objdump`
path. `build_index_cache_with_rust` validates the returned schema too, with
`index_cache_is_compatible()`; an incompatible document falls back to the Python
builder. In that fallback the Python builder runs with up to
`INDEX_BUILD_MAX_WORKERS` workers.

### Locating the binary

`find_rust_core_binary()` searches in this order, returning the first executable
regular file:

1. `$LIBC_TOOL_CORE`
2. `<PROJECT_ROOT>/libc_tool_core`
3. `<PROJECT_ROOT>/cpp/target/release/libc_tool_core`
4. `<cwd>/cpp/target/release/libc_tool_core`
5. `<PROJECT_ROOT>/cpp/target/*/*/bin/libc_tool_core` and the same glob under the
   current directory, ordering release builds first by reading
   `result.json` → `data.configuration.profile`
6. `libc_tool_core` on `PATH`

`PROJECT_ROOT` is the checkout root when running from a source tree and the
site-packages directory for an installed package (see `libctool/core/paths.py`).
The glob paths match mcpp's `<target>/<hash>/bin/` output layout.

Build with:

```sh
cd cpp && mcpp build --release
```

### Why the release profile matters

mcpp keeps dev and release outputs in sibling hash directories whose names do not
state the profile, so `find_rust_core_binary()` ranks candidates by reading
`result.json`. Building the index for a 686-libc database took 0.38 s with the
release build and 46.8 s with the dev profile (`-O0`) on a 14-core machine, about
60x slower. The lookup ranking exists to avoid silently picking that dev binary.

## Reporting, isolation, and native probing

`libctool/core/report.py` owns a per-invocation ContextVar report with command data,
effects, diagnostics, and tool/core metadata. `machine_streams()` isolates machine
output by redirecting fd 1 to stderr (and stdin to `/dev/null` for agent sessions)
while the final envelope is emitted through the preserved stdout descriptor. Human
mode keeps ordinary logs and formatting.

`run_native_core()` performs a `--protocol-version` handshake before every first use
of a core path and reports structured `CoreInvocation` results. Reasons are limited to
`missing`, `protocol_unavailable`, `spawn_failed`, `timeout`, `nonzero`, and
`invalid_output`; failures record a `CORE_FALLBACK` warning and continue with the
pure-Python path. `core-info` and `doctor` expose `mode`, `path`, `profile`, `protocol`,
and fallback `reasons`. `--protocol-version` prints exactly
`{"kind":"libc_tool_core.protocol","schemaVersion":1}` and exits 0.

## Fallback semantics

The native core is optional. `find_rust_core_binary()` returns `None` when no
candidate is executable; every call site then runs its pure-Python implementation:

- `inspect-elf` → `readelf`-based inspection in `libctool/core/elf.py`
- `extract-abi-tokens` → `ABI_VERSION_TOKEN_RE` scan in `libctool/core/abi.py`
- `filter-package-urls` → control-entry parsing in `libctool/core/repo.py`
- `build-index` → parallel Python index builder in `libctool/core/index.py`

Results and observable behaviour are the same; only speed differs. `core-info`
reports the resolved path, or a warning that the Python fallback will be used.

## Data flow of one command: `find`

1. `cli.main()` resolves the command and calls `run_find_command(args, parser)`.
2. `run_find_command` calls `ensure_pwntools_loaded()`, rejects a negative
   `--candidate-limit`, and validates the ELF path.
3. `libctool/core/match.py:auto_find_libc()` calls `ensure_index_cache()`.
4. `ensure_index_cache()` loads `LIBC_INDEX_CACHE` and checks the schema version
   (`CACHE_SCHEMA_VERSION = 6`) plus freshness: the cache mtime must be at least the
   newest mtime among `db/*.so`, `db/*.symbols`, `db/*.info`, `db/*.url`. A missing,
   incompatible or stale cache triggers `rebuild_index_cache(force=True)` and prints
   a one-line notice.
5. The matcher tries SHA1 exact match, Build ID (prefix) match, symbol-address match
   filtered by arch, then version-based candidates; results are ranked and truncated
   to `--candidate-limit`.
6. Candidate lines are written to the terminal through `core/output.py` helpers
   (stderr styling) while the result list is returned to the caller. Interactive
   consumers such as `download` and `patch` reuse the same matcher and add selection
   and download steps; `find` itself does not modify the ELF.

## State locations

| State | Location |
| --- | --- |
| Index cache | `<LIBC_DB_PATH>/.index_cache.json`; override `LIBC_TOOL_INDEX_CACHE` |
| libc-database checkout | `LIBC_TOOL_DB_PATH`, else `<repo>/../libc-database/db`, else `~/CtfTools/libc-database/db` |
| pwntools download cache | `LIBC_TOOL_CACHE_DIR`, else pwntools' cache dir (`$XDG_CACHE_HOME/.pwntools-cache-<major>.<minor>` with `/tmp`, `./.cache`, `~/.cache` fallbacks); tool-owned entries `libc_tool_extra_libs`, `libc_tool_repo_index`, `libcdb_libs`, `libcdb_dbg`, `libcdb` |
| Docker deploy directory | `<elf dir>/.libc_tool_docker_<safe name>`; override `--deploy-dir` (generated `debug.sh` exports `LIBC_TOOL_DEPLOY_DIR` for its own scripts) |
| Patch artifacts | `<elf>.bak`, `<elf>.libc_tool.patch.json`, isolated runtime `<runtime_dir>.libc_tool_patched` |
| Downloaded runtime | `<input dir>/libc_dir` by default (`--output-dir`), optional debug symbols under `debug/` |
| glibc source | `<elf dir>/glibc-src` when `--src` is used |

Templates come from `deploy_pwn_template/` in a checkout, or from
`libctool/templates/` in a wheel; `LIBC_TOOL_TEMPLATE_ROOT` overrides both.
`tools/sync_templates.py` copies the text assets into the package, leaving the
prebuilt x86-64 binaries in the checkout.
