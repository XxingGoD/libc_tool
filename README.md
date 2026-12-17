# libc_tool

**English** · [简体中文](README_CN.md)

Linux PWN environment preparation and deployment tool.

Given a challenge binary, libc_tool works out which libc it ran against, fetches that libc and its
loader with debug symbols, resolves the shared libraries the binary needs, and can patch the ELF or
generate a Docker deployment for it. Matching works offline against a local
[libc-database](https://github.com/niklasb/libc-database) checkout.

## Contents

- [Introduction](#introduction)
- [Features](#features)
- [Workflow](#workflow)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Documentation](#documentation)
- [Project Structure](#project-structure)
- [Development](#development)
- [Testing](#testing)
- [Limitations](#limitations)
- [License](#license)

## Introduction

A PWN challenge ships a binary but rarely the libc it was built against. Finding the right one
decides whether `system` lands at the offset your exploit expects.

libc_tool automates the surrounding work:

- Identifies candidate libcs from build-id, symbol addresses, architecture, and version signals
  extracted from the binary.
- Downloads the libc, loader, and debug symbols, then fills in every `DT_NEEDED` dependency.
- Checks C++ runtime ABI requirements (`GLIBCXX_*`, `CXXABI_*`, `GCC_*`) so a newer host library is
  not copied in by mistake.
- Patches the ELF to use the downloaded runtime, with a backup and a manifest that `restore` verifies.
- Generates a Docker deployment from a template and can attach gdbserver for live debugging.

It does not bundle a libc database. You point it at an existing libc-database checkout, or let
`install.sh` clone one. It has no relationship with glibc-all-in-one; nothing in this repository
uses it.

## Features

| Area | What it does |
|---|---|
| ELF analysis | build-id, architecture, `DT_NEEDED`, `.comment` GCC version, symbol versions |
| libc matching | SHA1, build-id, symbol addresses, ranked by version / distro / arch |
| Runtime download | libc + loader + debug symbols, merged with `eu-unstrip` |
| Dependencies | `DT_NEEDED` resolution, soname to Debian/Ubuntu package mapping |
| ABI checks | `libstdc++.so.6` and `libgcc_s.so.1` version requirements |
| ELF patching | `rpath` or `replace-needed`, backup and manifest, verifiable `restore` |
| Docker | generated deploy directory from a template, compose lifecycle, port conflict handling |
| Debugging | `debug.gdb` / `debug.sh`, gdbserver on a loopback port, optional glibc source |
| Offline library | `LibcSearcher` / `LeakReader` for use inside an exploit script |
| Native core | optional C++23 module build for ELF parsing, ABI token scanning, package filtering, index building |

## Workflow

The full pipeline is longer than any single command. Each entry point stops at a different stage:

```mermaid
flowchart TD
    A[Target ELF] --> B[Analyze ELF<br/>build-id, arch, .comment,<br/>DT_NEEDED, symbol versions]

    B --> C{where does the runtime come from}
    C -->|find| D[Match against index<br/>sha1 → build-id → symbols → rank]
    D --> E[Print ranked candidates]

    C -->|--dir, --prefer-local| I
    C -->|download, patch, docker| F[Match against index]
    F --> G[Download libc + loader<br/>+ debug symbols]
    G --> H[Resolve DT_NEEDED<br/>check GLIBCXX / CXXABI / GCC]
    H --> I[Validate runtime directory]

    I -->|download| J[Write libc_dir]
    I -->|patch| K[Copy runtime, patchelf,<br/>backup + manifest]
    I -->|docker| L[Bundle, render template,<br/>Dockerfile + compose]

    L -->|--gdbserver| M[debug.gdb / debug.sh<br/>loopback gdb port]
```

`find` stops after matching. `download`, `patch`, and `docker` build a runtime directory first; with
`--dir` or a successful `--prefer-local`, they skip matching and downloading entirely, and
`download ./libc.so` starts from the given libc with nothing to match. `patch` then modifies a copy
of the ELF, while `docker` leaves the ELF untouched and bundles it. `--gdbserver` only applies to
`docker`.

`restore` is out-of-band: it reads the patch manifest and reverts the ELF. `doctor`, `rebuild-index`,
`clear-cache`, and `core-info` only inspect or maintain local state.

## Requirements

- Linux, Python 3.9 or newer.
- `pwntools` (installed with the package).
- `readelf`, `objdump`, `strings` from binutils.
- `patchelf` for `patch`.
- `eu-unstrip` from elfutils, for merging debug symbols.
- `ar` or the `unix_ar` module, for `.deb` extraction.
- Optional: `docker compose` for deployments, `zstandard` for `data.tar.zst`, and
  [mcpp](https://github.com/mcpp-community/mcpp) to build the native core.

## Installation

```bash
pip install .
libc-tool --help
```

`.deb` packages compressed with zstd need the extra:

```bash
pip install .[zstd]
```

For a machine that also needs the system tools and a libc database, use the installer:

```bash
bash install.sh
```

It installs packages for the detected distribution, creates a virtualenv at
`~/.local/share/libc-tool/venv`, links the entry point into `~/.local/bin`, and clones
libc-database through `https://gh-proxy.com/` before running `./get ubuntu`. Package-manager and
pip output is written to `~/.cache/libctool/install/*.log`; the terminal shows one progress line
per step. That sync writes its
own verbose output to `~/.cache/libctool/dbsync.log` and shows a progress bar instead.

Useful flags: `--with-core` builds the native core, `--without-db` skips libc-database,
`--db-categories "ubuntu kali"` changes what gets synced, `--no-db-proxy` clones GitHub directly.

Running from a checkout without installing:

```bash
python3 -m libctool <command>
./bin/libc_tool <command>
```

## Quick Start

```sh
libc-tool capabilities --json
libc-tool find ./chall
libc-tool find ./chall --json
libc-tool patch ./chall --candidate-index 0
libc-tool restore ./chall
```

`--json` and `--agent` produce one machine-readable envelope on stdout and never prompt; ordinary terminals retain interactive selection. `-y` only selects the recommended candidate and confirms later prompts; it does not authorize deleting every Docker resource—use `docker --destroy --all -y` explicitly.

Match a binary against the local database:

```bash
libc-tool find ./pwn
```

The output lists candidates by score, with the recommended one marked. It reports the target glibc
and the inferred distribution:

```
[*] 目标 GLIBC: 2.43, 目标发行版: Ubuntu 26.04 (inferred from GCC 16.2.1), 目标架构: amd64
[+] 找到 6 个候选 libc（按匹配度排序），当前显示 1 个:
[*] [0] libc6_2.43-2ubuntu2_amd64.so
[*]     匹配度: 312, 原因: potential_match, exact_glibc_2.43, symbols_9, ubuntu_preferred, grouped_variants_2
[*]     子版本: 2 个，可使用 --all-variants 查看全部
[*]     >>> 推荐 <<<
```

The tool's own log lines are Chinese; the sample above is verbatim output.

Then download the runtime and patch the binary in one step each:

```bash
libc-tool download -y ./pwn     # writes ./libc_dir
libc-tool patch -y ./pwn        # writes ./pwn.bak and a patch manifest
```

`-y` accepts the recommended candidate without a prompt. Without it, an interactive terminal gets a
TUI selector.

Generate a Docker deployment:

```bash
libc-tool docker -y ./pwn
```

This writes `.libc_tool_docker_pwn/` next to the binary and starts it on host port `10001`. To only
write the files:

```bash
libc-tool docker -y --generate-only ./pwn
```

Add `--gdbserver` to map a loopback gdb port, then run the generated `debug.sh` after connecting to
the service port.

## CLI Reference

| Command | Purpose |
|---|---|
| `find` | Rank candidate libcs for an ELF |
| `download` | Fetch libc, loader, debug symbols, and missing dependencies |
| `patch` | Point the ELF at a runtime directory and rewrite its interpreter/RPATH |
| `docker` | Generate or run a Docker deployment; `--down` / `--destroy` manage it |
| `restore` | Revert a patched ELF from its backup |
| `doctor` | Check local tools, database, and network |
| `rebuild-index` | Rebuild the libc index cache |
| `clear-cache` | Remove tool-owned caches |
| `core-info` | Report whether the native core is in use |

Fixed aliases: `f`, `dl`/`dlo`, `pt`/`p`, `dk`, `rs`/`r`, `dr`/`do`, `reb`, `cc`, `ci`.
Any unique command prefix also works, for example `libc-tool pat ./pwn` or `libc-tool cle`.
An ambiguous prefix prints the matches and exits 1.

Full details for every flag, default, and side effect: [docs/cli-reference.md](docs/cli-reference.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/installation.md](docs/installation.md) | install paths, system dependencies, libc-database setup, environment variables, mirrors |
| [docs/libc-detection.md](docs/libc-detection.md) | ELF signals, index cache, match order, candidate ranking |
| [docs/runtime-dependencies.md](docs/runtime-dependencies.md) | download chain, `DT_NEEDED`, soname mapping, ABI validation, package integrity |
| [docs/patching.md](docs/patching.md) | `rpath` vs `replace-needed`, patch artifacts, restore checks |
| [docs/docker-deployment.md](docs/docker-deployment.md) | templates, bundle layout, ports, container lifecycle |
| [docs/remote-debugging.md](docs/remote-debugging.md) | gdbserver, `debug.gdb`, `debug.sh`, source-level debugging |
| [docs/library-usage.md](docs/library-usage.md) | using `LibcSearcher` and `LeakReader` from an exploit script |
| [docs/cli-reference.md](docs/cli-reference.md) | every command, argument, default, and side effect |
| [docs/architecture.md](docs/architecture.md) | Python package layout, native core, cache locations |

A bilingual index of these pages lives in [docs/README.md](docs/README.md) (English page, Chinese summary).

## Project Structure

```
bin/libc_tool           entry point for checkouts
install.sh              one-shot installer
pyproject.toml          packaging (console script: libc-tool)
cpp/                    native core, C++23 modules, mcpp build
    mcpp.toml
    src/{cli,elf,index,packages,abi,digest,json}.cppm
libctool/
    cli.py              command parsing, aliases, prefix resolution
    commands/           one module per subcommand
    core/               ELF, matching, download, patch, cache, paths
    ui/                 selector and terminal output
    docker/             templates, rendering, bundle, ports, lifecycle
    templates/          text-only template copy shipped in the wheel
deploy_pwn_template/    full templates, including prebuilt x86-64 binaries
tools/sync_templates.py keeps libctool/templates in sync with deploy_pwn_template
tests/                  unit tests, docker smoke test, container matrix
```

## Development

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v -p 'test_*.py'
bash tests/docker_smoke/run_smoke.sh
```

Build the native core when working on `cpp/`:

```bash
curl -fsSL https://raw.githubusercontent.com/openxlings/xlings/main/tools/other/quick_install.sh | bash
xlings install mcpp -y
cd cpp && mcpp build --release
```

`mcpp build` defaults to a dev profile, which is roughly 60x slower for index building; always pass
`--release` when measuring or using the core. The Python package remains fully functional without
the core.

After editing `deploy_pwn_template/`, refresh the bundled copy:

```bash
python3 tools/sync_templates.py            # copy
python3 tools/sync_templates.py --check    # CI uses this
```

Adding a subcommand: create `libctool/commands/cmd_<name>.py` with `run_<name>_command(args, parser)`
and register it in `libctool/cli.py:build_cli_parser`.

## Testing

```sh
python3 -m compileall -q libctool bin/libc_tool
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 tools/sync_templates.py --check
```

| Suite | Command | Scope |
|---|---|---|
| Unit tests | `python3 -m unittest discover -s tests -p "test_*.py" -v -p 'test_*.py'` | parsing, cache, matching, patch manifests, dbsync, templates |
| Docker smoke | `bash tests/docker_smoke/run_smoke.sh` | builds a minimal ELF, extracts host libc, verifies `--generate-only` and `--gdbserver` output |
| Container matrix | `bash tests/container/run_matrix.sh` | runs the installer in real distributions and verifies the result |

The container matrix covers `ubuntu:26.04`, `ubuntu:24.04`, `debian:latest`, `fedora:latest`,
`archlinux:latest`, and `kalilinux/kali-rolling`. Each image checks `--help`, offline `doctor`, core
status, a mini libc database built from the image's own libc, `find`, and `docker --generate-only`.

```bash
bash tests/container/run_matrix.sh --with-core   # also build the native core
bash tests/container/run_matrix.sh --with-db     # also sync libc-database
bash tests/container/run_matrix.sh --keep        # keep containers for inspection
```

## Limitations

- Matching requires a local libc-database checkout. No database ships with the package.
- Downloads target Debian and Ubuntu repositories only.
- The prebuilt binaries in the deployment templates (xinetd, ynetd, patchelf) are x86-64 and stay in
  the repository, not in the wheel.
- Docker features require `docker compose`; gdbserver debugging requires gdb on the host.
- Source-level debugging covers glibc only, and only when the matching source package is available.
- The native core is optional. Without it, everything still works, but index building and ELF parsing
  run in Python.

## License

Apache-2.0, as declared in `pyproject.toml`. The repository does not currently include a `LICENSE`
file.
