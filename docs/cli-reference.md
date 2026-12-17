# CLI reference

[Docs index](README.md) · [English README](../README.md) · [中文 README](../README_CN.md)

`libc_tool` is invoked through three equivalent entry points: `libc-tool <command>`, `python3 -m libctool <command>`, and `./bin/libc_tool <command>`. All use `build_cli_parser()` in `libctool/cli.py`; running with no arguments prints the top-level help unless `--json`/`--agent`/`LIBC_TOOL_AGENT=1` requests capabilities.

The command token is resolved before `argparse`: an exact command name is used as is, an exact alias is expanded, any prefix matching exactly one command is accepted (`pat`, `cle`, `cor`), and a prefix matching several commands prints the matches and exits 1. Aliases are exact tokens and are never prefix-matched; only the first argument is resolved.

| Aliases | Command | Aliases | Command |
| --- | --- | --- | --- |
| `f` | `find` | `dl`, `dlo` | `download` |
| `pt`, `p` | `patch` | `dk` | `docker` |
| `rs`, `r` | `restore` | `dr`, `do` | `doctor` |
| `reb`, `ri` | `rebuild-index` | `cc` | `clear-cache` |
| `ci` | `core-info` | | |

## Shared flag groups

These flags are attached to different subcommands as listed below. Dependency flags are repeatable and append to the built-in mappings and checks.

| Group | Flag | Default | Meaning |
| --- | --- | --- | --- |
| candidate | `--all-variants` | off | Show every libc sub-version instead of grouping variants by family. |
| candidate | `--candidate-limit N` | `20` | Maximum candidates shown/selectable; `0` is unlimited; negative values are rejected. |
| candidate | `-y`, `--yes` | off | Select the recommended first candidate automatically, confirm later prompts, and reduce output; does not expand Docker deletion scope. |
| selection | `--candidate-index N` | none | Zero-based candidate index for `download` (ELF input), `patch`, and `docker`; rejected with `-y`, `--dir`, `--libc`, `--prefer-local`, or destructive modes. |
| machine | `--agent`, `--json` | off | Non-interactive machine mode; `--json` emits one JSON envelope on stdout. `LIBC_TOOL_AGENT=1` selects agent mode. |
| dependency | `--extra-needed SONAME` | none | Additional shared-library soname to check and complete. |
| dependency | `--extra-package PACKAGE` | none | Additional Debian/Ubuntu package to download. |
| dependency | `--package-hint SONAME=PACKAGE` | none | Soname-to-package mapping, for example `libssl.so.1.1=libssl1.1`. |
| source | `--src` | off | Also download the matching glibc source package (about 22 MB). |
| source | `--src-dir DIR` | none | Use an existing source tree instead of `<elf dir>/glibc-src`. |
| source | `--src-force` | off | Re-unpack even when the source directory already exists. |

Candidate arguments apply to all four commands. Dependency arguments apply to `download`, `patch`, and `docker`. Source arguments apply to `download` and `docker` only. `--extra-package` is rejected with `--dir` or `--prefer-local`, which do not download.

## find

Rank candidate libc versions for an ELF using the local libc-database checkout.

| Argument | Default | Meaning |
| --- | --- | --- |
| `elf` (positional) | required | Target ELF; must exist and be valid. |
| Candidate arguments | see above | Grouping and display limit; `-y` is accepted but does not change the listing. |

Input: one ELF. Output: a ranked candidate list on stdout; the command reports candidates and does not select one. The ELF is never modified; the command may build and write the index cache when it is missing, incompatible, or stale. Requires pwntools.

Example: `libc-tool find ./chall`

## download

Download a runtime libc set from a libc file, or match an ELF first and download the matching libc.

| Argument | Default | Meaning |
| --- | --- | --- |
| `file` (positional) | required | A libc file or an ELF; an ELF is matched first, then its libc is downloaded. |
| `--elf FILE` | none | Explicit target ELF for dependency completion. |
| `--output-dir DIR` | unset | Output directory; unset means `libc_dir` under the reference ELF's directory (the input ELF, `--elf`, or an ELF found next to the libc), or under `file`'s directory when none is found. |
| Source arguments | see above | Optional glibc source tree. |
| Dependency arguments | see above | Extra sonames, packages, and hints. |
| Candidate arguments | see above | Used only when `file` is an ELF that must be matched. |

Input: an existing libc or ELF. Output: a runtime directory with the libc, loader, resolved `DT_NEEDED` dependencies, and debug symbols when available; `--src` adds a source tree. With only `--src-dir` (no `--src`) the command reports the tree and GDB commands without downloading.

Writes the output directory and download caches; the target ELF is not modified. Fails if it cannot deliver an unstripped libc (`.symtab` or `.debug_info`). Requires pwntools, except for the `--src-dir`-only report.

Example: `libc-tool download ./chall --output-dir ./runtime -y`

## patch

Patch an ELF to use a runtime libc from an existing runtime directory, an explicit libc, or an automatically matched/downloaded candidate.

| Argument | Default | Meaning |
| --- | --- | --- |
| `elf` (positional) | required | Target ELF. |
| `--libc FILE` | none | Explicit `libc.so.6`; a complete sibling runtime is used directly, otherwise the command falls back to downloading. |
| `--dir DIR` | none | Existing runtime directory; no download. Mutually exclusive with `--libc`. |
| `--output-dir DIR` | unset | Download output; unset means `libc_dir` under the ELF's directory. |
| `--patch-mode MODE` | `rpath` | `rpath` or `replace-needed`. |
| `--no-verify` | off | Skip post-patch verification with `loader --list`. |
| `--in-place-runtime` | off | Patch the runtime given by `--dir`/`--libc` in place instead of an isolated copy. |
| Dependency arguments | see above | Extra sonames, packages, and hints. |
| Candidate arguments | see above | Used when a libc must be matched. |

Writes `<elf>.bak`, `<elf>.libc_tool.patch.json`, and patches the ELF interpreter and rpath. By default it copies the source runtime to `<runtime>.libc_tool_patched` and patches only that copy. With `--in-place-runtime` it patches the given runtime after backing it up to `<runtime>.libc_tool_runtime_backup`; the manifest records the managed files. `--dir` requires a runtime that already satisfies the ELF's dependencies. Requires pwntools unless using `--dir` or an already complete runtime next to `--libc`.

Example: `libc-tool patch ./chall --libc ./libc.so.6 -y`

## docker

Generate or start a Docker deployment for an ELF, or manage resources previously created by libc_tool.

| Argument | Default | Meaning |
| --- | --- | --- |
| `elf` (positional) | none | Target ELF; required for generation/startup, optional with `--down`, `--destroy`, or `--deploy-dir`. |
| `--libc FILE` | none | Explicit `libc.so.6`; a complete sibling runtime is used directly, otherwise downloading is attempted. Mutually exclusive with `--dir`. |
| `--dir DIR` | none | Existing runtime directory; no download. Mutually exclusive with `--libc` and `--prefer-local`. |
| `--prefer-local` | off | Prefer a verifiable `libc.so.6` next to the ELF over index matching. Mutually exclusive with `--dir` and `--libc`. |
| `--output-dir DIR` | unset | Download output; unset means `libc_dir` under the ELF's directory. |
| `--challenge-dir DIR` | ELF directory | Host directory mounted at `/challenge`. |
| `--deploy-dir DIR` | `<elf dir>/.libc_tool_docker_<safe name>` | Directory for generated deployment files. |
| `--template NAME` | `ubuntu+socat` | Deploy template name. |
| `--base-image IMAGE` | inferred | Override the base image, for example `ubuntu:22.04`. |
| `--container-name NAME` | auto | Container name, derived from the ELF name and host port by default. |
| `--port PORT` | `10001` | Host port mapped to container port 1337. |
| `--gdbserver` | off | Enable the gdbserver debugging port. |
| `--gdb-port PORT` | `1234` | Host gdbserver port, bound to `127.0.0.1`. |
| `--flag VALUE` | `flag{this_is_a_real_flag}` | Flag content placed in the deployment. |
| `--enable-pow` | off | Enable the template's SHA-256 proof-of-work. |
| `--timeout SECONDS` | `300` | Maximum runtime of the challenge process. |
| `--generate-only` | off | Write the deployment directory without calling Docker. |
| `--no-build` | off | Start without asking `docker compose` to rebuild the image. |
| `--down` | off | Stop the environment for the ELF and delete the generated deploy directory. |
| `--destroy` | off | Also remove images; without an ELF/`--deploy-dir`, select from managed resources. |
| `--all` | off | Only with `--destroy -y`; destroys all managed resources explicitly. |
| Source arguments | see above | Optional glibc source tree. |
| Dependency arguments | see above | Extra sonames, packages, and hints. |
| Candidate arguments | see above | Used when a libc must be matched. |

`--down` cannot be combined with `--destroy`, `--generate-only`, or `--no-build`; `--destroy` also cannot be combined with `--generate-only` or `--no-build`. Without an ELF or `--deploy-dir`, `--destroy` offers managed resources interactively. `--destroy -y` without `--all` is rejected; `--destroy --all -y` explicitly destroys all managed resources.

Writes the deployment directory (`bundle/challenge`, `bundle/runtime`, `Dockerfile`, `docker-compose.yaml`, `debug.gdb`, `debug.sh`, `flag`, deploy marker) and copies the challenge and runtime into the bundle; the target ELF is not patched. Unless `--generate-only` is set, runs `docker compose up -d`. `--down` stops the container and deletes the generated directory; `--destroy` also removes images. Requires `docker compose`, and pwntools unless using `--dir`, a successful `--prefer-local` lookup, or `--down`/`--destroy`.

Example: `libc-tool docker ./chall --gdbserver --port 10001`

## restore

Undo a previous `patch` using `<elf>.bak` and the patch manifest.

| Argument | Default | Meaning |
| --- | --- | --- |
| `elf` (positional) | required | Target ELF. |

Rewrites the ELF from its backup and deletes the backup. With a manifest it verifies the backup hash, current ELF hash, and isolated runtime fingerprint, aborting on a mismatch; it then removes the isolated runtime directory, or restores in-place runtime files from `<runtime>.libc_tool_runtime_backup`, and deletes the manifest. Without a manifest it copies the backup over the ELF and removes the backup.

Example: `libc-tool restore ./chall`

## doctor

Run environment self-checks, including network probes.

| Argument | Default | Meaning |
| --- | --- | --- |
| none | - | No flags. |

Output: a diagnostic report; exits 1 when a required check fails. `LIBC_TOOL_DOCTOR_OFFLINE=1` marks network probes `skipped`, non-required, so the check can pass offline; JSON retains the reason in each check detail.

Example: `libc-tool doctor`

## rebuild-index

Force a rebuild of the libc index cache.

| Argument | Default | Meaning |
| --- | --- | --- |
| none | - | No flags. |

Rewrites the index cache, using the native core when available and the pure-Python implementation otherwise. The libc-database checkout is not modified. Requires pwntools.

Example: `libc-tool rebuild-index`

## clear-cache

Remove caches owned by libc_tool and the pwntools lookup data it populates.

| Argument | Default | Meaning |
| --- | --- | --- |
| none | - | No flags. |

Deletes the pwntools cache entries `libc_tool_extra_libs`, `libc_tool_repo_index`, `libcdb_libs`, `libcdb_dbg`, and `libcdb`, plus the index cache file. Prints each removed path and the total freed size. Does not touch a challenge's `libc_dir`.

Example: `libc-tool clear-cache`

## core-info

Report which native core binary the tool resolves, or warn that the Python fallback will be used.

| Argument | Default | Meaning |
| --- | --- | --- |
| none | - | No flags. |

Output: the resolved core path, or a fallback warning. No files are modified and no network access occurs.

Example: `libc-tool core-info` or `libc-tool core-info --json`

## Machine contract and exit codes

Machine responses are one UTF-8 JSON object on stdout, followed by a newline:

`{schemaVersion: 1, kind: "libc_tool.<command>", kindVersion: 1, ok, exitCode, tool: {name, version, core: {mode,path,profile,protocol,reasons}}, data, effects, diagnostics}`

`capabilities` returns `data.schemaVersion` and `data.commands` with each command's aliases, options (`flags`, `required`, `choices`), and positionals; it does not probe network, database, Docker, or native core. `diagnostics` is a list of `{code, severity, message, suggestions}`; `effects` is a list of `{type, target}` with types such as `file_replaced`, `dir_created`, `dir_removed`, `file_removed`, and `index_cache_written`. Exit codes: 0 success; 1 execution failure; 2 missing decision/usage; 130 interrupted or active cancellation. In non-interactive mode, ambiguous libc selection reports `SELECTION_REQUIRED`; a port conflict reports `PORT_REQUIRED`; a missing Docker target reports `TARGET_REQUIRED`. Only a unique exact SHA1 candidate or an explicit index/`-y` is automatic.

## Effect matrix

"Reads ELF" includes matching, dependency inspection, and patching. "Writes files" excludes the ELF itself.

| Command | Reads ELF | Writes ELF | Writes files | Network | Docker | Requires pwntools |
| --- | --- | --- | --- | --- | --- | --- |
| `find` | yes | no | index cache only | no | no | yes |
| `download` | yes when given an ELF | no | runtime dir, optional source tree, caches | yes | no | yes, except `--src-dir` alone |
| `patch` | yes | yes | `.bak`, manifest, runtime copy, optional download dir | only when downloading | no | yes, except `--dir` or a complete local runtime |
| `docker` | yes for generation | no | deploy dir, bundle, optional runtime/source downloads | only when downloading | yes | yes, except `--dir`, local `--prefer-local` hit, or `--down`/`--destroy` |
| `restore` | yes | yes | deletes backup, manifest, patched runtime copy | no | no | no |
| `doctor` | no | no | no | yes | no | no |
| `rebuild-index` | no | no | index cache | no | no | yes |
| `clear-cache` | no | no | deletes caches | no | no | no |
| `core-info` | no | no | no | no | no | no |
