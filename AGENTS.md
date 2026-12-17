# Repository guidance

## Project boundary
`libc_tool` is a Python CLI and importable library for Linux PWN environment preparation
(ELF analysis, libc matching, runtime downloading, ELF patching, and Docker deployment).
An optional C++23 `cpp/` native core accelerates four inner loops; pure-Python fallbacks
remain functional when it is absent or invalid.

## Sources of truth
- `README.md` / `README_CN.md` — user-facing orientation and quick start.
- `docs/` — detailed CLI, matching, patching, Docker, runtime, and architecture behavior.
- `pyproject.toml` — package metadata, entry point, Python requirement.
- `tests/` — executable behavioral contracts; `tests/test_machine_output.py` and
  `tests/test_core_protocol.py` define the machine protocol surface.

## Layering
`libctool/commands/` -> `libctool/core/`, `libctool/ui/`, `libctool/docker/`.
`core/` must not import the CLI or command layer. `docker/` depends on core and UI.
The optional native core is invoked through `libctool/core/proc.py` and always has a
Python fallback.

## Safety invariants
- Patch operations keep a `.bak` and schema-2 manifest; restore verifies hashes and
  refuses mismatched, symlinked, or path-escaping targets/runtime files.
- Missing target ELFs require a verifiable manifest before restore; never auto-restore
  an unverified backup.
- Docker deploy directories are only removed when their managed marker/ownership guard
  permits it; `-y` alone never authorizes deleting every managed target.
- Template changes must be synchronized with the packaged templates and verified.
- Tests use temporary directories and must not touch real user caches, databases, or
  Docker resources.

## Command verification
Use the project's Python test commands from the repository root:
`python3 -m compileall -q libctool bin/libc_tool`,
`python3 -m unittest discover -s tests -p 'test_*.py' -v`, and
`python3 tools/sync_templates.py --check`. Native-core changes also require a release
build and protocol tests; Docker/container checks require the corresponding explicit
environment and fixtures.

## Reporting
State what was actually run and passed, and list anything not run or skipped. Never
paste user paths, tokens, flags, or raw external logs into issues or pull requests;
redact secrets/replaceable machine-local values.
