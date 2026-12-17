---
name: libc-tool-usage
description: Use libc-tool from a terminal or an agent safely, including machine-readable JSON output.
---

# libc-tool usage

Start with:

```sh
libc-tool capabilities --json
libc-tool <command> --help
```

Machine output uses one JSON envelope on stdout with `schemaVersion`, `kind`, `ok`,
`exitCode`, `tool.core`, `data`, `effects`, and `diagnostics`. Read diagnostics and
effects before treating `ok` as success. `--json` implies non-interactive/agent mode;
`--agent` provides the same non-interactive contract without forcing JSON unless the
caller also passes `--json`. `LIBC_TOOL_AGENT=1` and non-TTY stdin/stdout also disable
prompting.

Examples:

```sh
libc-tool capabilities --json
libc-tool find ./chall --json --candidate-limit 5
libc-tool download ./chall --json -y
libc-tool patch ./chall --json --candidate-index 0
libc-tool restore ./chall --json
libc-tool doctor --json
LIBC_TOOL_DOCTOR_OFFLINE=1 libc-tool doctor --json
libc-tool docker ./chall --json --generate-only --dir ./libc_dir
```

For an interactive terminal, use ordinary `libc-tool` without `--agent`/`--json`.
`--candidate-index N` is zero-based; without it, a unique exact SHA1 match may be
selected automatically, while ambiguous choices require an explicit index or `-y`.
Docker destruction is explicit: use `docker --destroy --all -y` for all managed
resources, or target a single ELF/`--deploy-dir`.

Do not parse human log lines when a machine response is available; JSON output keeps
diagnostics and effects structured and stdout free of library/subprocess noise.
