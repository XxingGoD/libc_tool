---
name: libc-tool-contributing
description: Contribute changes to libc_tool with the repository's validation and safety rules.
---

# libc-tool contributing

Read `AGENTS.md` and the relevant `docs/` page first. Work in a focused branch and keep
one PR per topic; do not edit `main` directly.

For Python-only changes, run the targeted tests for touched modules and then the full
Python checks before delivery:

```sh
python3 -m compileall -q libctool bin/libc_tool
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 tools/sync_templates.py --check
```

For native-core changes, build a release core first and run the protocol tests with
`LIBC_TOOL_REQUIRE_CORE=1`; do not claim native behavior from a skipped test. For
template changes, run `tools/sync_templates.py` and the check. Docker/container checks
need their documented environment; otherwise report the unrun items explicitly.

Keep machine protocol changes schema-versioned and update the capability and tests in
the same change. Preserve the pure-Python fallback and existing human-terminal behavior.
