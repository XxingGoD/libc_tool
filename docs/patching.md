# Patching and restore

[Docs index](README.md) · [English README](../README.md) · [中文 README](../README_CN.md)

`libc-tool patch` rewrites an ELF so it loads the runtime directory you prepared: it sets the
interpreter to the bundled loader and points the library search path at the bundled libraries. The
original file is backed up first, and every change is recorded so `restore` can undo it.

```bash
libc-tool patch -y ./pwn                    # match, download, patch
libc-tool patch ./pwn --libc ./libc.so.6    # explicit libc
libc-tool patch --dir ./libc_dir ./pwn      # existing runtime, no download
```

## What patch changes

The command works on a copy first and swaps it in only after the patch and its verification succeed.
On the main ELF it:

1. Sets `PT_INTERP` to the loader found in the runtime directory
   (`patchelf --set-interpreter`).
2. Writes `RPATH` as `$ORIGIN/<relative path to the runtime>:$ORIGIN`
   (`patchelf --force-rpath --set-rpath`), in `rpath` mode only.
3. In `replace-needed` mode, rewrites each `DT_NEEDED` entry whose library is present in the runtime
   directory (`patchelf --replace-needed`), and leaves the rest alone.

Inside the runtime directory it sets `RPATH` to `$ORIGIN` on the shared objects it manages, so the
loader finds sibling libraries through the loader's own location rather than through the caller's
environment.

`$ORIGIN` is resolved by the dynamic loader, so the patched ELF keeps working after the whole
directory is moved or copied to another machine, as long as the relative layout stays the same.

## rpath vs replace-needed

| Mode | What it writes | Consequence |
|---|---|---|
| `rpath` (default) | interpreter + `RPATH` on the main ELF | `DT_NEEDED` names stay untouched; the loader finds the runtime through `RPATH`. Several challenge copies share the same ELF bytes except the interpreter path. |
| `replace-needed` | interpreter + `DT_NEEDED` entries | Each needed soname is replaced with the resolved path inside the runtime directory. Use this when `RPATH` is ignored (`DT_RPATH` vs `DT_RUNPATH` interactions, or a loader that resolves a name before searching). |

`rpath` is the default because it produces the smaller diff and survives moving the directory. Use
`replace-needed` when the target loader does not honour `RPATH`, for example when the binary relies
on an absolute `DT_NEEDED` path.

```bash
libc-tool patch --libc ./libc.so --patch-mode replace-needed ./pwn
```

## What gets written

| Path | Content |
|---|---|
| `<elf>.bak` | Byte-for-byte copy of the ELF before patching |
| `<elf>.libc_tool.patch.json` | Patch manifest (hashes, runtime paths, mode, managed files) |
| `<runtime>.libc_tool_patched` | Isolated copy of the runtime, patched instead of the original |
| `<runtime>.libc_tool_runtime_backup` | Only with `--in-place-runtime`; backups of the files about to be modified |

By default the source runtime directory is never touched: it is copied to
`<runtime>.libc_tool_patched`, and only that copy is patched. `--in-place-runtime` opts into
modifying the given directory, and still backs up the files first.

## Safety checks

Before patching, `patch` refuses to continue when:

- the target is not an ELF;
- the runtime directory has no loader;
- the runtime directory still misses libraries the ELF needs (`DT_NEEDED` plus any
  `--extra-needed`).

After patching it runs the target loader with `--list` against the patched file and checks that
every dependency resolves inside the runtime directory. `--no-verify` skips that step; it is useful
for a loader that cannot run on the host, at the cost of losing the check.

The ELF replace uses `os.replace` on a staged copy, so a failed patch never leaves a half-written
binary in place. If anything fails, the staged file, a freshly created backup, and an isolated
runtime directory created by this run are removed.

## Restore

```bash
libc-tool restore ./pwn
```

With a manifest present, `restore` verifies three things before undoing anything:

1. the manifest's `elf_path` matches the target;
2. the current backup's SHA256 matches `elf_original_sha256`;
3. the current ELF's SHA256 matches `elf_patched_sha256`.

A mismatch means the file changed outside the tool's knowledge, and the restore is refused instead
of overwriting it. On success it removes the isolated runtime directory (after checking its
fingerprint against `patched_runtime_sha256`), or restores the backed-up files for an in-place patch,
then replaces the ELF from the backup and deletes the manifest.

Without a manifest, `restore` copies `<elf>.bak` over the ELF in a temporary file and renames it into
place, then removes the backup.

## Why the isolation exists

A runtime directory is easy to share between several challenges. Patching it in place would change
the interpreter for every ELF that uses it and leave no per-ELF record to roll back. Isolating the
copy keeps each patch self-contained: one ELF, one manifest, one runtime copy. `--in-place-runtime`
is available for the case where the directory must stay canonical, and it still writes a manifest so
`restore` can verify and undo it.

## Deleted-target restore

If the patched target ELF was deleted, `restore` can still recover it only when a
schema-2 manifest and a regular same-path `.bak` exist and the manifest's original
SHA256 equals the backup. The patched SHA256 is recorded in the manifest but cannot be
checked against a deleted target; the restore hashes the staged copy again before
publishing it with a no-overwrite link. Missing manifest, mismatched paths, symlink
or traversal entries, changed runtime hashes, or a mismatched isolated-runtime
fingerprint are rejected without changing the backup, manifest, runtime, or target.
Runtime files are preflighted before any write, and cleanup occurs only after the
restored ELF has been published; a cleanup failure reports that the ELF was restored
and preserves remaining evidence.
