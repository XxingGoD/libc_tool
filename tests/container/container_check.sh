#!/usr/bin/env bash
# Runs inside a container: verify an installed libc-tool end to end.
#
# Expectations come from the environment so the matrix driver can assert on
# them: EXPECT_CORE=1 requires the native core, 0 requires the fallback.
set -euo pipefail

# pwntools probes terminfo on import; a bare container has no TERM and prints
# a warning that pollutes every log line.
export TERM="${TERM:-xterm}"

EXPECT_CORE="${EXPECT_CORE:-0}"
EXPECT_DB="${EXPECT_DB:-0}"
WORK="${WORK:-/work}"
DB="${DB:-/tmp/libc-db}"
TOOL="${TOOL:-$HOME/.local/bin/libc-tool}"

step() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }

step "entry point"
[ -x "$TOOL" ] || fail "missing $TOOL"
"$TOOL" --help >/dev/null
"$TOOL" --help | head -n 2
echo "ok: --help"

step "doctor (offline)"
# The network probes are 8 hosts x up to 20s; the matrix tests the local
# toolchain, so skip them explicitly rather than waiting on the sandbox DNS.
LIBC_TOOL_DOCTOR_OFFLINE=1 "$TOOL" doctor --json > /tmp/doctor.json || true
python3 - <<'PYJSON'
import json
payload = json.load(open('/tmp/doctor.json'))
assert payload['schemaVersion'] == 1 and payload['kind'] == 'libc_tool.doctor'
network = [item for item in payload['data']['checks'] if item['name'].startswith('network:')]
assert network and all(item['status'] == 'skipped' and not item['required'] for item in network)
PYJSON

step "core status"
CORE_OUT="$("$TOOL" core-info 2>&1 || true)"
printf '%s\n' "$CORE_OUT"
"$TOOL" core-info --json > /tmp/core.json
python3 - <<'PYJSON'
import json
payload = json.load(open('/tmp/core.json'))
assert payload['schemaVersion'] == 1 and payload['kind'] == 'libc_tool.core-info'
assert payload['tool']['core']['mode'] in ('native', 'python')
assert 'protocol' in payload['tool']['core']
PYJSON
if [ "$EXPECT_CORE" = "1" ]; then
    printf '%s' "$CORE_OUT" | grep -q '原生 core' || fail "expected the native core, got none"
    echo "ok: native core active"
else
    printf '%s' "$CORE_OUT" | grep -q '纯 Python 回退' || fail "expected the pure-Python fallback"
    echo "ok: pure-Python fallback active"
fi

step "mini libc database"
python3 "$WORK/tests/container/make_mini_db.py" "$DB" "$(ldd /bin/ls | sed -n 's@.*libc\.so\.6 => \([^ ]*\) .*@\1@p')"
export LIBC_TOOL_DB_PATH="$DB"
export LIBC_TOOL_INDEX_CACHE="$DB/.index_cache.json"
ls -1 "$DB"

if [ "$EXPECT_DB" = "1" ]; then
    step "real libc database"
    LIBC_DB="$HOME/CtfTools/libc-database"
    [ -e "$LIBC_DB/get" ] || fail "missing $LIBC_DB/get"
    if [ -d "$LIBC_DB/db" ]; then
        LIBC_N="$(find "$LIBC_DB/db" -maxdepth 1 -name '*.so' | wc -l)"
    else
        LIBC_N=0
    fi
    [ "$LIBC_N" -ge 1 ] || fail "no libcs in $LIBC_DB/db"
    REAL_OUT="$(LIBC_TOOL_DB_PATH="$LIBC_DB/db" \
        LIBC_TOOL_INDEX_CACHE="$LIBC_DB/db/.index_cache.json" \
        "$TOOL" find /bin/ls --candidate-limit 1 2>&1)"
    printf '%s\n' "$REAL_OUT" | tail -n 6
    echo "ok: real libc database ($LIBC_N libcs)"
fi

step "find /bin/ls against the container's own libc"
FIND_OUT="$("$TOOL" find /bin/ls --candidate-limit 1 2>&1)"
printf '%s\n' "$FIND_OUT" | tail -n 6
printf '%s' "$FIND_OUT" | grep -q '找到 1 个候选' || fail "find did not match the container libc"
echo "ok: find matched"

step "gdb-free docker bundle generation"
# The db directory names its libc <id>.so; a runtime dir needs the plain
# libc.so.6 + loader names, which is what the tool probes for.
# Use a dedicated challenge dir: pointing the tool at /bin would bundle the
# whole of /usr/bin, which is neither what a real challenge looks like nor
# cheap to copy.
CHAL="/tmp/challenge"
RT="/tmp/runtime"
rm -rf "$CHAL" "$RT" /tmp/deploy
mkdir -p "$CHAL" "$RT"
cp /bin/ls "$CHAL/pwn"
LIBC_SRC="$(ldd /bin/ls | sed -n 's@.*libc\.so\.6 => \([^ ]*\) .*@\1@p')"
LOADER_SRC="$(readelf -l /bin/ls | sed -n 's@.*interpreter: \(.*\)\]@\1@p' | head -n 1)"
cp "$LIBC_SRC" "$RT/libc.so.6"
cp "$LOADER_SRC" "$RT/$(basename "$LOADER_SRC")"
# /bin/ls also needs libselinux, libpcre2 and friends; the tool refuses a
# runtime dir it cannot execute, so copy every resolved dependency.
ldd /bin/ls | sed -n 's@.*=> \(/[^ ]*\).*@\1@p' | while read -r lib; do
    cp -L "$lib" "$RT/$(basename "$lib")"
done
"$TOOL" docker --dir "$RT" --deploy-dir /tmp/deploy --generate-only "$CHAL/pwn" >/dev/null
{
    [ -f /tmp/deploy/Dockerfile ]
    [ -f /tmp/deploy/docker-compose.yaml ]
    [ -f /tmp/deploy/debug.gdb ]
} || fail "docker bundle incomplete"
echo "ok: docker bundle generated"

printf '\n\033[1;32mcontainer checks passed\033[0m\n'
