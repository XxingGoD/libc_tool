#!/usr/bin/env bash
# One-shot installer for libc-tool.
#
# Installs the Python package, the system tools it shells out to (readelf,
# patchelf, eu-unstrip), and optionally the native core (C++23 modules via
# mcpp).  Works as root (containers) and as a normal user (sudo, or
# --skip-system-deps when the build tools are already present).
set -euo pipefail

SRC_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="${HOME}/.local"
VENV_DIR="${HOME}/.local/share/libc-tool/venv"
WITH_CORE=0
WITH_ZSTD=1
USE_VENV=1
SKIP_SYSTEM_DEPS=0
WITH_DB=1
DB_PATH="${HOME}/CtfTools/libc-database/db"
DB_CATEGORIES="ubuntu"
DB_PROXY="https://gh-proxy.com/"
REBUILD_INDEX=0
DETECTED_CORE=""

usage() {
    cat <<'EOF'
usage: install.sh [options]

  --with-core            build the native core (mcpp / C++23 modules)
  --without-core         skip the native core (default; pure-Python fallback)
  --venv DIR             virtualenv location (default ~/.local/share/libc-tool/venv)
  --system               install into the current interpreter instead of a venv
  --prefix DIR           where libc-tool / libc_tool_core symlinks go (default ~/.local)
  --no-zstd              do not install the zstandard extra for .deb data.tar.zst
  --db DIR               libc-database db path (default ~/CtfTools/libc-database/db)
  --without-db           do not install / sync libc-database at all
  --db-categories "C1 C2"  libc-database categories to sync (default: ubuntu)
  --db-proxy URL         GitHub proxy used for cloning (default https://gh-proxy.com/)
  --no-db-proxy          clone libc-database directly from GitHub
  --rebuild-index        rebuild the libc index cache after installing
  --skip-system-deps     never call the package manager (assume tools exist)
  -h, --help             this text

Environment for the installed tool:
  LIBC_TOOL_DB_PATH, LIBC_TOOL_INDEX_CACHE, LIBC_TOOL_TEMPLATE_ROOT,
  LIBC_TOOL_CORE
EOF
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
while [ $# -gt 0 ]; do
    case "$1" in
        --with-core) WITH_CORE=1 ;;
        --without-core) WITH_CORE=0 ;;
        --venv) VENV_DIR="$2"; shift ;;
        --system) USE_VENV=0 ;;
        --prefix) PREFIX="$2"; shift ;;
        --no-zstd) WITH_ZSTD=0 ;;
        --db) DB_PATH="$2"; shift ;;
        --without-db) WITH_DB=0 ;;
        --db-categories) DB_CATEGORIES="$2"; shift ;;
        --db-proxy) DB_PROXY="$2"; shift ;;
        --no-db-proxy) DB_PROXY='' ;;
        --rebuild-index) REBUILD_INDEX=1 ;;
        --skip-system-deps) SKIP_SYSTEM_DEPS=1 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
fi

DB_REPO="$(dirname "$DB_PATH")"

stream_color() {
    local fd="$1" code="$2" text="$3"
    if [ -t "$fd" ] && [ "${TERM:-dumb}" != "dumb" ] && [ -z "${NO_COLOR:-}" ]; then
        printf '\033[%sm%s\033[0m' "$code" "$text"
    else
        printf '%s' "$text"
    fi
}

log()  { printf '%s %s\n' "$(stream_color 1 '1;34' '[*]')" "$*"; }
ok()   { printf '%s %s\n' "$(stream_color 1 '1;32' '[+]')" "$*"; }
warn() { printf '%s %s\n' "$(stream_color 2 '1;33' '[!]')" "$*"; }
die()  { printf '%s %s\n' "$(stream_color 2 '1;31' '[-]')" "$*" >&2; exit 1; }

ASSUME_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    ASSUME_ROOT=1
    SUDO=""
elif command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
else
    SUDO=""
fi

run_root() {
    if [ "$ASSUME_ROOT" = 1 ]; then "$@"; else $SUDO "$@"; fi
}

# run_with_progress backgrounds its command, so the privileged variant needs a
# function it can call by name instead of an array of words.
run_root_argv() {
    run_root "$@"
}

# --- progress reporting -----------------------------------------------------
#
# Package managers and pip print hundreds of lines while downloading. Their
# output goes to a log file instead, and the terminal gets one progress line.
# Each tool reports progress differently, so the poller understands three
# shapes: an explicit "N/M" counter (dnf, apk, zypper), a count of finished
# items against a total computed up front (apt, pacman), and pip, which has no
# total at all.

LOG_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/libctool/install"
PROGRESS_WIDTH=24

# Build the bar for one sample. Echoes the text; the caller decides how to
# place it (carriage return on a terminal, newline otherwise).
progress_tty() {
    [ -t 2 ] || return 1
    [ "${TERM:-dumb}" != "dumb" ] || return 1
    [ -z "${NO_COLOR:-}" ] || return 1
}

progress_color() {
    local status="$1" text="$2"
    if ! progress_tty; then
        printf '%s' "$text"
        return
    fi
    case "$status" in
        running) printf '\033[36m%s\033[0m' "$text" ;;
        ok) printf '\033[32m%s\033[0m' "$text" ;;
        failed) printf '\033[31m%s\033[0m' "$text" ;;
        *) printf '%s' "$text" ;;
    esac
}

progress_text() {
    # $1 done, $2 total (0 = unknown), $3 label, $4 seconds, $5 status
    local done="$1" total="$2" label="$3" seconds="$4" status="${5:-running}"
    local -i filled percent phase span cols width label_width
    local bar status_text
    case "$status" in
        ok) status_text="OK" ;;
        failed) status_text="FAIL" ;;
        *) status="running"; status_text="RUN" ;;
    esac
    cols="${COLUMNS:-}"
    if [ -z "$cols" ] && [ -t 2 ]; then
        cols="$(tput cols 2>/dev/null || true)"
    fi
    case "$cols" in ''|*[!0-9]*) cols=80 ;; esac
    [ "$cols" -lt 1 ] && cols=80
    width="$PROGRESS_WIDTH"
    [ "$width" -lt 8 ] && width=8
    if [ "$total" -gt 0 ]; then
        [ "$done" -gt "$total" ] && done="$total"
        percent=$(( done * 100 / total ))
        if [ "$cols" -lt 48 ]; then
            printf '%s %s %d/%d' "$status_text" "$label" "$done" "$total"
            return
        fi
        label_width=$(( cols - 42 ))
        [ "$label_width" -gt 28 ] && label_width=28
        [ "$label_width" -lt 8 ] && label_width=8
        [ "${#label}" -gt "$label_width" ] && label="${label:0:$((label_width-3))}..."
        filled=$(( done * width / total ))
        [ "$filled" -gt "$width" ] && filled="$width"
        [ "$filled" -lt 0 ] && filled=0
        bar="$(printf '%*s' "$filled" '' | tr ' ' '=')$(printf '%*s' $(( width - filled )) '')"
        status_text="$(progress_color "$status" "$status_text")"
        printf '%s %s [%s] %d/%d %3d%% %ss' "$status_text" "$label" "$bar" "$done" "$total" "$percent" "$seconds"
    else
        # Unknown total: a six-cell block sweeps across the bar.
        span=$(( width - 6 ))
        phase=$(( (seconds * 3 + done) % (span * 2) ))
        [ "$phase" -gt "$span" ] && phase=$(( span * 2 - phase ))
        bar="$(printf '%*s' "$phase" '')======$(printf '%*s' $(( span - phase )) '')"
        if [ "$cols" -lt 48 ]; then
            printf '%s %s %d' "$status_text" "$label" "$done"
            return
        fi
        status_text="$(progress_color "$status" "$status_text")"
        printf '%s %s [%s] %d %ss' "$status_text" "$label" "$bar" "$done" "$seconds"
    fi
}

progress_scan() {
    # Print "<done> <total>" for the current log contents.
    # $1 log, $2 mode, $3 count regex, $4 total hint
    local log="$1" mode="$2" count_re="$3" hint="$4"
    local done=0 total=0 last
    case "$mode" in
        ratio-dnf)
            last="$(grep -oE '\[[0-9]+/[0-9]+\]' "$log" 2>/dev/null | tail -n 1)"
            ;;
        ratio-paren)
            last="$(grep -oE '\([0-9]+/[0-9]+\)' "$log" 2>/dev/null | tail -n 1)"
            ;;
        count)
            done="$(grep -cE "$count_re" "$log" 2>/dev/null || true)"
            total="${hint:-0}"
            ;;
        *)
            done="$(wc -l < "$log" 2>/dev/null || true)"
            ;;
    esac
    if [ -n "${last:-}" ]; then
        done="$(printf '%s' "$last" | tr -dc '0-9/' | cut -d/ -f1)"
        total="$(printf '%s' "$last" | tr -dc '0-9/' | cut -d/ -f2)"
    fi
    printf '%s %s' "${done:-0}" "${total:-0}"
}

run_with_progress() {
    # run_with_progress <label> <log> <mode> <count-regex> <total-hint> -- cmd...
    local label="$1" log="$2" mode="$3" count_re="$4" hint="$5"
    shift 5
    [ "${1:-}" = "--" ] && shift

    mkdir -p "$(dirname "$log")" 2>/dev/null || true
    : > "$log"

    local tty=0
    [ -t 2 ] && tty=1
    local start=$SECONDS non_tty_last=-10 done total
    local last_done=-1
    local rc=0

    "$@" >>"$log" 2>&1 &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        read -r done total <<<"$(progress_scan "$log" "$mode" "$count_re" "$hint")"
        if [ "$tty" = 1 ]; then
            printf '\r%s' "$(progress_text "$done" "$total" "$label" "$(( SECONDS - start ))" running)" >&2
        else
            # No carriage returns in a log file: emit a line every few seconds
            # or when the count moves, whichever comes later.
            if [ "$done" != "$last_done" ] && [ $(( SECONDS - non_tty_last )) -ge 5 ]; then
                printf '  %s\n' "$(progress_text "$done" "$total" "$label" "$(( SECONDS - start ))" running)" >&2
                non_tty_last=$SECONDS
                last_done=$done
            fi
        fi
        sleep 0.3
    done
    wait "$pid" || rc=$?

    read -r done total <<<"$(progress_scan "$log" "$mode" "$count_re" "$hint")"
    local status="failed"
    if [ "$rc" -eq 0 ] && [ "$total" -gt 0 ]; then
        done="$total"
        status="ok"
    elif [ "$rc" -eq 0 ]; then
        status="ok"
    fi
    local final
    final="$(progress_text "$done" "$total" "$label" "$(( SECONDS - start ))" "$status")"
    if [ "$tty" = 1 ]; then
        printf '\r%s\n' "$final" >&2
    elif [ "$done" != "$last_done" ] || [ "$rc" -ne 0 ]; then
        # In a log file the elapsed seconds change on every poll, so compare
        # the counter instead: if the last printed line already showed this
        # count, printing again only adds noise.
        printf '  %s\n' "$final" >&2
    fi

    if [ "$rc" -ne 0 ]; then
        printf '\033[1;31m[-]\033[0m %s failed (exit %d); last lines of %s:\n' \
            "$label" "$rc" "$log" >&2
        tail -n 25 "$log" >&2 || true
        return "$rc"
    fi
    return 0
}

detect_pm() {
    PM=unknown
    DISTRO_ID=unknown
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
    fi
    if command -v pacman >/dev/null 2>&1; then PM=pacman
    elif command -v apt-get >/dev/null 2>&1; then PM=apt
    elif command -v dnf >/dev/null 2>&1; then PM=dnf
    elif command -v zypper >/dev/null 2>&1; then PM=zypper
    elif command -v apk >/dev/null 2>&1; then PM=apk
    fi
    log "distro: $DISTRO_ID (package manager: $PM)"
}

install_system_deps() {
    [ "$SKIP_SYSTEM_DEPS" = 1 ] && { warn "跳过系统依赖安装 (--skip-system-deps)"; return 0; }
    [ "$PM" = unknown ] && { warn "未识别的包管理器，跳过系统依赖安装"; return 0; }

    # A compiler is only needed for the native core; pull it in on demand so a
    # plain install does not drag ~100 MB of gcc across the wire.
    local base=(binutils patchelf elfutils ca-certificates)
    [ "$WITH_CORE" = 1 ] && base+=(curl git)
    # libc-database's `get` needs wget/perl/zstd/file; cloning needs git.
    local db_extra=()
    if [ "$WITH_DB" = 1 ]; then
        db_extra=(wget perl zstd file)
        [ "$WITH_CORE" = 1 ] || db_extra+=(git)
    fi
    log "安装系统依赖..."
    # The package managers print every download; capture that in a log and show
    # a progress line instead. Sudo is primed first so no password prompt can
    # appear inside a redirected background job.
    [ -n "$SUDO" ] && $SUDO -v >/dev/null 2>&1 || true
    local log="$LOG_DIR/system-deps.log"
    case "$PM" in
        apt)
            local extra=(python3 python3-venv python3-pip)
            [ "$WITH_CORE" = 1 ] && extra+=(gcc g++ make)
            run_with_progress "apt update" "$LOG_DIR/apt-update.log" count '^(Get|Hit):' '' -- \
                run_root_argv apt-get update
            # apt prints one "Get:" line per downloaded package; the count of
            # packages to install gives the total.
            local total
            total="$(apt-get -s install -y --no-install-recommends \
                "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"} 2>/dev/null \
                | grep -c '^Inst ' || true)"
            run_with_progress "apt install" "$log" count '^Get:' "${total:-0}" -- \
                run_root_argv env DEBIAN_FRONTEND=noninteractive \
                apt-get install -y --no-install-recommends \
                "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"}
            ;;
        dnf)
            local extra=(python3 python3-pip)
            [ "$WITH_CORE" = 1 ] && extra+=(gcc gcc-c++ make)
            run_with_progress "dnf install" "$log" ratio-dnf '' '' -- \
                run_root_argv dnf install -y "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"}
            ;;
        pacman)
            # -Sy (not -Syu): the container/rootfs is disposable and a full
            # upgrade is both slow and the thing most likely to break it.
            # Serial downloads: pacman's parallel fetches stall behind a
            # rate-limited proxy, which surfaces as "Operation too slow" and
            # aborts the transaction even though a single stream works.
            if [ -w /etc/pacman.conf ] && grep -q '^ParallelDownloads' /etc/pacman.conf; then
                run_root sed -i 's/^ParallelDownloads.*/ParallelDownloads = 1/' /etc/pacman.conf
            fi
            local extra=(python python-pip)
            [ "$WITH_CORE" = 1 ] && extra+=(gcc make)
            # Sync first: -Sp cannot report package URLs before the databases
            # exist, which would leave the install bar without a total.
            run_with_progress "pacman sync" "$LOG_DIR/pacman-sync.log" count 'downloading' '' -- \
                run_root_argv pacman -Sy --noconfirm --disable-download-timeout
            local total
            total="$(pacman -Sp --print-format '%n' --needed \
                "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"} 2>/dev/null \
                | wc -l || true)"
            run_with_progress "pacman install" "$log" count 'downloading \.\.\.' "${total:-0}" -- \
                run_root_argv pacman -S --noconfirm --disable-download-timeout --needed \
                "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"}
            ;;
        zypper)
            local extra=(python3 python3-pip)
            [ "$WITH_CORE" = 1 ] && extra+=(gcc gcc-c++ make)
            run_with_progress "zypper install" "$log" ratio-paren '' '' -- \
                run_root_argv zypper --non-interactive install "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"}
            ;;
        apk)
            local extra=(python3 py3-pip)
            [ "$WITH_CORE" = 1 ] && extra+=(gcc g++ make musl-dev)
            run_with_progress "apk add" "$log" ratio-paren '' '' -- \
                run_root_argv apk add --no-cache "${base[@]}" "${extra[@]}" ${db_extra[@]+"${db_extra[@]}"}
            ;;
    esac
    ok "系统依赖就绪"
}

python_ok() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 - <<'PY'
import sys
raise SystemExit(0 if sys.version_info >= (3, 9) else 1)
PY
}

ensure_python() {
    python_ok || die "需要 Python >= 3.9"
    ok "python: $(python3 -V 2>&1)"
}

create_venv() {
    if [ "$USE_VENV" = 0 ]; then
        PYTHON=python3
        warn "使用当前解释器安装 (--system)"
        return 0
    fi
    log "创建虚拟环境: $VENV_DIR"
    if ! python3 -m venv "$VENV_DIR" 2>/tmp/libc_tool_venv.log; then
        cat /tmp/libc_tool_venv.log >&2 || true
        die "创建 venv 失败；Debian/Ubuntu 需要 python3-venv"
    fi
    PYTHON="$VENV_DIR/bin/python"
    ok "venv: $PYTHON"
}

install_package() {
    local target="$SRC_DIR"
    if [ "$WITH_ZSTD" = 1 ]; then target="${SRC_DIR}[zstd]"; fi
    log "pip install $target"
    local pip_args=(--no-input --disable-pip-version-check --progress-bar off)
    if [ "$USE_VENV" = 0 ]; then
        # PEP 668 distros refuse a system install without this.
        pip_args+=(--break-system-packages)
    fi
    # pip has no package total up front, so the bar counts finished downloads.
    local log="$LOG_DIR/pip-install.log"
    if ! run_with_progress "pip install" "$log" count \
            '^(Downloading|Using cached|Collecting) ' '' -- \
            "$PYTHON" -m pip install "${pip_args[@]}" "$target"; then
        if [ "$WITH_ZSTD" = 1 ]; then
            warn "带 zstd 额外依赖的安装失败，改用不带额外依赖重试"
            if ! run_with_progress "pip install (retry)" "$LOG_DIR/pip-install-retry.log" count \
                    '^(Downloading|Using cached|Collecting) ' '' -- \
                    "$PYTHON" -m pip install "${pip_args[@]}" "$SRC_DIR"; then
                die "pip install 失败"
            fi
        else
            die "pip install 失败"
        fi
    fi
    ok "Python 包已安装"
}

install_libc_database() {
    if [ "$WITH_DB" != 1 ]; then
        warn "跳过 libc-database 安装 (--without-db)"
        return 0
    fi
    log "libc-database 仓库: $DB_REPO"
    if [ -n "$DB_PROXY" ]; then
        log "通过代理克隆: $DB_PROXY"
    else
        log "直接从 GitHub 克隆 (--no-db-proxy)"
    fi
    local -a args=(--repo "$DB_REPO" --categories "$DB_CATEGORIES")
    if [ -n "$DB_PROXY" ]; then
        args+=(--proxy "$DB_PROXY")
    else
        args+=(--no-proxy)
    fi
    if "$PYTHON" -m libctool.core.dbsync "${args[@]}"; then
        ok "libc 数据库已同步: $DB_PATH"
    else
        warn "libc-database 同步失败，安装继续"
        warn "重试: \"$PYTHON\" -m libctool.core.dbsync --repo \"$DB_REPO\" --categories \"$DB_CATEGORIES\""
    fi
}

install_core() {
    log "构建原生 core (mcpp / C++23 modules)"
    mkdir -p "$PREFIX/bin"

    if ! command -v mcpp >/dev/null 2>&1; then
        command -v curl >/dev/null 2>&1 || die "构建 core 需要 curl"
        log "安装 mcpp..."
        curl -fsSL https://raw.githubusercontent.com/openxlings/xlings/main/tools/other/quick_install.sh | bash
        export PATH="$HOME/.xlings/subos/current/bin:$PATH"
        command -v xlings >/dev/null 2>&1 || die "xlings 安装失败"
        xlings install mcpp -y
    fi
    command -v mcpp >/dev/null 2>&1 || die "mcpp 不可用"
    ok "mcpp: $(command -v mcpp)"

    ( cd "$SRC_DIR/cpp" && mcpp build --release )

    # Reuse the lookup the tool itself uses instead of re-deriving mcpp's
    # hash directory layout (release vs dev are siblings with opaque names).
    local core_bin
    core_bin="$(PYTHONPATH="$SRC_DIR" "$PYTHON" - <<'PY'
from libctool.core.proc import find_rust_core_binary
print(find_rust_core_binary() or '')
PY
)"
    [ -n "$core_bin" ] || die "找不到构建出的 core 二进制"
    install -m 0755 "$core_bin" "$PREFIX/bin/libc_tool_core"
    ok "core: $PREFIX/bin/libc_tool_core"

    # The lookup also checks PROJECT_ROOT, which for an installed package is
    # site-packages: without this copy `--with-core` only works while
    # $PREFIX/bin happens to be on PATH.
    local site_root
    site_root="$("$PYTHON" -c 'import os, libctool; print(os.path.dirname(os.path.dirname(os.path.abspath(libctool.__file__))))')"
    if [ -n "$site_root" ] && [ -d "$site_root" ]; then
        install -m 0755 "$core_bin" "$site_root/libc_tool_core"
        ok "core: $site_root/libc_tool_core"
    fi
}

link_entry_point() {
    mkdir -p "$PREFIX/bin"
    local script=""
    if [ "$USE_VENV" = 1 ]; then
        script="$VENV_DIR/bin/libc-tool"
    elif [ -n "$(command -v libc-tool || true)" ]; then
        script="$(command -v libc-tool)"
    fi
    if [ -n "$script" ] && [ -e "$script" ]; then
        ln -sf "$script" "$PREFIX/bin/libc-tool"
        ok "入口: $PREFIX/bin/libc-tool -> $script"
    else
        warn "未找到 libc-tool 脚本，跳过软链接"
    fi
}

verify() {
    log "验证安装..."
    local tool="$PREFIX/bin/libc-tool"
    [ -x "$tool" ] || tool="$(command -v libc-tool || true)"
    [ -n "$tool" ] || die "libc-tool 不在 PATH 中"
    "$tool" --help >/dev/null
    ok "--help 正常"

    local info
    info="$(LIBC_TOOL_DB_PATH="$DB_PATH" "$tool" core-info 2>&1 || true)"
    printf '%s\n' "$info"
    # "原生 core 未找到" contains the success substring too; match the absence
    # of the fallback message instead.  A core can legitimately be present
    # without --with-core (an already-built checkout), so only its absence is
    # an error, and only when it was requested.
    if printf '%s' "$info" | grep -q '未找到'; then
        DETECTED_CORE=''
        if [ "$WITH_CORE" = 1 ]; then
            die "请求了 --with-core，但 core 未被识别"
        fi
    else
        DETECTED_CORE="$(printf '%s' "$info" | sed -n 's/.*原生 core: //p' | head -n 1)"
        ok "原生 core 已启用"
    fi
}

rebuild_index() {
    [ "$REBUILD_INDEX" = 1 ] || return 0
    if [ ! -d "$DB_PATH" ]; then
        warn "libc 数据库不存在，跳过索引重建: $DB_PATH"
        return 0
    fi
    log "重建索引缓存: $DB_PATH"
    LIBC_TOOL_DB_PATH="$DB_PATH" \
    LIBC_TOOL_INDEX_CACHE="$DB_PATH/.index_cache.json" \
        "$PREFIX/bin/libc-tool" rebuild-index
    ok "索引缓存已重建"
}

summary() {
    local db_line
    if [ "$WITH_DB" = 1 ]; then
        local n
        n="$("$PYTHON" -c 'import glob, sys; print(sum(1 for _ in glob.iglob(sys.argv[1] + "/*.so")))' "$DB_PATH" 2>/dev/null || printf '0')"
        db_line="$DB_REPO ($n 个 libc)"
    else
        db_line="未安装 (--without-db)"
    fi
    cat <<EOF

安装完成。

  入口      : $PREFIX/bin/libc-tool
  虚拟环境  : $( [ "$USE_VENV" = 1 ] && printf '%s' "$VENV_DIR" || printf '系统解释器' )
  原生 core : ${DETECTED_CORE:-未安装（纯 Python 回退）}
  libc 数据库 : $db_line

如果 $PREFIX/bin 不在 PATH 中：

  export PATH="$PREFIX/bin:\$PATH"

可用环境变量覆盖查找路径：

  export LIBC_TOOL_DB_PATH="$DB_PATH"
  export LIBC_TOOL_CORE="$PREFIX/bin/libc_tool_core"   # 可选

自检：

  libc-tool doctor
EOF
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    detect_pm
    install_system_deps
    ensure_python
    create_venv
    install_package
    install_libc_database
    if [ "$WITH_CORE" = 1 ]; then
        install_core
    fi
    link_entry_point
    verify
    rebuild_index
    summary
fi
