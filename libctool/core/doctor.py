"""libctool: core / doctor."""

from concurrent.futures import ThreadPoolExecutor
import os
import socket
import sys

from ..compat import (
    PWN_IMPORT_ERROR,
    log,
)
from .cache import ensure_pwntools_cache_dir
from .paths import (
    LIBC_DB_PATH,
    LIBC_INDEX_CACHE,
)
from .proc import (
    call_with_timeout,
    command_check,
    module_check,
)
from .report import set_data, current_report


def native_core_check():
    from .proc import find_rust_core_binary, run_native_core
    core_path = find_rust_core_binary()
    invocation = run_native_core(['--protocol-version'], '', timeout=2) if core_path else None
    if core_path and invocation and invocation.ok and invocation.protocol == 1:
        return {
            'ok': True,
            'path': core_path,
            'mode': 'native',
            'protocol': invocation.protocol,
            'reason': None,
        }
    reason = invocation.reason if invocation else 'missing'
    return {
        'ok': False,
        'path': core_path,
        'mode': 'python',
        'protocol': invocation.protocol if invocation else None,
        'reason': reason or 'missing',
    }


def tcp_probe(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{host}:{port}"
    except Exception as e:
        return False, str(e)

def tcp_probe_bounded(host, port, limit):
    """tcp_probe with a hard wall-clock cap: socket timeouts do not cover DNS
    resolution, so a stalled resolver would otherwise block the whole check."""
    try:
        return call_with_timeout(tcp_probe, limit, host, port, min(limit, 3))
    except TimeoutError:
        return False, f"{host}:{port} timeout after {limit}s"


def append_doctor_check(checks, name, status, detail, required=True):
    checks.append({
        'name': name,
        'status': status,
        'detail': detail,
        'required': required,
    })

def run_doctor():
    checks = []

    append_doctor_check(
        checks,
        'python_version',
        'ok',
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    )
    append_doctor_check(
        checks,
        'locale',
        'ok',
        f"LANG={os.environ.get('LANG', '') or '-'} LC_ALL={os.environ.get('LC_ALL', '') or '-'} readelf=LC_ALL=C",
    )

    pwn_ok = PWN_IMPORT_ERROR is None
    append_doctor_check(
        checks,
        'python_module:pwn',
        'ok' if pwn_ok else 'error',
        'pwntools 已加载' if pwn_ok else f'缺少 pwntools: {PWN_IMPORT_ERROR}',
    )
    for module_name, required in [('unix_ar', False), ('zstandard', False)]:
        ok, origin = module_check(module_name)
        append_doctor_check(
            checks,
            f'python_module:{module_name}',
            'ok' if ok else 'warning',
            origin or '未安装',
            required=required,
        )

    for cmd in ('readelf', 'objdump', 'strings'):
        ok, path = command_check(cmd)
        append_doctor_check(
            checks,
            f'command:{cmd}',
            'ok' if ok else 'error',
            path or '未找到',
        )
    ok, path = command_check('patchelf')
    append_doctor_check(
        checks,
        'command:patchelf',
        'ok' if ok else 'warning',
        path or '未找到（仅 --patch/--restore 需要）',
        required=False,
    )

    db_exists = os.path.isdir(LIBC_DB_PATH)
    db_entries = 0
    if db_exists:
        try:
            db_entries = sum(
                1 for name in os.listdir(LIBC_DB_PATH)
                if name.endswith(('.so', '.symbols', '.info'))
            )
        except OSError:
            db_entries = 0
    append_doctor_check(
        checks,
        'libc_db',
        'ok' if db_exists else 'error',
        f"{LIBC_DB_PATH} ({db_entries} files)" if db_exists else f"不存在: {LIBC_DB_PATH}",
    )
    append_doctor_check(
        checks,
        'index_cache',
        'ok' if os.path.exists(LIBC_INDEX_CACHE) else 'warning',
        LIBC_INDEX_CACHE if os.path.exists(LIBC_INDEX_CACHE) else f"缺失: {LIBC_INDEX_CACHE}",
        required=False,
    )

    cache_dir = ensure_pwntools_cache_dir()
    append_doctor_check(
        checks,
        'cache_dir',
        'ok' if cache_dir else 'error',
        cache_dir or '无法创建可写缓存目录',
    )
    native = native_core_check()
    append_doctor_check(
        checks,
        'native_core',
        'ok' if native['ok'] else 'warning',
        native['path'] or f"纯 Python 回退 ({native['reason']})",
        required=False,
    )
    report = current_report()
    if report is not None:
        report.set_core(
            mode=native['mode'],
            path=native['path'],
            protocol=native['protocol'],
            reasons=[] if native['ok'] else [native['reason']],
        )

    network_checks = (
        ('network:launchpad', 'launchpad.net', 443, False),
        ('network:archive_ubuntu', 'archive.ubuntu.com', 80, True),
        ('network:security_ubuntu', 'security.ubuntu.com', 80, False),
        ('network:old_releases_ubuntu', 'old-releases.ubuntu.com', 80, False),
        ('network:debian', 'deb.debian.org', 443, False),
        ('network:security_debian', 'security.debian.org', 443, False),
        ('network:archive_debian', 'archive.debian.org', 443, False),
        ('network:libc_rip', 'libc.rip', 443, False),
    )
    # Probes are independent and DNS/SYN stalls dominate doctor's runtime;
    # run a few concurrently so one dead host costs one timeout, not eight.
    # Concurrency is capped at 3 because higher fan-out causes resolver
    # contention that turns fast hosts into false negatives.
    offline = bool(os.environ.get('LIBC_TOOL_DOCTOR_OFFLINE'))
    if offline:
        probe_results = {
            name: (False, 'skipped (LIBC_TOOL_DOCTOR_OFFLINE)')
            for name, _host, _port, _required in network_checks
        }
    else:
        with ThreadPoolExecutor(max_workers=3) as executor:
            probe_futures = {
                name: executor.submit(tcp_probe_bounded, host, port, 20)
                for name, host, port, _required in network_checks
            }
            probe_results = {
                name: future.result() for name, future in probe_futures.items()
            }
    for name, _host, _port, required in network_checks:
        ok, detail = probe_results[name]
        # Explicitly asked to stay offline: an unprobed host is not a failure,
        # otherwise the offline doctor can never pass.
        if offline:
            required = False
        append_doctor_check(
            checks,
            name,
            'ok' if ok else ('skipped' if offline else ('error' if required else 'warning')),
            detail,
            required=False if offline else required,
        )

    has_error = any(item['status'] == 'error' and item['required'] for item in checks)
    return {
        'ok': not has_error,
        'mode': 'doctor',
        'checks': checks,
    }

def print_doctor_report(report):
    status_to_logger = {
        'ok': log.success,
        'warning': log.warning,
        'error': log.failure,
    }
    log.info("开始环境自检...")
    for item in report['checks']:
        status_to_logger.get(item['status'], log.info)(
            f"{item['name']}: {item['detail']}"
        )
    if report['ok']:
        log.success("环境自检通过")
    else:
        log.failure("环境自检未通过")
