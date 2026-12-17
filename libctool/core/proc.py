"""libctool: core / proc."""

import glob
import importlib.util
import json
import os
import shutil
import subprocess
import threading

from dataclasses import dataclass
from ..compat import log
from .report import current_report, diagnose
from .paths import (
    ELF_FAST_INFO_CACHE,
    FILE_ANALYSIS_CACHE,
    PROJECT_ROOT,
)


def call_with_timeout(func, timeout, *args, **kwargs):
    """Run func in a daemon thread; abandon it if it blocks past timeout.

    Blocking network calls (libcdb downloads) have no usable timeout of their
    own, so a stuck socket would otherwise hang the whole command.
    """
    outcome = {}

    def runner():
        try:
            outcome['value'] = func(*args, **kwargs)
        except BaseException as e:  # re-raised in the caller
            outcome['error'] = e

    worker = threading.Thread(target=runner, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise TimeoutError(f"{getattr(func, '__name__', 'operation')} timed out after {timeout}s")
    if 'error' in outcome:
        raise outcome['error']
    return outcome.get('value')

def readelf_env():
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env

@dataclass
class CoreInvocation:
    ok: bool
    stdout: str
    path: str
    protocol: int
    reason: str
    returncode: int
    elapsed_ms: int


_PROTOCOL_CACHE = {}


def _protocol_version_for(core_path):
    if core_path in _PROTOCOL_CACHE:
        return _PROTOCOL_CACHE[core_path]
    result = subprocess.run(
        [core_path, '--protocol-version'],
        capture_output=True,
        text=True,
        timeout=2,
        env=readelf_env(),
    )
    protocol = None
    if result.returncode == 0:
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            payload = None
        if isinstance(payload, dict) and payload.get('kind') == 'libc_tool_core.protocol' and payload.get('schemaVersion') == 1:
            protocol = 1
    _PROTOCOL_CACHE[core_path] = protocol
    return protocol


def run_native_core(args, input_text, timeout=10):
    import time
    started = time.monotonic()
    core_path = find_rust_core_binary()
    if not core_path:
        return CoreInvocation(False, '', '', None, 'missing', -1, 0)
    protocol = _protocol_version_for(core_path)
    if protocol != 1:
        return CoreInvocation(False, '', core_path, protocol, 'protocol_unavailable', -1, int((time.monotonic() - started) * 1000))
    try:
        result = subprocess.run(
            [core_path] + list(args),
            input=input_text or '',
            capture_output=True,
            text=True,
            timeout=timeout,
            env=readelf_env(),
        )
    except subprocess.TimeoutExpired:
        return CoreInvocation(False, '', core_path, protocol, 'timeout', -1, int((time.monotonic() - started) * 1000))
    except OSError:
        return CoreInvocation(False, '', core_path, protocol, 'spawn_failed', -1, int((time.monotonic() - started) * 1000))
    except Exception:
        return CoreInvocation(False, '', core_path, protocol, 'spawn_failed', -1, int((time.monotonic() - started) * 1000))
    return CoreInvocation(
        result.returncode == 0,
        result.stdout or '',
        core_path,
        protocol,
        'ok' if result.returncode == 0 else 'nonzero',
        result.returncode,
        int((time.monotonic() - started) * 1000),
    )


def run_rust_core(args, input_text, timeout=10):
    invocation = run_native_core(args, input_text, timeout=timeout)
    if invocation.ok:
        return invocation.stdout
    if invocation.reason != 'missing':
        diagnose(
            'CORE_FALLBACK',
            f'原生 core 不可用: {invocation.reason}',
            severity='warning',
            suggestions=('继续使用纯 Python 回退',),
        )
    return None

def find_rust_core_binary():
    candidates = []
    env_path = os.environ.get("LIBC_TOOL_CORE")
    if env_path:
        candidates.append(env_path)
    # This file lives at <repo>/libctool/core/proc.py, so climb three levels to
    # the repository root; PROJECT_ROOT already does exactly that.
    candidates.extend([
        os.path.join(PROJECT_ROOT, 'libc_tool_core'),
        # mcpp output (current build system)
        os.path.join(PROJECT_ROOT, 'cpp', 'target', 'release', 'libc_tool_core'),
        os.path.join(os.getcwd(), 'cpp', 'target', 'release', 'libc_tool_core'),
    ])
    # mcpp uses a <target>-<hash> directory; glob keeps this stable across
    # toolchain changes without hardcoding the hash.
    for pattern in (
        os.path.join(PROJECT_ROOT, 'cpp', 'target', '*', '*', 'bin', 'libc_tool_core'),
        os.path.join(os.getcwd(), 'cpp', 'target', '*', '*', 'bin', 'libc_tool_core'),
    ):
        # mcpp writes dev and release into sibling hash directories whose names
        # say nothing about the profile, and a dev build is ~60x slower here.
        # result.json states the profile, so rank on that rather than guessing.
        matches = glob.glob(pattern)
        matches.sort(key=_mcpp_release_first)
        candidates.extend(matches)
    path_candidate = shutil.which('libc_tool_core')
    if path_candidate:
        candidates.append(path_candidate)
    for candidate in candidates:
        if not candidate or not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            continue
        if candidate.endswith('libc_tool_core') and not _core_executable(candidate):
            continue
        return candidate
    return None


def _core_executable(path):
    try:
        with open(path, 'rb') as handle:
            magic = handle.read(4)
        if magic != b'\x7fELF':
            return True
        result = subprocess.run([path, '--protocol-version'], capture_output=True, text=True, timeout=2)
        return result.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def core_profile_for_path(core_path):
    if not core_path:
        return 'unknown'
    build_dir = os.path.dirname(os.path.dirname(os.path.dirname(core_path)))
    try:
        with open(os.path.join(build_dir, 'result.json'), 'r', encoding='utf-8') as handle:
            profile = str((json.load(handle).get('data') or {}).get('configuration', {}).get('profile', '') or '')
        return profile or 'unknown'
    except (OSError, ValueError, AttributeError):
        return 'unknown'


def _mcpp_release_first(core_path):
    """Sort key for mcpp build directories: release before dev/unknown."""
    build_dir = os.path.dirname(os.path.dirname(os.path.dirname(core_path)))
    profile = ''
    try:
        with open(os.path.join(build_dir, 'result.json'), 'r', encoding='utf-8') as handle:
            profile = str((json.load(handle).get('data') or {})
                          .get('configuration', {}).get('profile', ''))
    except (OSError, ValueError, AttributeError):
        profile = ''
    return (0 if profile == 'release' else 1, core_path)


def inspect_elf_fast(elf_path):
    abs_path = os.path.abspath(elf_path)
    try:
        stat_result = os.stat(abs_path)
    except OSError:
        return None
    cache_key = (abs_path, stat_result.st_mtime_ns, stat_result.st_size)
    cached = ELF_FAST_INFO_CACHE.get(cache_key)
    if cached is not None:
        return cached
    core_output = run_rust_core(['inspect-elf', abs_path], '', timeout=5)
    if core_output is None:
        return None
    try:
        info = json.loads(core_output)
    except json.JSONDecodeError as e:
        log.debug(f"原生 core ELF JSON 解析失败: {e}")
        return None
    if not isinstance(info, dict):
        return None
    info.setdefault('build_id', None)
    info.setdefault('arch', 'unknown')
    info.setdefault('has_dynamic', False)
    info.setdefault('has_debug', False)
    info.setdefault('needed', [])
    ELF_FAST_INFO_CACHE[cache_key] = info
    return info

def module_check(name):
    try:
        spec = importlib.util.find_spec(name)
    except Exception:
        spec = None
    if spec is None:
        return False, None
    return True, spec.origin

def command_check(name):
    path = shutil.which(name)
    return bool(path), path

def require_command(name, feature=None):
    ok, path = command_check(name)
    if ok:
        return path
    feature_text = f" for {feature}" if feature else ""
    raise RuntimeError(f"missing required command{feature_text}: {name}")


def cached_file_analysis(file_path):
    abs_path = os.path.abspath(file_path)
    try:
        stat_result = os.stat(abs_path)
    except OSError:
        return {
            'strings': '',
            'objdump_t': '',
            'comment': '',
            'readelf_hn': '',
            'readelf_version': '',
        }
    cache_key = (abs_path, stat_result.st_mtime_ns, stat_result.st_size)
    cached = FILE_ANALYSIS_CACHE.get(cache_key)
    if cached is not None:
        return cached

    analysis = {
        'strings': '',
        'objdump_t': '',
        'comment': '',
        'readelf_hn': '',
        'readelf_version': '',
    }
    commands = (
        ('strings', ['strings', abs_path], None, 20),
        ('objdump_t', ['objdump', '-T', abs_path], None, 15),
        ('comment', ['readelf', '-p', '.comment', abs_path], readelf_env(), 10),
        ('readelf_hn', ['readelf', '-h', '-n', abs_path], readelf_env(), 10),
        ('readelf_version', ['readelf', '--version-info', abs_path], readelf_env(), 10),
    )
    for field, command, env, timeout in commands:
        try:
            analysis[field] = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            ).stdout
        except Exception:
            analysis[field] = ''
    FILE_ANALYSIS_CACHE[cache_key] = analysis
    return analysis
