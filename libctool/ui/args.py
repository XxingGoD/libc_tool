"""libctool: ui / args."""

import os
import re
import shlex
import sys
from contextlib import contextmanager

from ..compat import (
    PWN_IMPORT_ERROR,
    context,
    log,
)
from ..core.elf import is_elf_file
from ..core.output import (
    die,
    stderr_choice,
    stderr_path,
    stderr_style,
)
from ..core.patch import format_patch_transition
from ..core.soname import (
    normalize_package_name_list,
    normalize_soname_list,
    parse_package_hint_specs,
)


def exit_missing_pwntools():
    message = f"缺少 pwntools，当前功能不可用: {PWN_IMPORT_ERROR}"
    log.failure(message)
    sys.exit(1)

def ensure_pwntools_loaded():
    if PWN_IMPORT_ERROR is not None:
        exit_missing_pwntools()

def normalize_cli_dependency_options(args, parser):
    try:
        extra_needed = normalize_soname_list(getattr(args, 'extra_needed', None))
        extra_packages = normalize_package_name_list(getattr(args, 'extra_package', None))
        package_hints = parse_package_hint_specs(getattr(args, 'package_hint', None))
    except ValueError as e:
        parser.error(str(e))
    return extra_needed, extra_packages, package_hints

def validate_candidate_limit(args, parser):
    candidate_limit = getattr(args, 'candidate_limit', None)
    if candidate_limit is not None and candidate_limit < 0:
        parser.error('--candidate-limit 必须大于等于 0')


def validate_selection(args, parser):
    """Validate --candidate-index and mutually exclusive automatic selection."""
    index = getattr(args, 'candidate_index', None)
    if index is None:
        return
    if index < 0:
        parser.error('--candidate-index 必须大于等于 0')
    if getattr(args, 'yes', False):
        parser.error('--candidate-index 不能与 -y/--yes 同时使用')
    if getattr(args, 'dir', None) or getattr(args, 'libc', None):
        parser.error('--candidate-index 不能与 --dir/--libc 同时使用')
    if getattr(args, 'prefer_local', False):
        parser.error('--candidate-index 不能与 --prefer-local 同时使用')
    if getattr(args, 'down', False) or getattr(args, 'destroy', False):
        parser.error('--candidate-index 不能与 --down/--destroy 同时使用')
    if getattr(args, 'command', None) == 'download' and getattr(args, 'src_dir', None):
        parser.error('--candidate-index 不能与 --src-dir 查询模式同时使用')

def require_existing_file(path, description):
    file_path = os.path.abspath(path)
    if not os.path.exists(file_path):
        die(f"{description}不存在: {stderr_path(file_path)}")
    return file_path

def require_existing_elf(path, description):
    file_path = require_existing_file(path, description)
    if not is_elf_file(file_path):
        die(f"{description}不是有效 ELF: {stderr_path(file_path)}")
    return file_path

def cli_auto_yes(args):
    return bool(getattr(args, 'yes', False))

@contextmanager
def quiet_cli_progress(enabled, level='warning'):
    if enabled:
        with context.local(log_level=level):
            yield
        return
    yield

def log_patch_completion(target_elf, plan, verbose=True):
    log.success(
        f"Patch 完成: {stderr_path(target_elf)} "
        f"(mode={stderr_choice(plan['mode'])}, loader={stderr_path(plan['loader_path'])})"
    )
    if plan.get('in_place_runtime'):
        log.warning('运行库以原地模式修改，restore 时会按 manifest 回滚共享库')
    elif plan.get('isolated_runtime_dir'):
        log.info(f"隔离运行库: {stderr_path(plan['isolated_runtime_dir'])}")
    if plan.get('manifest_path'):
        log.info(f"Patch manifest: {stderr_path(plan['manifest_path'])}")
    if not verbose:
        return
    log.info(
        "  interpreter: " + format_patch_transition(
            plan['original_state'].get('interpreter'),
            plan['patched_state'].get('interpreter'),
            formatter=stderr_path,
        )
    )
    log.info(
        "  rpath/runpath: " + format_patch_transition(
            plan['original_state'].get('effective_rpath'),
            plan['patched_state'].get('effective_rpath'),
            formatter=lambda value: stderr_style(value, 'yellow'),
        )
    )

def safe_name_fragment(value):
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', str(value or '').strip()) or 'pwn'

def shell_join_args(args):
    return " ".join(shlex.quote(str(item)) for item in args)
