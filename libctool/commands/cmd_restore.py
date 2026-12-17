"""libctool: commands / cmd_restore."""

import os
import sys

from ..compat import log
from ..core.output import stderr_path
from ..core.patch import restore_patched_elf
from ..core.report import diagnose
from ..ui.args import require_existing_elf


def run_restore_command(args, _parser):
    raw_path = getattr(args, 'elf', None)
    if not isinstance(raw_path, str) or not raw_path:
        raise RuntimeError('目标 ELF 路径不能为空')
    target_elf = os.path.abspath(raw_path)
    try:
        os.lstat(target_elf)
    except FileNotFoundError:
        # A deleted ELF may still be restored when a valid backup+manifest exists.
        pass
    except OSError:
        raise
    else:
        target_elf = require_existing_elf(raw_path, '目标 ELF ')
    try:
        restored = restore_patched_elf(target_elf)
    except (RuntimeError, OSError, ValueError) as e:
        diagnose('RESTORE_FAILED', str(e), severity='error')
        log.failure(str(e))
        sys.exit(1)
    log.success(f"已恢复 ELF: {stderr_path(restored)}")
