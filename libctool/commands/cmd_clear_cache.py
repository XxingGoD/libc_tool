"""libctool: commands / cmd_clear_cache."""

import os

from ..compat import log
from ..core.cache import (
    clear_libc_tool_cache,
    format_bytes,
)
from ..core.report import effect, set_data
from ..core.output import (
    stderr_number,
    stderr_path,
)


def run_clear_cache_command(_args, _parser):
    result = clear_libc_tool_cache()
    set_data(removed=[path for path, _size in result['removed']], skipped=list(result['skipped']), bytes=result['bytes'])
    for path, size in result['removed']:
        effect('dir_removed' if os.path.isdir(path) else 'file_removed', path)
        log.success(f"已清理缓存: {stderr_path(path)} ({stderr_number(format_bytes(size))})")
    if not result['removed']:
        log.info("没有可清理的缓存")
    else:
        log.success(f"缓存清理完成，释放 {stderr_number(format_bytes(result['bytes']))}")
