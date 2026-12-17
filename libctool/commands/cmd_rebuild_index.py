"""libctool: commands / cmd_rebuild_index."""

import sys

from ..compat import log
from ..core.index import rebuild_index_cache
from ..ui.args import ensure_pwntools_loaded
from ..core.report import current_report, set_data


def run_rebuild_index_command(_args, _parser):
    ensure_pwntools_loaded()
    log.info("重建索引缓存...")
    if not rebuild_index_cache(force=True, quiet=False):
        sys.exit(1)
    report = current_report()
    if report is not None and not report.has_diagnostic('INDEX_CACHE_WRITE_FAILED') and not report.data:
        set_data(entriesCount=0, cachePath=None, persisted=False)
    if report is not None and report.has_diagnostic('INDEX_CACHE_WRITE_FAILED'):
        sys.exit(1)
    log.success("索引缓存已重建")
