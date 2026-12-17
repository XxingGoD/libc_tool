"""libctool: commands / cmd_core_info."""

from ..compat import log
from ..core.output import stderr_path
from ..core.proc import find_rust_core_binary, run_native_core, core_profile_for_path
from ..core.report import current_report, set_data


def run_core_info_command(_args, _parser):
    core_path = find_rust_core_binary()
    invocation = run_native_core(['--protocol-version'], '', timeout=2) if core_path else None
    mode = 'native' if invocation and invocation.ok else 'python'
    protocol = invocation.protocol if invocation and invocation.protocol == 1 else 'unavailable'
    reasons = [] if mode == 'native' else [(invocation.reason if invocation else 'missing') or 'missing']
    info = {
        'mode': mode,
        'path': core_path,
        'profile': core_profile_for_path(core_path),
        'protocol': protocol,
        'reasons': reasons,
    }
    set_data(**info)
    report = current_report()
    if report is not None:
        report.set_core(**info)
    if core_path:
        log.success(f"原生 core: {stderr_path(core_path)}")
    else:
        log.warning("原生 core 未找到，将使用纯 Python 回退")
