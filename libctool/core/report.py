"""libctool: core / report."""

from contextlib import contextmanager
from contextvars import ContextVar
import os
import re
import sys
from typing import Any, Optional

try:
    from importlib import metadata as importlib_metadata
except ImportError:  # pragma: no cover
    importlib_metadata = None

from .paths import PROJECT_ROOT

REPORT_SCHEMA_VERSION = 1
REPORT_KIND_VERSION = 1
_SEVERITIES = frozenset(('info', 'warning', 'error'))
_ANSI_RE = re.compile(r'\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))')
_CONTROL_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
_CURRENT_REPORT: ContextVar[Optional['Report']] = ContextVar('libctool_current_report', default=None)


def sanitize_text(value):
    text = str(value if value is not None else '')
    text = _ANSI_RE.sub('', text)
    text = text.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')
    return _CONTROL_RE.sub('', text)


def sanitize_data(value):
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, list):
        return [sanitize_data(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_data(item) for item in value]
    if isinstance(value, dict):
        return {sanitize_text(key): sanitize_data(item) for key, item in value.items()}
    return value


def _read_project_version():
    for root in (PROJECT_ROOT,):
        path = root and str(root) + '/pyproject.toml'
        if not path:
            continue
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                in_project = False
                for line in handle:
                    stripped = line.strip()
                    if stripped.startswith('[') and stripped.endswith(']'):
                        in_project = stripped == '[project]'
                        continue
                    if in_project:
                        match = re.match(r'^version\s*=\s*[\'"]([^\'"]+)[\'"]', stripped)
                        if match:
                            return match.group(1)
        except OSError:
            pass
    if importlib_metadata is not None:
        try:
            return importlib_metadata.version('libctool')
        except Exception:  # noqa: BLE001
            pass
    return 'unknown'


def tool_version():
    return _read_project_version()


def _stream_is_tty(stream):
    try:
        return bool(stream is not None and hasattr(stream, 'isatty') and stream.isatty())
    except Exception:  # noqa: BLE001
        return False


def _env_agent_requested():
    return not (_stream_is_tty(sys.stdin) and _stream_is_tty(sys.stdout))


class Report:
    def __init__(self, agent=False, json_mode=False):
        self.agent = bool(agent or json_mode)
        self.json_mode = bool(json_mode)
        self.data = None
        self.diagnostics = []
        self.effects = []
        self.core = {
            'mode': 'python',
            'path': None,
            'profile': 'unknown',
            'protocol': 'unavailable',
            'reasons': [],
        }
        self.command = None
        self.exit_code = 0
        self.ok = True

    def set_core(self, **fields):
        self.core.update(fields)

    def diagnose(self, code, message, severity='error', suggestions=()):
        if severity not in _SEVERITIES:
            severity = 'error'
        clean_code = sanitize_text(code)
        clean_message = sanitize_text(message)
        clean_suggestions = [sanitize_text(item) for item in (suggestions or ())]
        for item in self.diagnostics:
            if (
                item.get('code') == clean_code
                and item.get('message') == clean_message
                and item.get('severity') == severity
            ):
                existing = item.get('suggestions', [])
                for suggestion in clean_suggestions:
                    if suggestion not in existing:
                        existing.append(suggestion)
                return
        self.diagnostics.append({
            'code': clean_code,
            'severity': severity,
            'message': clean_message,
            'suggestions': clean_suggestions,
        })

    def has_diagnostic(self, code=None, severity=None, contains=None):
        for item in self.diagnostics:
            if code is not None and item.get('code') != code:
                continue
            if severity is not None and item.get('severity') != severity:
                continue
            if contains is not None and contains not in item.get('message', ''):
                continue
            return True
        return False

    def has_error(self):
        return any(item.get('severity') == 'error' for item in self.diagnostics)

    def effect(self, effect_type, target):
        target_text = sanitize_text(target)
        record = {'type': sanitize_text(effect_type), 'target': target_text}
        if record not in self.effects:
            self.effects.append(record)

    def set_data(self, **fields):
        if not isinstance(self.data, dict):
            self.data = {}
        self.data.update(fields)

    def can_prompt(self):
        if self.agent or self.json_mode:
            return False
        return _stream_is_tty(sys.stdin) and _stream_is_tty(sys.stdout)

    def abort(self, code, message, status=1, suggestions=()):
        self.diagnose(code, message, severity='error', suggestions=suggestions)
        self.ok = False
        self.exit_code = status
        if not self.json_mode:
            try:
                from .output import stderr_style
                from ..compat import log as compat_log
                compat_log.failure(stderr_style(message, 'red') if sys.stderr.isatty() else message)
                for suggestion in suggestions or ():
                    compat_log.info(suggestion)
            except Exception:  # noqa: BLE001
                pass
        raise SystemExit(status)


_CURRENT = _CURRENT_REPORT


@contextmanager
def report_scope(agent=False, json_mode=False):
    report = Report(agent=bool(agent or json_mode), json_mode=json_mode)
    token = _CURRENT.set(report)
    try:
        yield report
    finally:
        _CURRENT.reset(token)


def current_report():
    return _CURRENT.get()


def diagnose(code, message, severity='error', suggestions=()):
    report = current_report()
    if report is not None:
        report.diagnose(code, message, severity=severity, suggestions=suggestions)


def effect(effect_type, target):
    report = current_report()
    if report is not None:
        report.effect(effect_type, target)


def set_data(**fields):
    report = current_report()
    if report is not None:
        report.set_data(**fields)


def can_prompt():
    report = current_report()
    if report is not None:
        return report.can_prompt()
    if os.environ.get('LIBC_TOOL_AGENT') == '1':
        return False
    return True


def os_environ_agent():
    try:
        return os.environ.get('LIBC_TOOL_AGENT') == '1'
    except Exception:  # noqa: BLE001
        return False


def abort(code, message, status=1, suggestions=()):
    report = current_report()
    if report is not None:
        report.abort(code, message, status=status, suggestions=suggestions)
    raise SystemExit(status)


def _json_report(report, command, ok=None, exit_code=None, data=None, core=None, kind=None):
    if data is not None:
        report.data = data
    if core is not None:
        report.core.update(core)
    if ok is None:
        ok = report.ok
    if exit_code is None:
        exit_code = report.exit_code
    if report.data is not None:
        report.data = sanitize_data(report.data)
    return {
        'schemaVersion': REPORT_SCHEMA_VERSION,
        'kind': kind or ('libc_tool.' + (command or 'usage')),
        'kindVersion': REPORT_KIND_VERSION,
        'ok': bool(ok),
        'exitCode': int(exit_code),
        'tool': {
            'name': 'libc_tool',
            'version': tool_version(),
            'core': {
                'mode': sanitize_text(report.core.get('mode', 'python')),
                'path': sanitize_text(report.core.get('path')) if report.core.get('path') is not None else None,
                'profile': sanitize_text(report.core.get('profile', 'unknown')),
                'protocol': sanitize_text(report.core.get('protocol', 'unavailable')),
                'reasons': [sanitize_text(item) for item in report.core.get('reasons', [])],
            },
        },
        'data': report.data,
        'effects': list(report.effects),
        'diagnostics': [dict(item, suggestions=list(item.get('suggestions', ()))) for item in report.diagnostics],
    }


def emit_machine_report(report, command=None, ok=None, exit_code=None, data=None, core=None, kind=None):
    import json
    payload = _json_report(
        report,
        command=command or report.command,
        ok=ok,
        exit_code=exit_code,
        data=data,
        core=core,
        kind=kind,
    )
    line = json.dumps(payload, ensure_ascii=False, separators=(',', ':')) + '\n'
    try:
        from .output import write_machine_stdout
        write_machine_stdout(line)
    except Exception:  # noqa: BLE001
        stream = sys.__stdout__ if getattr(sys, '__stdout__', None) is not None else sys.stdout
        if stream is not None:
            stream.write(line)
            stream.flush()
    return payload
