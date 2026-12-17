"""pwntools bridge.

The original single-file script did ``from pwn import *`` and relied on module
globals.  Keeping that indirection in one place lets every other module import
an explicit name, and lets the tool run without pwntools installed.
"""
import os
import sys

PWN_IMPORT_ERROR = None

_ORIGINAL_STDOUT = sys.stdout
_IMPORT_STDOUT_DUP = None
_IMPORT_STDOUT_REDIRECTED = False


def _machine_import_requested():
    if os.environ.get('LIBC_TOOL_AGENT') == '1':
        return True
    argv = list(getattr(sys, 'argv', ())[1:])
    for token in argv:
        if token == '--':
            break
        if token in ('--agent', '--json'):
            return True
    return False


def _redirect_import_stdout():
    global _IMPORT_STDOUT_DUP, _IMPORT_STDOUT_REDIRECTED
    if _IMPORT_STDOUT_REDIRECTED:
        return
    try:
        stdout_fd = sys.stdout.fileno()
        stderr_fd = sys.stderr.fileno()
        if stdout_fd != stderr_fd:
            _IMPORT_STDOUT_DUP = os.dup(stdout_fd)
            os.dup2(stderr_fd, stdout_fd)
    except Exception:
        pass
    sys.stdout = sys.stderr
    _IMPORT_STDOUT_REDIRECTED = True


def restore_import_stdout():
    pass

try:
    from pwn import (
        ELF,
        BytesIO,
        PwnlibException,
        context,
        libcdb,
        log,
        text,
    )
except Exception as _import_error:  # pwntools is optional
    PWN_IMPORT_ERROR = _import_error
    from contextlib import contextmanager

    class PwnlibException(Exception):
        """Stand-in so error handling works without pwntools installed."""

    class _FallbackContext:
        cache_dir = None
        log_level = 'info'

        @contextmanager
        def local(self, **kwargs):
            old_values = {}
            for key, value in kwargs.items():
                old_values[key] = getattr(self, key, None)
                setattr(self, key, value)
            try:
                yield self
            finally:
                for key, value in old_values.items():
                    setattr(self, key, value)

    class _FallbackLog:
        LEVELS = {
            'debug': 10, 'info': 20, 'success': 20, 'warning': 30,
            'warn': 30, 'error': 40, 'failure': 40,
        }
        PREFIXES = {
            'debug': '*', 'info': '*', 'success': '+', 'warning': '!',
            'error': 'x', 'failure': '-',
        }

        def _emit(self, level_name, message):
            current_level = str(getattr(context, 'log_level', 'info') or 'info').lower()
            current_value = self.LEVELS.get(current_level, 20)
            level_value = self.LEVELS.get(level_name, 20)
            if level_value < current_value:
                return
            prefix = self.PREFIXES.get(level_name, '*')
            sys.stderr.write(f"[{prefix}] {message}\n")

        def debug(self, message):
            self._emit('debug', message)

        def info(self, message):
            self._emit('info', message)

        def success(self, message):
            self._emit('success', message)

        def warning(self, message):
            self._emit('warning', message)

        warn = warning

        def error(self, message):
            self._emit('error', message)
            raise PwnlibException(message)

        def failure(self, message):
            self._emit('failure', message)

        def critical(self, message):
            self._emit('error', message)

    class _FallbackText:
        pass

    ELF = None
    libcdb = None
    context = _FallbackContext()
    log = _FallbackLog()
    text = _FallbackText()

    class BytesIO(__import__('io').BytesIO):
        pass


class _LogProxy:
    def __init__(self, target):
        self._target = target

    def _record(self, level, args):
        try:
            from .core.report import current_report
            report = current_report()
            if report is None:
                return
            message = ' '.join(str(item) for item in args) if args else ''
            if not message:
                return
            lowered = message.lower()
            if level in ('warning', 'warn', 'failure', 'error', 'critical'):
                # Avoid duplicating a specific diagnostic with the same text.
                if report.has_diagnostic(contains=message):
                    return
                severity = 'warning' if level in ('warning', 'warn') else 'error'
                report.diagnose('COMMAND_FAILED', message, severity=severity)
        except Exception:
            pass

    def __getattr__(self, name):
        attr = getattr(self._target, name)
        if name in ('warning', 'warn', 'failure', 'error', 'critical'):
            def wrapped(*args, **kwargs):
                self._record(name, args)
                return attr(*args, **kwargs)
            return wrapped
        return attr


try:
    log = _LogProxy(log)
except Exception:
    pass


__all__ = [
    'ELF',
    'BytesIO',
    'PWN_IMPORT_ERROR',
    'PwnlibException',
    'context',
    'libcdb',
    'log',
    'text',
]
