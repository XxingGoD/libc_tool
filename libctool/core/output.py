"""libctool: core / output."""

from contextlib import contextmanager
import os
import sys

from ..compat import (
    log,
    text,
)


_MACHINE_STDOUT_FD = None


def write_machine_stdout(data):
    if _MACHINE_STDOUT_FD is not None:
        os.write(_MACHINE_STDOUT_FD, data.encode('utf-8'))
        return
    stream = sys.__stdout__ if getattr(sys, '__stdout__', None) is not None else sys.stdout
    if stream is not None:
        stream.write(data)
        stream.flush()


ANSI_CODES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
}

def stream_supports_color(stream):
    if os.environ.get("NO_COLOR") is not None:
        return False
    force_color = os.environ.get("FORCE_COLOR")
    if force_color is not None and force_color != "0":
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    try:
        return stream.isatty()
    except Exception:
        return False

def colorize(text, *styles, stream):
    text = str(text)
    styler = getattr(globals().get('text'), "_".join(styles), None)
    if callable(styler):
        return styler(text)
    if not stream_supports_color(stream):
        return text
    prefix = "".join(ANSI_CODES[name] for name in styles if name in ANSI_CODES)
    if not prefix:
        return text
    return f"{prefix}{text}{ANSI_CODES['reset']}"

def stdout_style(text, *styles):
    return colorize(text, *styles, stream=sys.stdout)

def stderr_style(text, *styles):
    return colorize(text, *styles, stream=sys.stderr)

def stdout_heading(text):
    return stdout_style(text, "bold", "blue")

def stdout_number(value):
    return stdout_style(value, "bold", "yellow")

def stdout_path(text):
    return stdout_style(text, "bold", "cyan")

def stdout_ok(text):
    return stdout_style(text, "bold", "green")

def stderr_name(text):
    return stderr_style(text, "bold", "cyan")

def stderr_path(text):
    return stderr_style(text, "bold", "cyan")

def stderr_number(value):
    return stderr_style(value, "bold", "yellow")

def stderr_version(value):
    return stderr_style(value, "bold", "magenta")

def stderr_hash(value):
    return stderr_style(value, "bold", "green")

def stderr_choice(value):
    return stderr_style(value, "bold", "blue")

def stderr_hint(text):
    return stderr_style(text, "bold", "green")

def die(message):
    """Report a fatal error and exit.  pwntools' log.error() raises instead of
    exiting, which turns every user error into a traceback."""
    log.failure(message)
    sys.exit(1)


@contextmanager
def machine_streams(enabled, *, disable_stdin=False):
    """Isolate machine output from library/subprocess noise.

    Real file descriptors are redirected so native and Python writes cannot
    touch stdout; StringIO-like test streams have no fileno and only need the
    Python-level redirect.
    """
    global _MACHINE_STDOUT_FD
    if not enabled:
        yield
        return
    saved_stdout = sys.stdout
    saved_fd = None
    saved_stdin_fd = None
    try:
        try:
            sys.stdout.flush()
        except Exception:
            pass
        try:
            stderr_fd = sys.stderr.fileno()
            stdout_fd = sys.stdout.fileno()
        except Exception:
            stderr_fd = None
            stdout_fd = None
        if stdout_fd is not None and stderr_fd is not None and stdout_fd != stderr_fd:
            if _MACHINE_STDOUT_FD is None:
                saved_fd = os.dup(stdout_fd)
                _MACHINE_STDOUT_FD = saved_fd
            else:
                saved_fd = _MACHINE_STDOUT_FD
                _MACHINE_STDOUT_FD = os.dup(saved_fd)
                os.dup2(stderr_fd, stdout_fd)
        sys.stdout = sys.stderr
        if disable_stdin:
            try:
                stdin_fd = sys.stdin.fileno()
                saved_stdin_fd = os.dup(stdin_fd)
                devnull = os.open(os.devnull, os.O_RDONLY)
                try:
                    os.dup2(devnull, stdin_fd)
                finally:
                    os.close(devnull)
            except Exception:
                saved_stdin_fd = None
        yield
    finally:
        try:
            sys.stdout.flush()
        except Exception:
            pass
        if saved_fd is not None:
            try:
                sys.stdout.flush()
            except Exception:
                pass
            try:
                os.dup2(saved_fd, 1)
            finally:
                try:
                    os.close(saved_fd)
                except OSError:
                    pass
                _MACHINE_STDOUT_FD = None
        if saved_stdin_fd is not None:
            try:
                os.dup2(saved_stdin_fd, 0)
            finally:
                try:
                    os.close(saved_stdin_fd)
                except OSError:
                    pass
        sys.stdout = saved_stdout
