"""libctool: core / dbsync.

Install and refresh the third-party ``niklasb/libc-database`` checkout.

The upstream ``get`` script is extremely chatty (one multi-line echo per
package, hundreds of packages).  This module keeps that output in a log file
and surfaces a compact progress bar instead.
"""

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.request


def _progress_color_enabled(stream):
    if os.environ.get('NO_COLOR') is not None:
        return False
    if str(os.environ.get('TERM', '')).lower() == 'dumb':
        return False
    try:
        return bool(stream.isatty())
    except Exception:  # noqa: BLE001
        return False


def _display_width(stream):
    try:
        columns = stream.get_fileno() and os.get_terminal_size(stream.fileno()).columns
    except Exception:  # noqa: BLE001
        columns = None
    if not columns:
        columns = int(os.environ.get('COLUMNS') or 80)
    return max(1, int(columns or 80))


def _fit_progress_text(done, total, label, width, status='running', elapsed=None, color_enabled=False):
    """Build a terminal-width-aware progress line while preserving render_bar."""
    code = {'running': '\033[36m', 'ok': '\033[32m', 'failed': '\033[31m'}.get(status)
    word = {'running': 'RUN', 'ok': 'OK', 'failed': 'FAIL'}.get(status, 'RUN')
    if not color_enabled:
        code = None
    if width < 48:
        line = f'{word} {label} {int(done)}'
        if total is not None and total > 0:
            line += f'/{int(total)}'
        return line[:max(0, width - 1)]
    label_text = str(label or '')
    max_label = max(8, min(28, width - 42))
    if len(label_text) > max_label:
        label_text = label_text[:max(3, max_label - 3)] + '...'
    bar_width = 28 if width >= 80 else max(8, min(20, width - 48))
    prefix = f'{word} {label_text} ' if label_text else f'{word} '
    plain = prefix + render_bar(done, total, '', width=bar_width).lstrip()
    if elapsed is not None:
        plain += f' {int(elapsed)}s'
    plain = plain[:max(0, width - 1)]
    if code:
        return f'{code}{plain}\033[0m'
    return plain

DB_REPO_URL = 'https://github.com/niklasb/libc-database.git'
DEFAULT_GH_PROXY = 'https://gh-proxy.com/'

_FUNCTION_RE = re.compile(r'^\s*(?:function\s+)?([A-Za-z0-9_.-]+)\s*\(\)\s*\{')
_GET_DEBIAN_RE = re.compile(r'^\s*get_all_debian\s+(.+)$')
_GET_ID_RE = re.compile(r'^\s*-> ID: (\S+)\s*$')


def default_repo_dir():
    return os.path.expanduser('~/CtfTools/libc-database')

def proxied_url(url, proxy=DEFAULT_GH_PROXY):
    proxy = (proxy or '').strip()
    if not proxy:
        return url
    return proxy.rstrip('/') + '/' + url

def repo_is_ready(repo_dir):
    return os.path.isfile(os.path.join(repo_dir, 'get'))

def count_db_entries(db_dir):
    try:
        names = os.listdir(db_dir)
    except OSError:
        return 0
    total = 0
    for name in names:
        if not name.endswith('.so'):
            continue
        try:
            if os.path.isfile(os.path.join(db_dir, name)):
                total += 1
        except OSError:
            continue
    return total

def _remove_tree(path):
    try:
        shutil.rmtree(path)
    except OSError:
        pass

def _git_clone(url, repo_dir, run):
    return run(
        ['git', 'clone', '--depth', '1', url, repo_dir],
        capture_output=True,
        text=True,
        timeout=900,
    )

def clone_repo(repo_dir, proxy=DEFAULT_GH_PROXY, run=subprocess.run):
    parent = os.path.dirname(os.path.abspath(repo_dir))
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError:
        pass
    attempts = [proxied_url(DB_REPO_URL, proxy), DB_REPO_URL]
    for index, url in enumerate(attempts):
        _remove_tree(repo_dir)
        try:
            result = _git_clone(url, repo_dir, run)
        except Exception:
            result = None
        if result is not None and getattr(result, 'returncode', 1) == 0:
            return True
        if index + 1 >= len(attempts):
            break
    _remove_tree(repo_dir)
    return False

def ensure_repo(repo_dir, proxy=DEFAULT_GH_PROXY, allow_clone=True):
    if repo_is_ready(repo_dir):
        return True
    if not allow_clone:
        return False
    return clone_repo(repo_dir, proxy=proxy)

def _split_categories(categories):
    if isinstance(categories, str):
        categories = categories.replace(',', ' ').split()
    return [str(category) for category in (categories or ())]

def _get_debian_lines(script_text, categories):
    wanted = set(_split_categories(categories))
    lines = []
    current = None
    for line in script_text.splitlines():
        match = _FUNCTION_RE.match(line)
        if match:
            current = match.group(1) if match.group(1) in wanted else None
            continue
        if line.startswith('}'):
            current = None
            continue
        if current is None:
            continue
        match = _GET_DEBIAN_RE.match(line)
        if match:
            lines.append(match.group(1))
    return lines

def _decode_listing(data):
    if isinstance(data, bytes):
        return data.decode('utf-8', 'replace')
    return data

def _default_fetch(url):
    last_error = None
    for _attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                return _decode_listing(response.read())
        except Exception as exc:  # noqa: BLE001 - retried, then reported
            last_error = exc
    raise last_error

def count_candidates(repo_dir, categories, fetch=None):
    if fetch is None:
        fetch = _default_fetch
    get_path = os.path.join(repo_dir, 'get')
    try:
        with open(get_path, 'r', encoding='utf-8', errors='replace') as handle:
            script_text = handle.read()
    except OSError:
        return None

    entries = []
    for raw in _get_debian_lines(script_text, categories):
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = raw.split()
        if len(parts) < 3:
            continue
        url = parts[1]
        pkgname = parts[2]
        if not url or not pkgname:
            continue
        entries.append((url, pkgname))

    if not entries:
        return None

    total = 0
    # One filename can appear in several pools (main, -security, old-releases);
    # upstream's id check downloads it once, so dedupe across listings.
    seen = set()
    for url, pkgname in entries:
        try:
            listing = fetch(url + '/')
        except Exception:  # noqa: BLE001 - indeterminate progress bar
            return None
        if listing is None:
            return None
        listing = _decode_listing(listing)
        regex = re.escape(pkgname) + r'(?:-i386|-amd64|-x32)?_[^"]*(?:amd64|i386)\.deb'
        try:
            matches = re.finditer(regex, listing)
            for match in matches:
                filename = match.group(0)
                # Keep only matches that sit inside an href value, i.e. the
                # next character closes the attribute.  The same name appears
                # again as link text ("<a href=\"X\">X</a>"), which upstream
                # downloads and then skips via its id check; counting it would
                # double the total.  A malformed "href=\"X</a>\"" is rejected
                # here too, by the same rule.
                end = match.end()
                if end >= len(listing) or listing[end] != '"':
                    continue
                if filename in seen:
                    continue
                seen.add(filename)
                total += 1
        except TypeError:
            return None
    return total

def parse_get_ids(line):
    match = _GET_ID_RE.match(line)
    if not match:
        return None
    return match.group(1)

def _truncate(text, limit):
    if limit <= 0:
        return ''
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[:limit - 3] + '...'

def render_bar(done, total, label='', width=28):
    width = max(1, int(width))
    label = str(label or '')
    prefix = '  ['
    if total is None or total <= 0:
        line = prefix + 'computing'.center(width) + ']  %d libc' % int(done)
        if label:
            room = 100 - len(line) - 2
            if room > 0:
                line += '  ' + _truncate(label, room)
        return line

    done = max(0, min(int(done), int(total)))
    percentage = int(done * 100 / total)
    filled = int(width * done / total)
    if done >= total:
        body = '=' * width
    elif filled <= 0:
        body = ' ' * width
    else:
        body = '=' * (filled - 1) + '>' + ' ' * (width - filled)
    line = prefix + body + ']  %d/%d %d%%' % (done, total, percentage)
    if label:
        room = 100 - len(line) - 2
        if room > 0:
            line += '  ' + _truncate(label, room)
    return line

def _default_log_path():
    base = os.environ.get('XDG_CACHE_HOME') or os.path.expanduser('~/.cache')
    return os.path.join(base, 'libctool', 'dbsync.log')

def _is_tty(stream):
    isatty = getattr(stream, 'isatty', None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except Exception:  # noqa: BLE001 - treat broken streams as pipes
        return False

def sync_repo(repo_dir, categories=('ubuntu',), proxy=DEFAULT_GH_PROXY,
              log_path=None, progress=True, stream=sys.stderr, fetch=None):
    categories = tuple(_split_categories(categories))
    log_path = log_path or _default_log_path()
    log_dir = os.path.dirname(os.path.abspath(log_path))
    try:
        os.makedirs(log_dir, exist_ok=True)
    except OSError:
        pass

    if not ensure_repo(repo_dir, proxy=proxy):
        return {
            'ok': False,
            'reason': 'repo unavailable',
            'returncode': None,
            'total': None,
            'done': 0,
            'db_entries': count_db_entries(os.path.join(repo_dir, 'db')),
            'log': log_path,
        }

    total = count_candidates(repo_dir, categories, fetch=fetch)
    if progress and stream is None:
        progress = False
    use_tty = progress and _is_tty(stream)
    color_enabled = use_tty and _progress_color_enabled(stream)
    display_width = _display_width(stream) if use_tty else 100
    last_width = 0

    done = 0
    last_label = ''
    last_emitted = None
    last_percentage = None

    def _line(frame_done, status):
        text_value = _fit_progress_text(
            frame_done,
            0 if total is None else total,
            last_label,
            display_width,
            status=status,
            color_enabled=color_enabled,
        )
        if not color_enabled:
            return text_value
        return text_value

    def emit(force=False):
        nonlocal last_emitted, last_percentage, last_width
        if not progress:
            return
        if total is not None and total > 0:
            percentage = int(min(done, total) * 100 / total)
        else:
            percentage = None
        if use_tty:
            text_value = _line(done, 'running')
            padded = max(last_width - len(text_value), 0)
            stream.write('\r' + text_value + (' ' * padded))
            last_width = len(text_value)
            stream.flush()
            last_emitted = done
            last_percentage = percentage
            return
        if not force:
            due = last_emitted is None or done - last_emitted >= 25
            if percentage is not None and last_percentage is not None:
                due = due or (percentage - last_percentage) >= 10
            if not due:
                return
        stream.write(_line(done, 'running') + '\n')
        stream.flush()
        last_emitted = done
        last_percentage = percentage

    def finish(final_done, status='ok'):
        nonlocal last_width
        if not progress:
            return
        if use_tty:
            text_value = _line(final_done, status)
            padded = max(last_width - len(text_value), 0)
            stream.write('\r' + text_value + (' ' * padded) + '\n')
            last_width = 0
            stream.flush()
        else:
            stream.write(_line(final_done, status) + '\n')
            stream.flush()

    emit(force=True)

    command = ['bash', 'get'] + list(categories)
    returncode = 1
    try:
        process = subprocess.Popen(
            command,
            cwd=repo_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except Exception as exc:  # noqa: BLE001 - never raise on child failure
        try:
            with open(log_path, 'a', encoding='utf-8', errors='replace') as log:
                log.write('failed to start %s: %s\n' % (' '.join(command), exc))
        except OSError:
            pass
        finish(done, 'failed')
        return {
            'ok': False,
            'reason': 'spawn failed',
            'returncode': None,
            'total': total,
            'done': done,
            'db_entries': count_db_entries(os.path.join(repo_dir, 'db')),
            'log': log_path,
        }

    read_failed = False
    try:
        with open(log_path, 'w', encoding='utf-8', errors='replace') as log:
            if process.stdout is not None:
                for line in process.stdout:
                    log.write(line)
                    package_id = parse_get_ids(line)
                    if package_id is not None:
                        done += 1
                        last_label = package_id
                        emit()
        returncode = process.wait()
    except Exception as exc:  # noqa: BLE001 - never raise on child failure
        read_failed = True
        try:
            with open(log_path, 'a', encoding='utf-8', errors='replace') as log:
                log.write('error while reading %s: %s\n' % (' '.join(command), exc))
        except OSError:
            pass
        try:
            returncode = process.wait()
        except Exception:  # noqa: BLE001
            returncode = 1

    if returncode == 0 and not read_failed:
        final_done = total if total is not None else done
        status = 'ok'
    else:
        final_done = done
        status = 'failed'
    finish(final_done, status)

    return {
        'ok': returncode == 0 and not read_failed,
        'returncode': returncode,
        'total': total,
        'done': done,
        'db_entries': count_db_entries(os.path.join(repo_dir, 'db')),
        'log': log_path,
    }

def _parse_categories(values):
    categories = []
    for value in values or ():
        categories.extend(value.replace(',', ' ').split())
    return categories

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='libctool.core.dbsync',
        description='Install/refresh the libc-database checkout.',
    )
    parser.add_argument('--repo', default=default_repo_dir(),
                        help='path to the libc-database checkout (default: %(default)s)')
    parser.add_argument('--categories', nargs='+', default=['ubuntu'],
                        help="categories passed to libc-database's ./get (default: ubuntu)")
    parser.add_argument('--proxy', default=DEFAULT_GH_PROXY,
                        help='GitHub proxy prefix for cloning (default: %(default)s)')
    parser.add_argument('--no-proxy', dest='no_proxy', action='store_true',
                        help='clone directly from GitHub, without a proxy')
    parser.add_argument('--log', default=None,
                        help='path to the sync log file')
    parser.add_argument('--no-progress', dest='no_progress', action='store_true',
                        help='do not render a progress bar')
    parser.add_argument('--no-clone', dest='no_clone', action='store_true',
                        help='fail instead of cloning a missing checkout')
    args = parser.parse_args(argv)

    repo_dir = os.path.expanduser(args.repo)
    proxy = '' if args.no_proxy else args.proxy
    categories = _parse_categories(args.categories)

    if not categories:
        sys.stderr.write('[-] libc-database sync failed: no categories given\n')
        return 1

    if args.no_clone and not ensure_repo(repo_dir, proxy=proxy, allow_clone=False):
        sys.stderr.write(
            '[-] libc-database sync failed: repo unavailable at %s; log: %s\n'
            % (repo_dir, args.log or _default_log_path())
        )
        return 1

    result = sync_repo(
        repo_dir,
        categories=tuple(categories),
        proxy=proxy,
        log_path=args.log,
        progress=not args.no_progress,
    )
    if not result.get('ok'):
        detail = result.get('reason') or ('return code %s' % result.get('returncode'))
        sys.stderr.write(
            '[-] libc-database sync failed: %s; log: %s\n'
            % (detail, result.get('log'))
        )
        return 1

    sys.stderr.write(
        '[+] libc-database: %d libc (synced %d package(s) from %s)\n'
        % (result.get('db_entries', 0), result.get('done', 0), ', '.join(categories))
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
