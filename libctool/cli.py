"""libctool: cli."""

import argparse
import json
import os
import subprocess
import sys

from .commands.cmd_clear_cache import run_clear_cache_command
from .commands.cmd_core_info import run_core_info_command
from .commands.cmd_docker import run_docker_command
from .commands.cmd_doctor import run_doctor_command
from .commands.cmd_download import run_download_command
from .commands.cmd_find import run_find_command
from .commands.cmd_patch import run_patch_command
from .commands.cmd_rebuild_index import run_rebuild_index_command
from .commands.cmd_restore import run_restore_command
from .compat import (  # noqa: F401  (PWN_IMPORT_ERROR re-exported)
    PWN_IMPORT_ERROR,
    PwnlibException,
    log,
)
from .core.output import machine_streams, stderr_choice
from .core.report import (
    REPORT_SCHEMA_VERSION,
    abort as report_abort,
    current_report,
    diagnose,
    emit_machine_report,
    report_scope,
    set_data,
    tool_version,
)


ORIGINAL_ARGV = sys.argv[1:]


def _machine_args(argv):
    if os.environ.get('LIBC_TOOL_AGENT') == '1':
        return True, True
    machine = False
    json_mode = False
    for token in argv or ():
        if token == '--':
            break
        if token == '--agent':
            machine = True
        elif token == '--json':
            machine = True
            json_mode = True
    return machine, json_mode


def _early_import_redirect():
    if not any(_machine_args(ORIGINAL_ARGV)):
        return None
    import os
    saved_stdout = sys.stdout
    saved_fd = None
    try:
        stdout_fd = sys.stdout.fileno()
        stderr_fd = sys.stderr.fileno()
        if stdout_fd != stderr_fd:
            saved_fd = os.dup(stdout_fd)
            os.dup2(stderr_fd, stdout_fd)
    except Exception:
        saved_fd = None
    sys.stdout = sys.stderr
    return saved_stdout, saved_fd


_EARLY_REDIRECT = _early_import_redirect()

def add_dependency_args(parser):
    parser.add_argument('--extra-needed', action='append', default=None, help='手动追加要检查/补全的共享库 soname，可重复指定')
    parser.add_argument('--extra-package', action='append', default=None, help='手动追加要下载的 Debian/Ubuntu 包名，可重复指定')
    parser.add_argument('--package-hint', action='append', default=None, help='手动指定 soname 到 Debian/Ubuntu 包名候选映射，例如 libssl.so.1.1=libssl1.1')

def add_candidate_args(parser):
    parser.add_argument('--all-variants', action='store_true', help='显示并可选择所有 libc 子版本，不按家族合并')
    parser.add_argument('--candidate-limit', type=int, default=20, help='候选 libc 显示/可选上限，默认 20，传 0 表示不限制')
    parser.add_argument('--yes', '-y', action='store_true', help='自动选择推荐候选并确认后续提示，同时精简终端输出')

def add_patch_behavior_args(parser):
    parser.add_argument('--patch-mode', choices=('rpath', 'replace-needed'), default='rpath', help='patch 模式，默认 rpath')
    parser.add_argument('--no-verify', action='store_true', help='patch 后不执行 loader --list 验证')
    parser.add_argument(
        '--in-place-runtime',
        action='store_true',
        help='显式允许直接修改 --dir/--libc 同目录中的共享库；默认使用隔离运行库副本',
    )

def supported_cli_commands():
    return [
        'find',
        'download',
        'patch',
        'docker',
        'restore',
        'doctor',
        'rebuild-index',
        'clear-cache',
        'core-info',
        'capabilities',
    ]

def supported_cli_command_aliases():
    return {
        'f': 'find',
        'dl': 'download',
        'dlo': 'download',
        'pt': 'patch',
        'p': 'patch',
        'dk': 'docker',
        'rs': 'restore',
        'r': 'restore',
        'dr': 'doctor',
        'do': 'doctor',
        'reb': 'rebuild-index',
        'ri': 'rebuild-index',
        'cc': 'clear-cache',
        'ci': 'core-info',
    }

def _preprocess_machine_flags(argv):
    """Extract global --agent/--json before -- and resolve the first command token."""
    raw = list(argv or ())
    machine = False
    json_mode = False
    cleaned = []
    command_resolved = False
    # The first positional is the command; option values before it are not
    # candidates for alias/prefix expansion (e.g. --flag find is a value).
    command_tokens = set(supported_cli_commands()) | set(supported_cli_command_aliases())
    index = 0
    while index < len(raw):
        token = raw[index]
        if token == '--':
            cleaned.extend(raw[index:])
            break
        if token == '--agent':
            machine = True
            index += 1
            continue
        if token == '--json':
            machine = True
            json_mode = True
            index += 1
            continue
        if not command_resolved and not token.startswith('-') and (
            token in command_tokens or any(command.startswith(token) for command in supported_cli_commands())
        ):
            resolved = _resolve_command_token(token)
            cleaned.append(resolved)
            command_resolved = True
        else:
            cleaned.append(token)
        index += 1
    return cleaned, machine, json_mode


def _resolve_command_token(token):
    commands = supported_cli_commands()
    aliases = supported_cli_command_aliases()
    if token in commands:
        return token
    if token in aliases:
        return aliases[token]
    matches = [command for command in commands if command.startswith(token)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise _UsageError(
            '命令前缀有歧义: ' + token + ' -> ' + ', '.join(sorted(matches))
        )
    return token


class _UsageError(Exception):
    pass


class _ReportArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise _UsageError(message)

    def exit(self, status=0, message=None):
        if status:
            raise _UsageError(message or self.format_usage())
        raise SystemExit(0)


def resolve_cli_command_prefix(argv):
    argv = list(argv or ())
    if not argv:
        return argv
    head = argv[0]
    if not head or head.startswith('-'):
        return argv
    commands = supported_cli_commands()
    aliases = supported_cli_command_aliases()
    if head in commands:
        return argv
    if head in aliases:
        resolved = list(argv)
        resolved[0] = aliases[head]
        return resolved
    matches = [command for command in commands if command.startswith(head)]
    if len(matches) == 1:
        resolved = list(argv)
        resolved[0] = matches[0]
        return resolved
    if not matches:
        return argv
    log.failure(
        "命令前缀有歧义: "
        + f"{stderr_choice(head)} -> "
        + ", ".join(stderr_choice(item) for item in matches)
    )
    sys.exit(1)

def build_cli_parser():
    import argparse

    parser = _ReportArgumentParser(
        description='自动查找、下载和设置 libc',
        epilog='使用 `libc_tool <command> --help` 查看二级命令的详细选项。',
        allow_abbrev=False,
    )
    parser.add_argument('--agent', action='store_true', default=argparse.SUPPRESS,
                        help='机器可读模式，禁止交互，输出单个 JSON envelope')
    parser.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                        help='输出机器可读 JSON（隐含 --agent）')
    subparsers = parser.add_subparsers(dest='command', metavar='command')

    find_parser = subparsers.add_parser('find', help='查找 ELF 的候选 libc')
    find_parser.add_argument('elf', help='目标 ELF 路径')
    add_candidate_args(find_parser)
    find_parser.set_defaults(command_func=run_find_command)

    download_parser = subparsers.add_parser('download', help='下载 libc 运行库或根据 ELF 自动匹配后下载')
    download_parser.add_argument('file', help='libc 文件路径；如果传入 ELF，会先匹配候选 libc 再下载')
    download_parser.add_argument('--elf', dest='elf', default=None, help='显式指定要补全依赖的目标 ELF')
    download_parser.add_argument('--output-dir', default=None, help='指定下载输出目录，默认使用输入文件所在目录下的 libc_dir')
    download_parser.add_argument('--src', action='store_true', help='额外下载匹配的 glibc 源码包用于源码级调试（约 22MB 下载）')
    download_parser.add_argument('--src-dir', default=None, help='直接使用已有 glibc 源码目录；默认路径为目标题目同目录下的 glibc-src')
    download_parser.add_argument('--src-force', action='store_true', help='--src 时即使源码目录已存在也重新解包')
    download_parser.add_argument('--candidate-index', type=int, default=None, metavar='N',
                                 help='直接选择 0 基候选下标，跳过交互')
    add_dependency_args(download_parser)
    add_candidate_args(download_parser)
    download_parser.set_defaults(command_func=run_download_command)

    patch_parser = subparsers.add_parser('patch', help='patch 目标 ELF，可自动匹配/下载，或直接使用现有运行库')
    patch_parser.add_argument('elf', help='目标 ELF 路径')
    patch_parser.add_argument('--libc', default=None, help='显式指定 libc.so.6 文件；若同目录已有完整运行库则直接 patch，否则回退到下载')
    patch_parser.add_argument('--dir', default=None, help='直接使用已有运行库目录 patch，不触发下载')
    patch_parser.add_argument('--output-dir', default=None, help='指定下载输出目录，默认使用目标 ELF 同目录下的 libc_dir')
    patch_parser.add_argument('--candidate-index', type=int, default=None, metavar='N',
                              help='直接选择 0 基候选下标，跳过交互')
    add_dependency_args(patch_parser)
    add_candidate_args(patch_parser)
    add_patch_behavior_args(patch_parser)
    patch_parser.set_defaults(command_func=run_patch_command)

    docker_parser = subparsers.add_parser('docker', help='为目标 ELF 生成/启动 Docker 调试环境，或管理 libc_tool 创建的 Docker 资源')
    docker_parser.add_argument('elf', nargs='?', help='目标 ELF 路径；在 --down/--destroy 模式下可省略')
    docker_parser.add_argument('--libc', default=None, help='显式指定 libc.so.6 文件；若同目录已有完整运行库则直接使用，否则回退到下载')
    docker_parser.add_argument('--dir', default=None, help='直接使用已有运行库目录生成 Docker 环境，不触发下载')
    docker_parser.add_argument('--prefer-local', action='store_true', help='优先使用目标 ELF 同目录中可验证的本地 libc.so.6，而不是索引自动匹配')
    docker_parser.add_argument('--output-dir', default=None, help='指定自动下载运行库输出目录，默认使用目标 ELF 同目录下的 libc_dir')
    docker_parser.add_argument('--challenge-dir', default=None, help='挂载到容器内 /challenge 的宿主机目录，默认使用目标 ELF 所在目录')
    docker_parser.add_argument('--deploy-dir', default=None, help='生成 Docker 部署文件的目录，默认使用目标 ELF 同目录下的隐藏目录')
    docker_parser.add_argument('--template', default='ubuntu+socat', help='参考的 deploy 模板名称，默认 ubuntu+socat')
    docker_parser.add_argument('--base-image', default=None, help='显式指定容器基础镜像，例如 ubuntu:22.04')
    docker_parser.add_argument('--container-name', default=None, help='显式指定容器名，默认自动生成')
    docker_parser.add_argument('--port', type=int, default=10001, help='宿主机映射端口，默认 10001')
    docker_parser.add_argument('--gdbserver', action='store_true', help='额外启用 gdbserver 远程调试端口')
    docker_parser.add_argument('--gdb-port', type=int, default=1234, help='宿主机映射的 gdbserver 端口，默认 1234')
    docker_parser.add_argument('--flag', default='flag{this_is_a_real_flag}', help='容器内默认 flag 内容')
    docker_parser.add_argument('--enable-pow', action='store_true', help='启用模板中的 sha256 proof-of-work')
    docker_parser.add_argument('--timeout', type=int, default=300, help='题目进程最大运行秒数，默认 300')
    docker_parser.add_argument('--generate-only', action='store_true', help='只生成 Docker 部署目录，不启动容器')
    docker_parser.add_argument('--no-build', action='store_true', help='启动时不附带 --build')
    docker_parser.add_argument('--down', action='store_true', help='停止并移除该 ELF 对应的 Docker 环境，同时删除生成的部署目录')
    docker_parser.add_argument('--destroy', action='store_true', help='销毁 Docker 环境并删除镜像和部署目录；未提供 ELF/--deploy-dir 时支持交互批量选择')
    docker_parser.add_argument('--src', action='store_true', help='下载匹配的 glibc 源码包用于源码级调试（默认关闭，约 22MB 下载）')
    docker_parser.add_argument('--src-dir', default=None, help='直接使用已有 glibc 源码目录；默认路径为目标题目同目录下的 glibc-src')
    docker_parser.add_argument('--src-force', action='store_true', help='--src 时即使源码目录已存在也重新解包')
    docker_parser.add_argument('--candidate-index', type=int, default=None, metavar='N',
                               help='直接选择 0 基候选下标，跳过交互')
    docker_parser.add_argument('--all', action='store_true',
                               help='仅与 --destroy 和 -y 同用，销毁所有 libc_tool 管理的资源')
    add_dependency_args(docker_parser)
    add_candidate_args(docker_parser)
    docker_parser.set_defaults(command_func=run_docker_command)

    restore_parser = subparsers.add_parser('restore', help='从 .bak 恢复被 patch 的 ELF')
    restore_parser.add_argument('elf', help='目标 ELF 路径')
    restore_parser.set_defaults(command_func=run_restore_command)

    doctor_parser = subparsers.add_parser('doctor', help='执行环境自检')
    doctor_parser.set_defaults(command_func=run_doctor_command)

    rebuild_parser = subparsers.add_parser('rebuild-index', help='重建 libc 索引缓存')
    rebuild_parser.set_defaults(command_func=run_rebuild_index_command)

    clear_parser = subparsers.add_parser('clear-cache', help='清理 libc_tool/pwntools 下载缓存和 libc 索引缓存')
    clear_parser.set_defaults(command_func=run_clear_cache_command)

    core_parser = subparsers.add_parser('core-info', help='显示原生 core（C++23 模块）加速后端状态')
    core_parser.set_defaults(command_func=run_core_info_command)

    capabilities_parser = subparsers.add_parser('capabilities', help='列出命令、别名和选项')
    capabilities_parser.set_defaults(command_func=run_capabilities_command)
    for subparser in subparsers.choices.values():
        subparser.add_argument('--agent', action='store_true', default=argparse.SUPPRESS,
                               help='机器可读模式，禁止交互')
        subparser.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                               help='输出机器可读 JSON（隐含 --agent）')
        subparser.error = parser.error

    return parser

def _command_capability(subparser):
    options = []
    positionals = []
    for action in subparser._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        if isinstance(action, argparse._SubParsersAction):
            continue
        flags = list(action.option_strings)
        if flags:
            choices = list(action.choices) if action.choices is not None else None
            options.append({
                'flags': flags,
                'required': bool(action.required),
                'choices': choices,
            })
        else:
            positionals.append({'name': action.dest, 'required': bool(action.required)})
    return {
        'name': subparser.prog.split()[-1] if subparser.prog else '',
        'aliases': sorted(alias for alias, command in supported_cli_command_aliases().items()
                          if command == (subparser.prog.split()[-1] if subparser.prog else '')),
        'options': options,
        'positionals': positionals,
    }


def _subparser_map(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def build_capabilities_payload(parser):
    choices = _subparser_map(parser)
    commands = []
    for name in supported_cli_commands():
        subparser = choices.get(name)
        if subparser is None:
            continue
        entry = _command_capability(subparser)
        entry['name'] = name
        commands.append(entry)
    return commands


def run_capabilities_command(args, parser):
    commands = build_capabilities_payload(parser)
    report = current_report()
    if report is not None:
        report.command = 'capabilities'
        report.set_data(schemaVersion=REPORT_SCHEMA_VERSION, commands=commands)
        if report.json_mode or report.agent:
            return
    print('libc_tool capabilities (schemaVersion=%d)' % REPORT_SCHEMA_VERSION)
    for command in commands:
        print('  %s%s' % (
            command['name'],
            (' (' + ', '.join(command['aliases']) + ')') if command['aliases'] else '',
        ))
        for option in command['options']:
            required = ' required' if option['required'] else ''
            choices = (' choices=' + ','.join(option['choices'])) if option['choices'] else ''
            print('    %s%s%s' % ('/'.join(option['flags']), required, choices))
        for positional in command['positionals']:
            print('    <%s>%s' % (positional['name'], '' if positional['required'] else '?'))


def _machine_requested(argv):
    if os.environ.get('LIBC_TOOL_AGENT') == '1':
        return True, True
    machine = False
    json_mode = False
    for token in argv:
        if token == '--':
            break
        if token == '--agent':
            machine = True
        elif token == '--json':
            machine = True
            json_mode = True
    return machine, json_mode


def _emit_error_report(report, command, code, message, exit_code=1, suggestions=()):
    report.command = command
    report.ok = False
    report.exit_code = exit_code
    report.diagnose(code, message, severity='error', suggestions=suggestions)
    if report.json_mode or report.agent:
        emit_machine_report(report, command=command, ok=False, exit_code=exit_code)
    else:
        log.failure(message)
        for suggestion in suggestions:
            log.info(suggestion)


def main():
    global _EARLY_REDIRECT
    if _EARLY_REDIRECT is not None:
        # Hand the preserved stdout descriptor to the report boundary before
        # restoring the Python-facing streams.
        try:
            from .core import output as output_module
            if _EARLY_REDIRECT[1] is not None and output_module._MACHINE_STDOUT_FD is None:
                output_module._MACHINE_STDOUT_FD = _EARLY_REDIRECT[1]
        except Exception:
            pass
        saved_stdout, saved_fd = _EARLY_REDIRECT
        try:
            sys.stdout.flush()
        except Exception:
            pass
        if saved_fd is not None:
            try:
                os.dup2(saved_fd, 1)
            except OSError:
                pass
        sys.stdout = saved_stdout
        _EARLY_REDIRECT = None
    parser = build_cli_parser()
    raw_argv = ORIGINAL_ARGV
    env_agent = os.environ.get('LIBC_TOOL_AGENT') == '1'
    if not raw_argv:
        initial_agent, initial_json = _machine_requested([])
        if not (initial_agent or env_agent):
            # Ordinary no-argument invocation keeps human help even when
            # redirected; machine callers use --json/--agent or env.
            parser.print_help()
            return
        with report_scope(agent=True, json_mode=initial_json or initial_agent) as report:
            report.command = 'capabilities'
            commands = build_capabilities_payload(parser)
            report.set_data(schemaVersion=REPORT_SCHEMA_VERSION, commands=commands)
            emit_machine_report(report, command='capabilities')
        return

    try:
        argv, flag_agent, flag_json = _preprocess_machine_flags(raw_argv)
    except _UsageError as exc:
        with report_scope(agent=True, json_mode=True) as report:
            _emit_error_report(report, 'usage', 'USAGE', str(exc), 2)
        raise SystemExit(2)
    agent = flag_agent or env_agent or (not sys.stdin.isatty() or not sys.stdout.isatty())
    json_mode = flag_json
    if json_mode:
        agent = True

    # The machine boundary covers parsing and execution, so argparse/help or
    # library imports cannot leak text into the single JSON response.
    with report_scope(agent=agent, json_mode=json_mode) as report, machine_streams(
        (agent or json_mode) and ('--help' not in argv and '-h' not in argv), disable_stdin=(agent or json_mode) and ('--help' not in argv and '-h' not in argv)
    ):
        try:
            if '--help' in argv or '-h' in argv:
                # argparse help is human-oriented; machine callers request capabilities.
                parser.parse_args(argv)
                return
            args = parser.parse_args(argv)
            command = getattr(args, 'command', None) or 'usage'
            report.command = command
            command_func = getattr(args, 'command_func', None)
            if command_func is None:
                if agent or json_mode:
                    report.command = 'usage'
                    report.set_data(schemaVersion=REPORT_SCHEMA_VERSION, commands=build_capabilities_payload(parser))
                    report.ok = False
                    report.exit_code = 2
                    report.diagnose('USAGE', '缺少命令', severity='error')
                    emit_machine_report(report, command='usage', ok=False, exit_code=2)
                    raise SystemExit(2)
                parser.print_help()
                return
            command_func(args, parser)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            if code == 0:
                raise
            report.ok = False
            report.exit_code = code
            if not report.diagnostics:
                code_name = 'USAGE' if code == 2 else 'COMMAND_FAILED'
                report.diagnose(code_name, '命令失败', severity='error')
            if report.json_mode or report.agent:
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=report.ok, exit_code=code)
            # Do not emit a second envelope while unwinding.
            raise SystemExit(code) from None
        except KeyboardInterrupt:
            report.ok = False
            report.exit_code = 130
            report.diagnose('CANCELLED', '已中断', severity='error')
            if report.json_mode or report.agent:
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=False, exit_code=130)
                raise SystemExit(130)
            log.info('已中断')
            raise SystemExit(130)
        except _UsageError as exc:
            report.ok = False
            report.exit_code = 2
            report.diagnose('USAGE', str(exc), severity='error')
            if report.json_mode or report.agent:
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=False, exit_code=2)
            else:
                log.failure(str(exc))
            raise SystemExit(2)
        except PwnlibException as exc:
            report.ok = False
            report.exit_code = 1
            report.diagnose('COMMAND_FAILED', str(exc) or 'pwntools error', severity='error')
            if report.json_mode or report.agent:
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=False, exit_code=1)
            raise SystemExit(1)
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            report.ok = False
            report.exit_code = 1
            report.diagnose('COMMAND_FAILED', str(exc) or type(exc).__name__, severity='error')
            if report.json_mode or report.agent:
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=False, exit_code=1)
            else:
                log.failure(str(exc))
            raise SystemExit(1)
        except Exception as exc:
            report.ok = False
            report.exit_code = 1
            if report.json_mode or report.agent:
                report.diagnose('INTERNAL_ERROR', type(exc).__name__ + ': ' + str(exc),
                                severity='error')
                emit_machine_report(report, command=report.command or 'usage',
                                    ok=False, exit_code=1)
            else:
                log.failure(f"内部错误: {exc}")
                raise
            raise SystemExit(1)
        else:
            if report.has_error():
                report.ok = False
                report.exit_code = report.exit_code or 1
                if report.json_mode or report.agent:
                    emit_machine_report(report, command=report.command or 'usage',
                                        ok=False, exit_code=report.exit_code)
                raise SystemExit(report.exit_code)
            if report.ok and report.json_mode:
                emit_machine_report(report, command=report.command or 'usage')
        finally:
            pass
