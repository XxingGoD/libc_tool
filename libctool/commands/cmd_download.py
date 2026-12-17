"""libctool: commands / cmd_download."""

import os
import sys

from ..compat import log
from ..core.download import (
    download_and_setup_libc,
    gdb_source_commands,
    resolve_source_dir,
)
from ..core.elf import (
    is_elf_file,
    is_libc_family_name,
)
from ..core.output import (
    die,
    stderr_path,
    stdout_style,
)
from ..core.runtime import (
    get_download_target_dir,
    resolve_reference_elf_arg,
)
from ..core.report import effect, set_data
from ..ui.args import (
    cli_auto_yes,
    ensure_pwntools_loaded,
    normalize_cli_dependency_options,
    quiet_cli_progress,
    require_existing_elf,
    validate_candidate_limit,
    validate_selection,
)
from ..ui.libc_select import choose_libc_candidate_for_elf


def _report_source_dir(source_dir):
    if not os.path.isdir(source_dir):
        die(f"源码目录不存在: {stderr_path(source_dir)}")
    log.info(f"glibc 源码目录: {stderr_path(source_dir)}")
    for command in gdb_source_commands(source_dir):
        print(stdout_style(command, 'bold', 'green'))


def run_download_command(args, parser):
    validate_selection(args, parser)
    if args.src_dir and not args.src:
        # Point GDB at an existing tree; nothing to download.
        _report_source_dir(args.src_dir)
        set_data(runtimeDir=None, libcPath=None, copiedFiles=[], sourceDir=os.path.abspath(args.src_dir))
        return
    ensure_pwntools_loaded()
    validate_candidate_limit(args, parser)
    extra_needed, extra_packages, package_hints = normalize_cli_dependency_options(args, parser)
    quiet_yes = cli_auto_yes(args)

    input_file = os.path.abspath(args.file)
    reference_elf = None
    if args.elf:
        reference_elf = require_existing_elf(args.elf, '指定的目标 ELF ')

    if not os.path.exists(input_file):
        die(f"文件不存在: {stderr_path(input_file)}")

    if is_elf_file(input_file) and not is_libc_family_name(input_file):
        reference_elf = input_file
        if not quiet_yes:
            log.info("检测到 ELF 文件，开始查找匹配的 libc...")
        with quiet_cli_progress(quiet_yes):
            libc_candidate = choose_libc_candidate_for_elf(input_file, args)
        libc_path = libc_candidate.get('path')
    else:
        if getattr(args, 'candidate_index', None) is not None:
            parser.error('--candidate-index 只适用于需要自动匹配的 ELF 输入')
        libc_candidate = None
        libc_path = input_file
        reference_elf = reference_elf or resolve_reference_elf_arg(libc_path, None)
        if not quiet_yes:
            log.info(f"直接从 {stderr_path(libc_path)} 下载 libc 调试信息...")

    target_dir = os.path.abspath(args.output_dir) if args.output_dir else get_download_target_dir(input_file, reference_elf)
    if not quiet_yes:
        log.info("开始下载 libc 调试信息...")
    with quiet_cli_progress(quiet_yes):
        prepared_dir = download_and_setup_libc(
            libc_path,
            elf_path=reference_elf,
            target_dir=target_dir,
            extra_needed=extra_needed,
            package_hints=package_hints,
            extra_packages=extra_packages,
            libc_candidate=libc_candidate,
        )
    if not prepared_dir:
        sys.exit(1)
    if quiet_yes:
        log.success(f"libc 已就绪: {stderr_path(prepared_dir)}")

    # Optional glibc source tree for source-level debugging.
    set_data(runtimeDir=prepared_dir, libcPath=libc_path, copiedFiles=[], sourceDir=getattr(args, 'src_dir', None))
    effect('dir_created', prepared_dir)
    if args.src or args.src_dir:
        source_dir = resolve_source_dir(
            reference_elf or input_file,
            libc_path=libc_path,
            runtime_dir=prepared_dir,
            source_dir=args.src_dir,
            enable_download=args.src,
            force=args.src_force,
        )
        if source_dir:
            log.info(f"glibc 源码目录: {stderr_path(source_dir)}")
            for command in gdb_source_commands(source_dir):
                print(stdout_style(command, 'bold', 'green'))
