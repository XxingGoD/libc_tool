"""libctool: commands / cmd_patch."""

import os
import sys

from ..compat import log
from ..core.download import download_and_setup_libc
from ..core.output import (
    die,
    stderr_path,
)
from ..core.patch import (
    format_runtime_probe_failure,
    inspect_local_runtime_dir_for_libc,
    patch_elf_with_runtime_dir,
)
from ..core.runtime import get_download_target_dir
from ..core.report import effect, set_data
from ..ui.args import (
    cli_auto_yes,
    ensure_pwntools_loaded,
    log_patch_completion,
    normalize_cli_dependency_options,
    quiet_cli_progress,
    require_existing_elf,
    require_existing_file,
    validate_candidate_limit,
    validate_selection,
)
from ..ui.libc_select import choose_libc_candidate_for_elf


def run_patch_command(args, parser):
    validate_candidate_limit(args, parser)
    validate_selection(args, parser)
    extra_needed, extra_packages, package_hints = normalize_cli_dependency_options(args, parser)
    target_elf = require_existing_elf(args.elf, '目标 ELF ')
    quiet_yes = cli_auto_yes(args)

    if args.dir and args.libc:
        parser.error('--dir 不能与 --libc 同时使用')
    if args.dir and extra_packages:
        parser.error('--dir 模式不支持 --extra-package，因为不会触发下载')

    if args.dir:
        patch_dir = os.path.abspath(args.dir)
        if not os.path.isdir(patch_dir):
            die(f"运行库目录不存在: {stderr_path(patch_dir)}")
        try:
            with quiet_cli_progress(quiet_yes):
                plan = patch_elf_with_runtime_dir(
                    target_elf,
                    patch_dir,
                    mode=args.patch_mode,
                    verify=not args.no_verify,
                    extra_needed=extra_needed,
                    in_place_runtime=args.in_place_runtime,
                )
        except RuntimeError as e:
            log.failure(str(e))
            sys.exit(1)
        set_data(plan=plan, manifestPath=plan.get('manifest_path'))
        effect('file_replaced', target_elf)
        log_patch_completion(target_elf, plan, verbose=not quiet_yes)
        return

    ensure_pwntools_loaded()

    if args.libc:
        libc_candidate = None
        libc_path = require_existing_file(args.libc, 'libc 文件')
        if not quiet_yes:
            log.info(f"使用提供的 libc 文件: {stderr_path(libc_path)}")
        local_runtime = inspect_local_runtime_dir_for_libc(
            libc_path,
            target_elf,
            extra_needed=extra_needed,
        )
        if local_runtime['ok']:
            if not quiet_yes:
                log.info(f"检测到本地完整运行库，直接 patch: {stderr_path(local_runtime['target_dir'])}")
            try:
                with quiet_cli_progress(quiet_yes):
                    plan = patch_elf_with_runtime_dir(
                        target_elf,
                        local_runtime['target_dir'],
                        mode=args.patch_mode,
                        verify=not args.no_verify,
                        extra_needed=extra_needed,
                        in_place_runtime=args.in_place_runtime,
                    )
            except RuntimeError as e:
                log.failure(str(e))
                sys.exit(1)
            set_data(plan=plan, manifestPath=plan.get('manifest_path'))
            effect('file_replaced', target_elf)
            log_patch_completion(target_elf, plan, verbose=not quiet_yes)
            return
        if not quiet_yes:
            log.info(
                "本地运行库不可直接 patch，回退到下载流程: "
                + format_runtime_probe_failure(local_runtime)
            )
    else:
        if not quiet_yes:
            log.info("检测到 ELF 文件，开始查找匹配的 libc...")
        with quiet_cli_progress(quiet_yes):
            libc_candidate = choose_libc_candidate_for_elf(target_elf, args)
        libc_path = libc_candidate.get('path')

    target_dir = os.path.abspath(args.output_dir) if args.output_dir else get_download_target_dir(libc_path, target_elf)
    if not quiet_yes:
        log.info("开始下载 libc 调试信息...")
    with quiet_cli_progress(quiet_yes):
        prepared_dir = download_and_setup_libc(
            libc_path,
            elf_path=target_elf,
            target_dir=target_dir,
            extra_needed=extra_needed,
            package_hints=package_hints,
            extra_packages=extra_packages,
            libc_candidate=libc_candidate,
        )
    if not prepared_dir:
        sys.exit(1)

    try:
        with quiet_cli_progress(quiet_yes):
            plan = patch_elf_with_runtime_dir(
                target_elf,
                prepared_dir,
                mode=args.patch_mode,
                verify=not args.no_verify,
                extra_needed=extra_needed,
                in_place_runtime=args.in_place_runtime,
            )
    except RuntimeError as e:
        log.failure(str(e))
        sys.exit(1)
    log_patch_completion(target_elf, plan, verbose=not quiet_yes)
