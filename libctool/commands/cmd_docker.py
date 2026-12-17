"""libctool: commands / cmd_docker."""

import os
import sys

from ..compat import log
from ..core.output import (
    die,
    stdout_style,
    stderr_choice,
    stderr_hint,
    stderr_number,
    stderr_path,
)
from ..core.download import (
    gdb_source_commands,
    resolve_source_dir,
)
from ..docker.bundle import (
    generate_docker_bundle,
    prepare_runtime_dir_for_docker,
    remove_docker_deploy_dir,
    resolve_docker_deploy_dir_for_elf,
)
from ..docker.cli import (
    collect_libc_tool_docker_targets,
    destroy_libc_tool_docker_target,
    run_docker_compose_action,
)
from ..docker.labels import normalize_docker_image_display_name
from ..docker.ports import resolve_docker_host_ports
from ..docker.select import choose_libc_tool_docker_targets
from ..docker.template import (
    docker_base_image_for_runtime,
    docker_template_profile,
)
from ..core.report import effect, set_data
from ..ui.args import (
    cli_auto_yes,
    normalize_cli_dependency_options,
    quiet_cli_progress,
    require_existing_elf,
    safe_name_fragment,
    validate_candidate_limit,
    validate_selection,
)


def run_docker_command(args, parser):
    validate_candidate_limit(args, parser)
    validate_selection(args, parser)
    extra_needed, extra_packages, package_hints = normalize_cli_dependency_options(args, parser)
    quiet_yes = cli_auto_yes(args)
    if args.down and args.destroy:
        parser.error('--down 不能与 --destroy 同时使用')
    if (args.down or args.destroy) and args.generate_only:
        parser.error('--generate-only 不能与 --down/--destroy 同时使用')
    if (args.down or args.destroy) and args.no_build:
        parser.error('--no-build 不能与 --down/--destroy 同时使用')
    if getattr(args, 'all', False):
        if not args.destroy or not quiet_yes or args.elf or args.deploy_dir:
            parser.error('--all 只能与 --destroy -y 同用，且不能指定 ELF/--deploy-dir')
    if args.destroy and not args.elf and not args.deploy_dir and not quiet_yes and not getattr(args, 'all', False):
        parser.error('docker --destroy 无范围时必须使用 --all -y，或指定 ELF/--deploy-dir')

    target_elf = require_existing_elf(args.elf, '目标 ELF ') if args.elf else None
    deploy_dir = resolve_docker_deploy_dir_for_elf(target_elf, args.deploy_dir)

    if args.down:
        if not deploy_dir:
            parser.error('docker --down 需要目标 ELF 或 --deploy-dir')
        if not os.path.isdir(deploy_dir):
            die(f"Docker 部署目录不存在: {stderr_path(deploy_dir)}")
        try:
            run_docker_compose_action(deploy_dir, ['down'])
            deploy_dir_removed = remove_docker_deploy_dir(
                deploy_dir,
                allow_custom=bool(args.deploy_dir),
            )
        except RuntimeError as e:
            log.failure(str(e))
            sys.exit(1)
        if deploy_dir_removed:
            effect('dir_removed', deploy_dir)
            log.success(f"Docker 环境已停止并删除部署目录: {stderr_path(deploy_dir)}")
        else:
            log.success(f"Docker 环境已停止: {stderr_path(deploy_dir)}")
        set_data(deployDir=deploy_dir, containerName=None, hostPort=None, gdbPort=None, generateOnly=False, removed=[])
        return

    if args.destroy:
        if deploy_dir:
            if not os.path.isdir(deploy_dir):
                die(f"Docker 部署目录不存在: {stderr_path(deploy_dir)}")
            targets = [{
                'kind': 'deployment',
                'display_name': os.path.basename(os.path.normpath(deploy_dir)) or deploy_dir,
                'container_id': '',
                'container_name': '',
                'image_id': '',
                'image_name': '',
                'status': '',
                'deploy_dir': deploy_dir,
                'elf_path': target_elf or '',
                'challenge_dir': '',
                'runtime_dir': '',
                'host_port': '',
                'gdb_port': '',
            }]
        else:
            try:
                targets = collect_libc_tool_docker_targets()
            except RuntimeError as e:
                log.failure(str(e))
                sys.exit(1)
            if not targets:
                die("未找到由 libc_tool 构建的 Docker 容器或镜像。")
            if getattr(args, 'all', False):
                targets = list(targets)
            else:
                targets = choose_libc_tool_docker_targets(
                    targets,
                    auto_yes=False,
                )
        failures = []
        for target in targets:
            target_name = target.get('display_name') or target.get('container_name') or '<unknown>'
            try:
                result = destroy_libc_tool_docker_target(target)
            except RuntimeError as e:
                failures.append(f"{target_name}: {e}")
                log.failure(f"销毁 {target_name} 失败: {e}")
                continue
            if result.get('image_error'):
                if target.get('kind') == 'image':
                    failures.append(f"{target_name}: {result['image_error']}")
                    log.failure(f"Docker 镜像删除失败: {result['image_error']}")
                else:
                    log.warning(f"容器已删除，但镜像删除失败: {result['image_error']}")
            if result.get('deploy_dir_error'):
                failures.append(f"{target_name}: {result['deploy_dir_error']}")
                log.failure(result['deploy_dir_error'])
            if target.get('kind') == 'image':
                resource_label = (
                    f"Docker 镜像已销毁: "
                    f"{stderr_choice(normalize_docker_image_display_name(target.get('image_name') or target.get('image_id')))}"
                )
            elif result.get('mode') == 'compose':
                resource_label = f"Docker 环境和镜像已销毁: {stderr_path(result['deploy_dir'])}"
            else:
                resource_label = (
                    f"Docker 资源已销毁: "
                    f"{stderr_choice(target.get('container_name') or target.get('display_name'))}"
                )
            if result.get('deploy_dir_removed'):
                effect('dir_removed', result.get('deploy_dir') or target.get('deploy_dir') or '')
                resource_label += "（部署目录已删除）"
            elif result.get('deploy_dir_error'):
                resource_label += "（部署目录已保留）"
            log.success(resource_label)
        set_data(deployDir='', containerName=None, hostPort=None, gdbPort=None, generateOnly=False,
                 removed=[{'target': t.get('display_name') or t.get('container_name') or '', 'ok': True} for t in targets])
        if failures:
            log.failure(f"批量销毁完成，但有 {len(failures)} 个资源失败。")
            sys.exit(1)
        return

    if not target_elf:
        parser.error('docker 生成/启动模式需要目标 ELF')

    if getattr(args, 'all', False):
        parser.error('--all 只能与 --destroy -y 同用')
    try:
        selected_host_port, selected_gdb_port = resolve_docker_host_ports(
            args.port,
            enable_gdbserver=args.gdbserver,
            gdb_port=args.gdb_port,
            auto_yes=quiet_yes,
        )
    except RuntimeError as e:
        log.failure(str(e))
        sys.exit(1)
    with quiet_cli_progress(quiet_yes):
        runtime_dir, _libc_path, libc_candidate = prepare_runtime_dir_for_docker(
            args,
            parser,
            target_elf,
            extra_needed,
            extra_packages,
            package_hints,
        )
    challenge_dir = os.path.abspath(args.challenge_dir) if args.challenge_dir else os.path.dirname(target_elf)
    source_dir = resolve_source_dir(
        target_elf,
        libc_path=_libc_path,
        runtime_dir=runtime_dir,
        source_dir=args.src_dir,
        enable_download=args.src,
        force=args.src_force,
    )
    template_name = args.template
    try:
        template_profile = docker_template_profile(template_name)
    except RuntimeError as e:
        log.failure(str(e))
        sys.exit(1)
    base_image = docker_base_image_for_runtime(
        runtime_dir,
        libc_candidate=libc_candidate,
        override=args.base_image,
    )
    if not args.base_image:
        if template_profile.get('launcher') == 'nsjail':
            base_image = 'anjia0532/kctf-docker.challenge:latest'
        elif template_profile.get('launcher') == 'red-jail':
            base_image = 'pwn.red/jail'
        elif template_profile.get('base_family') == 'alpine':
            base_image = 'alpine:latest'
    container_name = args.container_name or (
        f"libc-tool-{safe_name_fragment(os.path.basename(target_elf))}-{selected_host_port}"
    )

    try:
        bundle = generate_docker_bundle(
            target_elf,
            runtime_dir,
            deploy_dir,
            template_name,
            challenge_dir,
            selected_host_port,
            args.flag,
            args.enable_pow,
            args.timeout,
            base_image,
            container_name,
            args.gdbserver,
            selected_gdb_port,
            source_dir=source_dir,
        )
    except RuntimeError as e:
        log.failure(str(e))
        sys.exit(1)

    if quiet_yes:
        summary = (
            f"Docker 部署目录已生成: {stderr_path(bundle['deploy_dir'])} "
            f"(port={stderr_number(bundle['host_port'])}"
        )
        if bundle['enable_gdbserver']:
            summary += f", gdb={stderr_number(bundle['gdb_port'])}"
        summary += ")"
        log.success(summary)
    else:
        log.success(
            f"Docker 部署目录已生成: {stderr_path(bundle['deploy_dir'])} "
            f"(base={stderr_choice(bundle['base_image'])}, port={stderr_number(bundle['host_port'])})"
        )
    log.info(f"题目目录挂载: {stderr_path(bundle['challenge_dir'])} -> /challenge")
    log.info(f"运行库目录挂载: {stderr_path(bundle['runtime_dir'])} -> /runtime")
    log.info(f"GDB 脚本已生成: {stderr_path(bundle['gdb_script_path'])}")
    if bundle.get('source_dir'):
        log.info(f"glibc 源码目录: {stderr_path(bundle['source_dir'])}")
        for command in gdb_source_commands(bundle['source_dir']):
            print(stdout_style(command, 'bold', 'green'))
    log.info(
        f"使用: {stderr_path(bundle['gdb_wrapper_path'])}"
    )
    if bundle['enable_gdbserver']:
        log.info(f"GDB 调试端口: {stderr_hint('127.0.0.1')}:{stderr_number(bundle['gdb_port'])}")

    set_data(
        deployDir=bundle['deploy_dir'],
        containerName=bundle['container_name'],
        hostPort=bundle['host_port'],
        gdbPort=bundle['gdb_port'] if bundle.get('enable_gdbserver') else None,
        generateOnly=bool(args.generate_only),
        removed=[],
    )
    effect('dir_created', bundle['deploy_dir'])
    if args.generate_only:
        return

    compose_args = ['up', '-d']
    if not args.no_build:
        compose_args.append('--build')
    try:
        run_docker_compose_action(bundle['deploy_dir'], compose_args)
    except RuntimeError as e:
        log.failure(str(e))
        sys.exit(1)

    effect('container_started', bundle['container_name'])
    if quiet_yes:
        summary = (
            f"Docker 环境已启动: {stderr_hint('127.0.0.1')}:{stderr_number(bundle['host_port'])} "
            f"(container={stderr_choice(bundle['container_name'])}"
        )
        if bundle['enable_gdbserver']:
            summary += f", gdb={stderr_hint('127.0.0.1')}:{stderr_number(bundle['gdb_port'])}"
        summary += ")"
        log.success(summary)
        if bundle['enable_gdbserver']:
            log.success(
                f"GDB remote 已就绪: {stderr_hint('target remote')} "
                f"{stderr_hint('127.0.0.1')}:{stderr_number(bundle['gdb_port'])}"
            )
    else:
        log.success(
            f"Docker 环境已启动: {stderr_hint('127.0.0.1')}:{stderr_number(bundle['host_port'])} "
            f"(container={stderr_choice(bundle['container_name'])})"
        )
        if bundle['enable_gdbserver']:
            log.success(
                f"GDB remote 已就绪: {stderr_hint('target remote')} "
                f"{stderr_hint('127.0.0.1')}:{stderr_number(bundle['gdb_port'])}"
            )
