"""libctool: docker / bundle."""

import json
import os
import posixpath
import shutil
import sys

from ..compat import (
    log,
    text,
)
from ..core.download import download_and_setup_libc
from ..core.elf import get_program_interpreter
from ..core.output import (
    die,
    stderr_path,
    stderr_version,
)
from ..core.patch import (
    find_local_runtime_for_docker,
    format_runtime_probe_failure,
    inspect_local_runtime_dir_for_libc,
    inspect_runtime_dir_for_patch,
)
from ..core.paths import (
    DOCKER_BUNDLE_CHALLENGE_DIRNAME,
    DOCKER_BUNDLE_DIRNAME,
    DOCKER_BUNDLE_RUNTIME_DIRNAME,
    DOCKER_DEPLOY_MARKER,
    normalize_portable_relpath,
)
from ..core.runtime import (
    copy_shared_object_artifacts,
    get_download_target_dir,
)
from .render import (
    docker_exec_target_path,
    relative_container_path,
    render_docker_challenge_script,
    render_docker_compose,
    render_docker_gdb_prepare_script,
    render_docker_gdb_script,
    render_docker_gdb_wrapper,
    render_docker_run_script,
    render_dockerfile,
)
from .template import (
    default_docker_deploy_dir,
    docker_template_profile,
)
from ..ui.args import (
    ensure_pwntools_loaded,
    require_existing_file,
    shell_join_args,
)
from ..ui.libc_select import choose_libc_candidate_for_elf


def write_generated_file(file_path, content, executable=False):
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)
    if executable:
        os.chmod(file_path, 0o755)


def normalize_relative_elf_path(path, description):
    text = str(path or '').strip().replace('\\', '/')
    if not text or text.startswith('/'):
        return ''
    normalized = posixpath.normpath(text)
    if normalized in {'', '.', '..'} or normalized.startswith('../'):
        raise RuntimeError(f"{description}包含不安全的相对路径: {path}")
    return normalized

def docker_bundle_root_host(deploy_dir):
    return os.path.join(os.path.abspath(deploy_dir), DOCKER_BUNDLE_DIRNAME)

def docker_bundle_challenge_host(deploy_dir):
    return os.path.join(
        docker_bundle_root_host(deploy_dir),
        DOCKER_BUNDLE_CHALLENGE_DIRNAME,
    )

def docker_bundle_runtime_host(deploy_dir):
    return os.path.join(
        docker_bundle_root_host(deploy_dir),
        DOCKER_BUNDLE_RUNTIME_DIRNAME,
    )

def reset_generated_path(target_path):
    if os.path.isdir(target_path) and not os.path.islink(target_path):
        shutil.rmtree(target_path)
    elif os.path.lexists(target_path):
        os.unlink(target_path)

def copy_portable_tree(source_dir, target_dir, exclude_paths=None):
    source_dir = os.path.abspath(source_dir)
    target_dir = os.path.abspath(target_dir)
    exclude_paths = {
        os.path.abspath(path)
        for path in (exclude_paths or ())
        if path
    }

    def ignore(current_dir, names):
        ignored = []
        for name in names:
            full_path = os.path.abspath(os.path.join(current_dir, name))
            for excluded in exclude_paths:
                if full_path == excluded or full_path.startswith(excluded + os.sep):
                    ignored.append(name)
                    break
        return ignored

    reset_generated_path(target_dir)
    os.makedirs(os.path.dirname(target_dir), exist_ok=True)
    # symlinks=True: a challenge directory can legitimately contain a link
    # whose target is not on this host (alternatives, generated toolchains).
    # Dereferencing made copytree raise shutil.Error for the whole run.
    shutil.copytree(
        source_dir,
        target_dir,
        ignore=ignore,
        symlinks=True,
    )

def docker_challenge_exclude_paths(challenge_dir, runtime_dir, deploy_dir):
    challenge_dir = os.path.abspath(challenge_dir)
    excluded = {os.path.abspath(deploy_dir)}
    runtime_dir = os.path.abspath(runtime_dir)
    try:
        runtime_inside_challenge = (
            runtime_dir != challenge_dir
            and os.path.commonpath([challenge_dir, runtime_dir]) == challenge_dir
        )
    except ValueError:
        runtime_inside_challenge = False
    if runtime_inside_challenge:
        excluded.add(runtime_dir)
    try:
        with os.scandir(challenge_dir) as entries:
            for entry in entries:
                if entry.name.startswith('.libc_tool_docker_'):
                    excluded.add(os.path.abspath(entry.path))
    except OSError:
        pass
    return sorted(excluded)

def docker_runtime_exclude_paths(runtime_dir, deploy_dir):
    runtime_dir = os.path.abspath(runtime_dir)
    deploy_dir = os.path.abspath(deploy_dir)
    excluded = set()
    try:
        deploy_inside_runtime = (
            deploy_dir != runtime_dir
            and os.path.commonpath([runtime_dir, deploy_dir]) == runtime_dir
        )
    except ValueError:
        deploy_inside_runtime = False
    if deploy_inside_runtime:
        excluded.add(deploy_dir)
    try:
        with os.scandir(runtime_dir) as entries:
            for entry in entries:
                if entry.name.startswith('.libc_tool_docker_'):
                    excluded.add(os.path.abspath(entry.path))
    except OSError:
        pass
    return sorted(excluded)

def copy_docker_template_assets(deploy_dir, template_profile):
    assets = template_profile.get('assets', {})
    launcher = template_profile.get('launcher')
    if launcher == 'xinetd':
        target_config = os.path.join(deploy_dir, 'ctf.xinetd')
        source_config = assets.get('ctf.xinetd')
        if source_config:
            shutil.copy2(source_config, target_config)
        else:
            write_generated_file(
                target_config,
                """service ctf
{
    disable = no
    socket_type = stream
    protocol = tcp
    wait = no
    user = root
    type = UNLISTED
    port = 1337
    bind = 0.0.0.0
    server = /bin/bash
    server_args = /run_pwn.sh
}
""",
            )
    for binary_name in ('xinetd', 'ynetd'):
        source_binary = assets.get(binary_name)
        if not source_binary:
            continue
        target_binary = os.path.join(deploy_dir, 'bin', binary_name)
        os.makedirs(os.path.dirname(target_binary), exist_ok=True)
        shutil.copy2(source_binary, target_binary)
        os.chmod(target_binary, 0o755)
    if launcher == 'nsjail':
        source_cfg = assets.get('nsjail.cfg')
        if source_cfg:
            shutil.copy2(source_cfg, os.path.join(deploy_dir, 'nsjail.cfg'))
        write_generated_file(
            os.path.join(deploy_dir, 'start.sh'),
            """#!/bin/sh
set -eu

if command -v kctf_setup >/dev/null 2>&1; then
    kctf_setup
fi
exec socat TCP-LISTEN:1337,reuseaddr,fork EXEC:\"nsjail --config /nsjail.cfg -- /run_pwn.sh\"
""",
            executable=True,
        )

def generate_docker_bundle(
    elf_path,
    runtime_dir,
    deploy_dir,
    template_name,
    challenge_dir,
    host_port,
    flag_value,
    enable_pow,
    timeout_seconds,
    base_image,
    container_name,
    enable_gdbserver,
    gdb_port,
    source_dir=None,
):
    template_profile = docker_template_profile(template_name)
    runtime_probe = ensure_runtime_dir_ready_for_execution(elf_path, runtime_dir)
    challenge_dir = os.path.abspath(challenge_dir)
    elf_path = os.path.abspath(elf_path)
    runtime_dir = os.path.abspath(runtime_dir)
    deploy_dir = os.path.abspath(deploy_dir)

    if deploy_dir in {challenge_dir, runtime_dir}:
        raise RuntimeError('Docker 部署目录不能与 challenge/runtime 目录相同')

    try:
        if os.path.commonpath([elf_path, challenge_dir]) != challenge_dir:
            raise ValueError
    except ValueError:
        raise RuntimeError(f"目标 ELF 不在 challenge 目录内: {elf_path} !<= {challenge_dir}")

    runtime_root = '/runtime'
    challenge_root = '/challenge'
    elf_container_path = relative_container_path(challenge_dir, elf_path, challenge_root)
    exec_target_path = docker_exec_target_path(elf_container_path)
    interpreter_path = get_program_interpreter(elf_path) or ''
    relative_interpreter_path = normalize_relative_elf_path(
        interpreter_path,
        'ELF interpreter',
    )
    runtime_loader_path = ''
    if relative_interpreter_path:
        runtime_loader_host = runtime_probe.get('loader_path')
        if not runtime_loader_host:
            raise RuntimeError('相对 ELF interpreter 需要可用的运行库 loader')
        try:
            runtime_loader_rel = os.path.relpath(runtime_loader_host, runtime_dir)
            if runtime_loader_rel == '..' or runtime_loader_rel.startswith('..' + os.sep):
                raise ValueError
        except ValueError as e:
            raise RuntimeError(
                f"运行库 loader 不在运行库目录内，无法处理相对 ELF interpreter: {runtime_loader_host}"
            ) from e
        runtime_loader_path = f"{runtime_root}/{normalize_portable_relpath(runtime_loader_rel)}"
    runtime_overlay_path = '/tmp/libc_tool_runtime_extra'
    command = shell_join_args(['exec', exec_target_path])
    elf_rel = os.path.relpath(elf_path, challenge_dir)
    bundle_challenge_rel = normalize_portable_relpath(
        os.path.join(DOCKER_BUNDLE_DIRNAME, DOCKER_BUNDLE_CHALLENGE_DIRNAME)
    )
    bundle_runtime_rel = normalize_portable_relpath(
        os.path.join(DOCKER_BUNDLE_DIRNAME, DOCKER_BUNDLE_RUNTIME_DIRNAME)
    )
    bundle_elf_rel = normalize_portable_relpath(
        os.path.join(DOCKER_BUNDLE_DIRNAME, DOCKER_BUNDLE_CHALLENGE_DIRNAME, elf_rel)
    )
    bundle_challenge_host = docker_bundle_challenge_host(deploy_dir)
    bundle_runtime_host = docker_bundle_runtime_host(deploy_dir)
    config = {
        'container_name': container_name,
        'flag': flag_value,
        'enable_pow': enable_pow,
        'timeout': timeout_seconds,
        'challenge_root': challenge_root,
        'runtime_root': runtime_root,
        'command': command,
        'host_port': host_port,
        'challenge_dir_host': bundle_challenge_host,
        'runtime_dir_host': bundle_runtime_host,
        'deploy_dir_host': '',
        'challenge_dir_rel': bundle_challenge_rel,
        'runtime_dir_rel': bundle_runtime_rel,
        'elf_path_host': '',
        'elf_path_rel': bundle_elf_rel,
        'enable_gdbserver': enable_gdbserver,
        'gdb_port': gdb_port,
        'gdb_prepare_script': '/prepare_gdb_target.sh' if enable_gdbserver else '',
        'gdb_target_path': exec_target_path if enable_gdbserver else '',
        'runtime_overlay_path': runtime_overlay_path,
        'library_path_env': f'{runtime_overlay_path}:{runtime_root}:{challenge_root}',
        'template_name': template_name,
        'template_profile': template_profile.get('launcher'),
        'privileged': template_profile.get('privileged', False),
        'base_image': base_image,
        'bundle_name': os.path.basename(os.path.normpath(deploy_dir)) or container_name,
    }
    os.makedirs(deploy_dir, exist_ok=True)
    copy_portable_tree(
        challenge_dir,
        bundle_challenge_host,
        exclude_paths=docker_challenge_exclude_paths(
            challenge_dir,
            runtime_dir,
            deploy_dir,
        ),
    )
    reset_generated_path(bundle_runtime_host)
    copy_shared_object_artifacts(
        runtime_dir,
        bundle_runtime_host,
        overwrite=True,
        require_dynamic=True,
        exclude_paths=docker_runtime_exclude_paths(runtime_dir, deploy_dir),
    )
    copy_docker_template_assets(deploy_dir, template_profile)
    write_generated_file(
        os.path.join(deploy_dir, 'Dockerfile'),
        render_dockerfile(
            base_image,
            template_name,
            enable_gdbserver=enable_gdbserver,
            template_profile=template_profile,
        ),
    )
    write_generated_file(
        os.path.join(deploy_dir, 'docker-compose.yaml'),
        render_docker_compose(config),
    )
    write_generated_file(
        os.path.join(deploy_dir, 'run_pwn.sh'),
        render_docker_run_script(),
        executable=True,
    )
    write_generated_file(
        os.path.join(deploy_dir, 'run_challenge.sh'),
        render_docker_challenge_script(challenge_root, command),
        executable=True,
    )
    write_generated_file(
        os.path.join(deploy_dir, 'prepare_gdb_target.sh'),
        render_docker_gdb_prepare_script(
            runtime_root,
            elf_container_path,
            exec_target_path,
            interpreter_path=relative_interpreter_path,
            runtime_loader_path=runtime_loader_path,
        ),
        executable=True,
    )
    gdb_script_path = os.path.join(deploy_dir, 'debug.gdb')
    write_generated_file(
        gdb_script_path,
        render_docker_gdb_script(
            bundle_elf_rel,
            bundle_runtime_rel,
            bundle_challenge_rel,
            enable_gdbserver=enable_gdbserver,
            gdb_port=gdb_port,
            host_port=host_port,
            remote_exec_file=exec_target_path,
            source_dir=source_dir,
        ),
    )
    gdb_wrapper_path = os.path.join(deploy_dir, 'debug.sh')
    write_generated_file(
        gdb_wrapper_path,
        render_docker_gdb_wrapper(),
        executable=True,
    )
    flag_path = os.path.join(deploy_dir, 'flag')
    if not os.path.exists(flag_path):
        write_generated_file(flag_path, flag_value + '\n')
    write_generated_file(
        os.path.join(deploy_dir, DOCKER_DEPLOY_MARKER),
        json.dumps(
            {
                'schema_version': 1,
                'bundle_name': config['bundle_name'],
                'container_name': container_name,
                'elf_rel': bundle_elf_rel,
                'template': template_name,
                'base_image': base_image,
            },
            indent=2,
            sort_keys=True,
        ) + '\n',
    )
    return {
        'deploy_dir': deploy_dir,
        'source_dir': source_dir,
        'container_name': container_name,
        'command': command,
        'host_port': host_port,
        'runtime_dir': bundle_runtime_host,
        'challenge_dir': bundle_challenge_host,
        'source_runtime_dir': runtime_dir,
        'source_challenge_dir': challenge_dir,
        'base_image': base_image,
        'enable_gdbserver': enable_gdbserver,
        'gdb_port': gdb_port,
        'gdb_script_path': gdb_script_path,
        'gdb_wrapper_path': gdb_wrapper_path,
        'runtime_probe': runtime_probe,
        'template_profile': template_profile.get('launcher'),
    }

def remove_docker_deploy_dir(deploy_dir, allow_custom=False):
    if not deploy_dir:
        return False
    deploy_dir = os.path.abspath(os.path.normpath(deploy_dir))
    base_name = os.path.basename(deploy_dir)
    if not base_name or deploy_dir == os.path.abspath(os.sep):
        raise RuntimeError(f"拒绝删除不安全的 Docker 部署路径: {deploy_dir}")
    if not allow_custom and not base_name.startswith('.libc_tool_docker_'):
        raise RuntimeError(f"不是默认 libc_tool Docker 部署目录，拒绝删除: {deploy_dir}")
    if not os.path.lexists(deploy_dir):
        return False
    if not docker_deploy_dir_is_generated(deploy_dir):
        raise RuntimeError(
            f"目录没有 libc_tool 生成的标记，拒绝删除: {deploy_dir}"
            f"（缺少 {DOCKER_DEPLOY_MARKER} 或本工具生成的 docker-compose.yaml）"
        )
    try:
        reset_generated_path(deploy_dir)
    except OSError as e:
        raise RuntimeError(f"删除 Docker 部署目录失败: {deploy_dir}: {e}") from e
    return True

def docker_deploy_dir_is_generated(deploy_dir):
    """True only for directories this tool produced, so cleanup cannot nuke
    an unrelated --deploy-dir the user pointed at by mistake."""
    if os.path.isfile(os.path.join(deploy_dir, DOCKER_DEPLOY_MARKER)):
        return True
    compose_file = os.path.join(deploy_dir, 'docker-compose.yaml')
    if not os.path.isfile(compose_file):
        return False
    try:
        with open(compose_file, 'r', encoding='utf-8', errors='replace') as f:
            head = f.read(4096)
    except OSError:
        return False
    return 'generated by libc_tool docker' in head

def resolve_docker_deploy_dir_for_elf(elf_path, deploy_dir=None):
    if deploy_dir:
        return os.path.abspath(deploy_dir)
    if elf_path:
        return default_docker_deploy_dir(elf_path)
    return None

def ensure_runtime_dir_ready_for_execution(elf_path, runtime_dir, extra_needed=None):
    result = inspect_runtime_dir_for_patch(runtime_dir, elf_path, extra_needed=extra_needed)
    if not result['ok']:
        raise RuntimeError(f"运行库目录不可直接执行: {format_runtime_probe_failure(result)}")
    return result

def prepare_runtime_dir_for_docker(args, parser, target_elf, extra_needed, extra_packages, package_hints):
    if args.dir and args.libc:
        parser.error('--dir 不能与 --libc 同时使用')
    if getattr(args, 'prefer_local', False) and (args.dir or args.libc):
        parser.error('--prefer-local 不能与 --dir/--libc 同时使用')
    if args.dir and extra_packages:
        parser.error('--dir 模式不支持 --extra-package，因为不会触发下载')
    if getattr(args, 'prefer_local', False) and extra_packages:
        parser.error('--prefer-local 模式不支持 --extra-package，因为不会触发下载')

    if args.dir:
        runtime_dir = os.path.abspath(args.dir)
        if not os.path.isdir(runtime_dir):
            die(f"运行库目录不存在: {stderr_path(runtime_dir)}")
        ensure_runtime_dir_ready_for_execution(target_elf, runtime_dir, extra_needed=extra_needed)
        return runtime_dir, None, None

    if getattr(args, 'prefer_local', False):
        local_runtime = find_local_runtime_for_docker(
            target_elf,
            extra_needed=extra_needed,
        )
        if local_runtime:
            log.success(
                f"使用目标目录中的本地运行库: {stderr_path(local_runtime['libc_path'])} "
                f"({stderr_version(local_runtime['version'])})"
            )
            return local_runtime['runtime_dir'], local_runtime['libc_path'], None
        log.warning('未找到可直接使用的本地运行库，回退到索引自动匹配')

    ensure_pwntools_loaded()

    if args.libc:
        libc_candidate = None
        libc_path = require_existing_file(args.libc, 'libc 文件')
        local_runtime = inspect_local_runtime_dir_for_libc(
            libc_path,
            target_elf,
            extra_needed=extra_needed,
        )
        if local_runtime['ok']:
            return local_runtime['target_dir'], libc_path, libc_candidate
    else:
        local_runtime = find_local_runtime_for_docker(
            target_elf,
            extra_needed=extra_needed,
            quiet=True,
        )
        if local_runtime:
            log.info(
                f"发现可用本地运行库 {stderr_path(local_runtime['libc_path'])} "
                f"({stderr_version(local_runtime['version'])})；"
                "当前仍按 ELF 自动推断选择索引候选，如需使用本地版本请加 --prefer-local"
            )
        libc_candidate = choose_libc_candidate_for_elf(target_elf, args)
        libc_path = libc_candidate.get('path')

    output_dir = os.path.abspath(args.output_dir) if args.output_dir else get_download_target_dir(
        libc_path,
        target_elf,
    )
    prepared_dir = download_and_setup_libc(
        libc_path,
        elf_path=target_elf,
        target_dir=output_dir,
        extra_needed=extra_needed,
        package_hints=package_hints,
        extra_packages=extra_packages,
        libc_candidate=libc_candidate,
    )
    if not prepared_dir:
        sys.exit(1)
    ensure_runtime_dir_ready_for_execution(target_elf, prepared_dir, extra_needed=extra_needed)
    return prepared_dir, libc_path, libc_candidate
