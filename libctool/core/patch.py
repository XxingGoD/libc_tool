"""libctool: core / patch."""

import json
import os
import re
import shutil
import subprocess
import tempfile

from ..compat import log
from .abi import (
    find_library_artifact,
    get_missing_needed_libraries,
)
from .distro import (
    get_debian_glibc_package_version,
    get_glibc_version_from_elf,
    get_ubuntu_glibc_package_version,
)
from .elf import (
    build_id_from_elf,
    elf_has_dynamic_section,
    files_share_identity,
    get_dynamic_search_paths,
    get_elf_arch,
    get_program_interpreter,
    is_elf_file,
    is_shared_object_artifact,
    normalize_arch_name,
    runtime_tree_fingerprint,
    sha256_of_file,
)
from .output import stderr_path
from .paths import (
    PATCH_BACKUP_SUFFIX,
    PATCH_MANIFEST_SUFFIX,
    PATCH_RUNTIME_BACKUP_SUFFIX,
    PATCH_RUNTIME_SUFFIX,
    PATCH_SCHEMA_VERSION,
)
from .proc import require_command
from .runtime import (
    choose_default_libc_candidate,
    list_default_libc_candidates,
)
from .soname import get_needed_shared_libraries


def loader_name_candidates_for_arch(arch):
    arch = normalize_arch_name(arch)
    if arch == 'amd64':
        return ['ld-linux-x86-64.so.2', 'ld-linux.so.2']
    if arch == 'i386':
        return ['ld-linux.so.2']
    if arch == 'aarch64':
        return ['ld-linux-aarch64.so.1']
    if arch == 'arm':
        return ['ld-linux-armhf.so.3', 'ld-linux.so.3']
    if arch == 'x32':
        return ['ld-linux-x32.so.2', 'ld-linux-x86-64.so.2']
    return []

def is_loader_artifact_name(name):
    basename = os.path.basename(name)
    return (
        basename == 'ld.so'
        or basename.startswith('ld-linux')
        or re.fullmatch(r'ld-\d+(?:\.\d+)*\.so(?:\.[^/]+)*', basename) is not None
    )

def iter_patchable_shared_objects(target_dir):
    if not target_dir or not os.path.isdir(target_dir):
        return []
    patchable = []
    seen = set()
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [name for name in dirs if not name.startswith('.libc_tool_docker_')]
        for file_name in sorted(files):
            if not is_shared_object_artifact(file_name):
                continue
            if is_loader_artifact_name(file_name):
                continue
            file_path = os.path.join(root, file_name)
            if file_path in seen or not os.path.isfile(file_path):
                continue
            if not is_elf_file(file_path) or not elf_has_dynamic_section(file_path):
                continue
            patchable.append(file_path)
            seen.add(file_path)
    return patchable

def resolve_runtime_loader(target_dir, elf_path):
    if not target_dir or not os.path.isdir(target_dir):
        return None
    arch = get_elf_arch(elf_path)
    for loader_name in loader_name_candidates_for_arch(arch):
        loader_path = find_library_artifact(target_dir, loader_name, require_dynamic=True)
        if loader_path:
            return loader_path
    fallback = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [name for name in dirs if not name.startswith('.libc_tool_docker_')]
        for file_name in sorted(files):
            if not is_loader_artifact_name(file_name):
                continue
            file_path = os.path.join(root, file_name)
            if not os.path.isfile(file_path):
                continue
            if is_elf_file(file_path) and not elf_has_dynamic_section(file_path):
                continue
            fallback.append(file_path)
    return sorted(fallback)[0] if fallback else None

def origin_relative_path(from_dir, to_path):
    rel_path = os.path.relpath(os.path.abspath(to_path), os.path.abspath(from_dir))
    rel_path = rel_path.replace(os.sep, '/')
    if rel_path == '.':
        return '$ORIGIN'
    return f"$ORIGIN/{rel_path}"

def compute_main_rpath(elf_path, target_dir):
    elf_dir = os.path.dirname(os.path.abspath(elf_path))
    entries = [origin_relative_path(elf_dir, target_dir), '$ORIGIN']
    deduped = []
    for entry in entries:
        if entry not in deduped:
            deduped.append(entry)
    return ':'.join(deduped)

def format_patch_transition(before, after, formatter=None, missing='-'):
    formatter = formatter or (lambda value: value)
    before_text = missing if before in (None, '') else before
    after_text = missing if after in (None, '') else after
    return f"{formatter(before_text)} -> {formatter(after_text)}"

def get_patch_backup_path(elf_path):
    return os.path.abspath(elf_path) + PATCH_BACKUP_SUFFIX

def get_patch_manifest_path(elf_path):
    return os.path.abspath(elf_path) + PATCH_MANIFEST_SUFFIX

def get_isolated_runtime_dir(target_dir):
    return os.path.abspath(target_dir) + PATCH_RUNTIME_SUFFIX

def get_runtime_backup_dir(target_dir):
    return os.path.abspath(target_dir) + PATCH_RUNTIME_BACKUP_SUFFIX

def snapshot_patch_target_state(elf_path):
    paths = get_dynamic_search_paths(elf_path)
    return {
        'path': os.path.abspath(elf_path),
        'sha256': sha256_of_file(elf_path),
        'build_id': build_id_from_elf(elf_path),
        'interpreter': get_program_interpreter(elf_path),
        'rpath': paths.get('rpath'),
        'runpath': paths.get('runpath'),
        'effective_rpath': paths.get('effective'),
    }

def backup_patch_target(elf_path):
    elf_path = os.path.abspath(elf_path)
    backup_path = get_patch_backup_path(elf_path)
    if os.path.exists(backup_path):
        manifest_path = get_patch_manifest_path(elf_path)
        if not os.path.exists(manifest_path):
            raise RuntimeError(
                f"已有未登记的 patch 备份: {backup_path}; "
                "请先确认并恢复/移走该文件，避免误用旧备份"
            )
        try:
            with open(manifest_path, 'r', encoding='utf-8') as manifest_file:
                manifest = json.load(manifest_file)
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"patch manifest 无法读取: {manifest_path}") from exc
        if manifest.get('elf_original_sha256') != sha256_of_file(backup_path):
            raise RuntimeError(f"patch manifest 与备份 ELF 不匹配: {backup_path}")
        log.info(f"复用已有 patch 备份: {stderr_path(backup_path)}")
        return backup_path
    shutil.copy2(elf_path, backup_path)
    log.info(f"创建 patch 备份: {stderr_path(backup_path)}")
    return backup_path

def write_patch_manifest(elf_path, manifest):
    manifest_path = get_patch_manifest_path(elf_path)
    temp_path = manifest_path + '.tmp'
    with open(temp_path, 'w', encoding='utf-8') as manifest_file:
        json.dump(manifest, manifest_file, indent=2, sort_keys=True)
        manifest_file.write('\n')
    os.replace(temp_path, manifest_path)

def read_patch_manifest(elf_path):
    manifest_path = get_patch_manifest_path(elf_path)
    if not os.path.exists(manifest_path):
        return None
    try:
        with open(manifest_path, 'r', encoding='utf-8') as manifest_file:
            manifest = json.load(manifest_file)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"patch manifest 无法读取: {manifest_path}") from exc
    if not isinstance(manifest, dict) or manifest.get('schema_version') != PATCH_SCHEMA_VERSION:
        raise RuntimeError(f"不支持的 patch manifest: {manifest_path}")
    return manifest

def replace_file_atomically(source_path, target_path):
    target_path = os.path.abspath(target_path)
    fd, temp_path = tempfile.mkstemp(
        prefix=os.path.basename(target_path) + '.replace.',
        suffix='.tmp',
        dir=os.path.dirname(target_path),
    )
    os.close(fd)
    try:
        shutil.copy2(source_path, temp_path)
        os.replace(temp_path, target_path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)

def prepare_isolated_runtime_dir(source_dir, isolated_dir, elf_path):
    source_dir = os.path.abspath(source_dir)
    isolated_dir = os.path.abspath(isolated_dir)
    if os.path.exists(isolated_dir):
        manifest = read_patch_manifest(elf_path)
        if not manifest or manifest.get('isolated_runtime_dir') != isolated_dir:
            raise RuntimeError(
                f"隔离运行库目录已存在但未被当前 patch 管理: {isolated_dir}"
            )
        if manifest.get('source_runtime_sha256') != runtime_tree_fingerprint(source_dir):
            raise RuntimeError("源运行库已变化，拒绝复用旧的隔离 patch 目录")
        return False
    try:
        if os.path.commonpath([source_dir, isolated_dir]) == source_dir:
            raise RuntimeError("隔离运行库目录不能位于源运行库目录内")
    except ValueError:
        pass
    shutil.copytree(source_dir, isolated_dir, symlinks=False)
    return True

def snapshot_managed_runtime_files(runtime_paths, runtime_dir, field_name):
    snapshot = []
    runtime_dir = os.path.abspath(runtime_dir)
    for path in sorted(set(runtime_paths)):
        if not os.path.isfile(path):
            continue
        relative = os.path.relpath(path, runtime_dir).replace(os.sep, '/')
        snapshot.append({
            'path': relative,
            field_name: sha256_of_file(path),
        })
    return snapshot

def backup_managed_runtime_files(runtime_paths, runtime_dir, backup_dir):
    backup_dir = os.path.abspath(backup_dir)
    if os.path.exists(backup_dir):
        raise RuntimeError(
            f"已有未登记的运行库备份目录: {backup_dir}; "
            "请先确认并恢复/移走该目录"
        )
    os.makedirs(backup_dir, exist_ok=True)
    try:
        for path in sorted(set(runtime_paths)):
            if not os.path.isfile(path):
                continue
            relative = os.path.relpath(path, os.path.abspath(runtime_dir))
            backup_path = os.path.join(backup_dir, relative)
            os.makedirs(os.path.dirname(backup_path), exist_ok=True)
            shutil.copy2(path, backup_path)
    except Exception:
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise
    return backup_dir

def _runtime_restore_items(manifest):
    """Validate managed runtime restore entries without touching the filesystem."""
    runtime_dir = os.path.abspath(manifest.get('source_runtime_dir') or '')
    backup_dir = os.path.abspath(manifest.get('runtime_backup_dir') or '')
    if not runtime_dir or runtime_dir == os.path.abspath(os.sep):
        raise RuntimeError("patch manifest 的运行库目录无效")
    if not backup_dir or backup_dir != get_runtime_backup_dir(runtime_dir):
        raise RuntimeError("patch manifest 的运行库备份路径无效")
    if not os.path.isdir(backup_dir):
        raise RuntimeError(f"运行库备份目录不存在: {backup_dir}")
    if os.path.islink(runtime_dir) or os.path.islink(backup_dir):
        raise RuntimeError(f"运行库路径不能是符号链接: {runtime_dir}")
    restore_items = []
    for item in manifest.get('managed_files', []):
        if not isinstance(item, dict):
            raise RuntimeError("patch manifest 含非法运行库条目")
        relative = item.get('path')
        if not relative or os.path.isabs(relative) or '..' in relative.split('/'):
            raise RuntimeError(f"patch manifest 含非法运行库路径: {relative}")
        relative_parts = relative.replace('\\', '/').split('/')
        if any(part in ('', '.', '..') for part in relative_parts):
            raise RuntimeError(f"patch manifest 含非法运行库路径: {relative}")
        target_path = os.path.abspath(os.path.join(runtime_dir, relative))
        backup_path = os.path.abspath(os.path.join(backup_dir, relative))
        try:
            if os.path.commonpath([runtime_dir, target_path]) != runtime_dir:
                raise RuntimeError(f"patch manifest 含越界运行库路径: {relative}")
            if os.path.commonpath([backup_dir, backup_path]) != backup_dir:
                raise RuntimeError(f"patch manifest 含越界备份路径: {relative}")
        except ValueError as exc:
            raise RuntimeError(f"patch manifest 含越界运行库路径: {relative}") from exc
        # Reject symlinks anywhere between the root and the final component.
        for root, candidate in ((runtime_dir, target_path), (backup_dir, backup_path)):
            partial = root
            for part in relative_parts:
                partial = os.path.join(partial, part)
                if os.path.islink(partial):
                    raise RuntimeError(f"运行库恢复路径不能经过符号链接: {partial}")
            if os.path.lexists(candidate) and os.path.islink(candidate):
                raise RuntimeError(f"运行库恢复路径不能是符号链接: {candidate}")
        if not os.path.isfile(backup_path):
            raise RuntimeError(f"运行库备份文件不存在: {backup_path}")
        if os.path.islink(backup_path):
            raise RuntimeError(f"运行库恢复路径不能是符号链接: {backup_path}")
        before_sha256 = item.get('before_sha256')
        if before_sha256 and sha256_of_file(backup_path) != before_sha256:
            raise RuntimeError(f"运行库备份文件校验失败，拒绝恢复: {backup_path}")
        after_sha256 = item.get('after_sha256')
        if after_sha256 and os.path.isfile(target_path) and sha256_of_file(target_path) != after_sha256:
            raise RuntimeError(f"运行库文件已被外部修改，拒绝恢复: {target_path}")
        restore_items.append((backup_path, target_path))
    return restore_items

def restore_managed_runtime_files(manifest):
    restore_items = _runtime_restore_items(manifest)
    for backup_path, target_path in restore_items:
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        replace_file_atomically(backup_path, target_path)

def _validate_restore_manifest(elf_path, manifest):
    if not isinstance(manifest, dict):
        raise RuntimeError("patch manifest 格式无效")
    if manifest.get('schema_version') != PATCH_SCHEMA_VERSION:
        raise RuntimeError("不支持的 patch manifest 版本")
    declared_elf = manifest.get('elf_path')
    if not isinstance(declared_elf, str) or not os.path.isabs(declared_elf):
        raise RuntimeError("patch manifest 的 ELF 路径无效")
    if os.path.abspath(declared_elf) != elf_path:
        raise RuntimeError("patch manifest 与目标 ELF 不匹配")
    original_sha256 = manifest.get('elf_original_sha256')
    patched_sha256 = manifest.get('elf_patched_sha256')
    if not isinstance(original_sha256, str) or len(original_sha256) != 64:
        raise RuntimeError("patch manifest 的原始 ELF 哈希无效")
    if not isinstance(patched_sha256, str) or len(patched_sha256) != 64:
        raise RuntimeError("patch manifest 的 patched ELF 哈希无效")
    if not is_elf_file(get_patch_backup_path(elf_path)):
        raise RuntimeError("patch 备份 ELF 不是有效 ELF，拒绝恢复")

def restore_patched_elf(elf_path):
    if not isinstance(elf_path, str) or not elf_path or not os.path.isabs(elf_path):
        raise RuntimeError("目标 ELF 路径必须是非空绝对路径")
    elf_path = os.path.abspath(elf_path)
    backup_path = get_patch_backup_path(elf_path)
    backup_exists = os.path.lexists(backup_path)
    try:
        target_stat = os.lstat(elf_path)
        target_exists = True
    except FileNotFoundError:
        target_exists = False
        target_stat = None
    except OSError as exc:
        raise RuntimeError(f"目标 ELF 状态无法确认，拒绝恢复: {exc}") from exc
    if target_exists:
        if os.path.islink(elf_path) or not os.path.isfile(elf_path):
            raise RuntimeError(f"目标 ELF 不是普通文件，拒绝恢复: {elf_path}")
        if not backup_exists:
            raise RuntimeError(f"patch backup not found: {backup_path}")
        if os.path.islink(backup_path) or not os.path.isfile(backup_path):
            raise RuntimeError(f"patch 备份不是普通文件，拒绝恢复: {backup_path}")
        manifest = read_patch_manifest(elf_path)
        if manifest:
            _validate_restore_manifest(elf_path, manifest)
            if sha256_of_file(backup_path) != manifest.get('elf_original_sha256'):
                raise RuntimeError("patch 备份 ELF 校验失败，拒绝恢复")
            if sha256_of_file(elf_path) != manifest.get('elf_patched_sha256'):
                raise RuntimeError("当前 ELF 已被外部修改，拒绝覆盖")
            if manifest.get('in_place_runtime'):
                restore_items = _runtime_restore_items(manifest)
            else:
                source_runtime_dir = os.path.abspath(manifest.get('source_runtime_dir') or '')
                isolated_runtime_dir = os.path.abspath(manifest.get('isolated_runtime_dir') or '')
                if not source_runtime_dir or source_runtime_dir == os.path.abspath(os.sep):
                    raise RuntimeError("patch manifest 的源运行库目录无效")
                if not isolated_runtime_dir:
                    raise RuntimeError("patch manifest 的隔离运行库路径无效")
                if os.path.islink(isolated_runtime_dir):
                    raise RuntimeError("隔离运行库路径不能是符号链接")
                if os.path.exists(isolated_runtime_dir) and not os.path.isdir(isolated_runtime_dir):
                    raise RuntimeError("隔离运行库路径不是目录")
                expected_isolated = get_isolated_runtime_dir(source_runtime_dir)
                if isolated_runtime_dir != expected_isolated or isolated_runtime_dir == source_runtime_dir:
                    raise RuntimeError("patch manifest 的隔离运行库路径无效")
                expected_runtime_sha256 = manifest.get('patched_runtime_sha256')
                if os.path.isdir(isolated_runtime_dir):
                    if not expected_runtime_sha256 or runtime_tree_fingerprint(isolated_runtime_dir) != expected_runtime_sha256:
                        raise RuntimeError("隔离运行库已被外部修改，拒绝删除")
                restore_items = []
            replace_file_atomically(backup_path, elf_path)
            if manifest.get('in_place_runtime'):
                for backup_item, target_item in restore_items:
                    os.makedirs(os.path.dirname(target_item), exist_ok=True)
                    replace_file_atomically(backup_item, target_item)
            elif os.path.isdir(isolated_runtime_dir):
                shutil.rmtree(isolated_runtime_dir)
            os.unlink(backup_path)
            runtime_backup_dir = manifest.get('runtime_backup_dir')
            if runtime_backup_dir and os.path.isdir(runtime_backup_dir):
                shutil.rmtree(runtime_backup_dir)
            os.unlink(get_patch_manifest_path(elf_path))
            return elf_path
        fd, tmp_path = tempfile.mkstemp(
            prefix=os.path.basename(elf_path) + '.restore.',
            suffix='.tmp',
            dir=os.path.dirname(elf_path),
        )
        os.close(fd)
        try:
            shutil.copy2(backup_path, tmp_path)
            os.replace(tmp_path, elf_path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        os.unlink(backup_path)
        return elf_path

    # Missing target: only a verifiable schema-2 manifest can authorize restore.
    if not backup_exists:
        raise RuntimeError(
            "目标 ELF 已删除，缺少可验证的 patch manifest，拒绝恢复"
        )
    if os.path.islink(backup_path) or not os.path.isfile(backup_path):
        raise RuntimeError(f"patch 备份不是普通文件，拒绝恢复: {backup_path}")
    manifest_path = get_patch_manifest_path(elf_path)
    if not os.path.isfile(manifest_path) or os.path.islink(manifest_path):
        raise RuntimeError("目标 ELF 已删除，缺少可验证的 patch manifest，拒绝恢复")
    manifest = read_patch_manifest(elf_path)
    if not manifest:
        raise RuntimeError("目标 ELF 已删除，缺少可验证的 patch manifest，拒绝恢复")
    _validate_restore_manifest(elf_path, manifest)
    backup_sha = sha256_of_file(backup_path)
    if backup_sha != manifest.get('elf_original_sha256'):
        raise RuntimeError("patch 备份 ELF 校验失败，拒绝恢复")
    if manifest.get('in_place_runtime'):
        restore_items = _runtime_restore_items(manifest)
        isolated_runtime_dir = None
    else:
        source_runtime_dir = os.path.abspath(manifest.get('source_runtime_dir') or '')
        isolated_runtime_dir = os.path.abspath(manifest.get('isolated_runtime_dir') or '')
        if not source_runtime_dir or source_runtime_dir == os.path.abspath(os.sep):
            raise RuntimeError("patch manifest 的源运行库目录无效")
        if not isolated_runtime_dir:
            raise RuntimeError("patch manifest 的隔离运行库路径无效")
        if os.path.islink(source_runtime_dir):
            raise RuntimeError("源运行库目录不能是符号链接")
        if not os.path.isdir(source_runtime_dir):
            raise RuntimeError(f"patch manifest 的源运行库目录不存在: {source_runtime_dir}")
        if os.path.islink(isolated_runtime_dir):
            raise RuntimeError("隔离运行库路径不能是符号链接")
        expected_isolated = get_isolated_runtime_dir(source_runtime_dir)
        if isolated_runtime_dir != expected_isolated or isolated_runtime_dir == source_runtime_dir:
            raise RuntimeError("patch manifest 的隔离运行库路径无效")
        if os.path.exists(isolated_runtime_dir):
            if not os.path.isdir(isolated_runtime_dir):
                raise RuntimeError("隔离运行库路径不是目录")
            expected_runtime_sha256 = manifest.get('patched_runtime_sha256')
            if not expected_runtime_sha256 or runtime_tree_fingerprint(isolated_runtime_dir) != expected_runtime_sha256:
                raise RuntimeError("隔离运行库已被外部修改，拒绝删除")
        else:
            expected_runtime_sha256 = manifest.get('patched_runtime_sha256')
            if expected_runtime_sha256 is not None and not isinstance(expected_runtime_sha256, str):
                raise RuntimeError("patch manifest 的隔离运行库指纹无效")
        restore_items = []
    # Stage and publish the restored ELF without overwriting a racing target.
    fd, tmp_path = tempfile.mkstemp(
        prefix=os.path.basename(elf_path) + '.restore.',
        suffix='.tmp',
        dir=os.path.dirname(elf_path),
    )
    os.close(fd)
    try:
        shutil.copy2(backup_path, tmp_path)
        if sha256_of_file(tmp_path) != manifest.get('elf_original_sha256'):
            raise RuntimeError("恢复 ELF 暂存副本校验失败，拒绝发布")
        os.link(tmp_path, elf_path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    # Cleanup happens only after the restored ELF was published.
    try:
        if manifest.get('in_place_runtime'):
            for backup_item, target_item in restore_items:
                os.makedirs(os.path.dirname(target_item), exist_ok=True)
                replace_file_atomically(backup_item, target_item)
        elif isolated_runtime_dir and os.path.isdir(isolated_runtime_dir):
            shutil.rmtree(isolated_runtime_dir)
        runtime_backup_dir = manifest.get('runtime_backup_dir')
        if runtime_backup_dir and os.path.isdir(runtime_backup_dir):
            shutil.rmtree(runtime_backup_dir)
        os.unlink(backup_path)
        os.unlink(manifest_path)
    except OSError as exc:
        raise RuntimeError(
            f"目标 ELF 已恢复，但清理未完成: {exc}"
        ) from exc
    return elf_path

def build_patch_plan(elf_path, target_dir, mode='rpath', extra_needed=None):
    elf_path = os.path.abspath(elf_path)
    target_dir = os.path.abspath(target_dir)
    if mode not in ('rpath', 'replace-needed'):
        raise RuntimeError(f"unsupported patch mode: {mode}")
    if not os.path.exists(elf_path):
        raise RuntimeError(f"ELF not found: {elf_path}")
    if not is_elf_file(elf_path):
        raise RuntimeError(f"target is not an ELF: {elf_path}")
    if not os.path.isdir(target_dir):
        raise RuntimeError(f"runtime directory not found: {target_dir}")
    loader_path = resolve_runtime_loader(target_dir, elf_path)
    if not loader_path:
        raise RuntimeError(f"runtime loader not found in {target_dir}")
    missing = get_missing_needed_libraries(elf_path, target_dir, extra_needed=extra_needed)
    if missing:
        raise RuntimeError(
            "runtime directory still misses required libraries: " + ", ".join(sorted(missing))
        )
    replace_needed = []
    if mode == 'replace-needed':
        for soname in get_needed_shared_libraries(elf_path):
            if is_loader_artifact_name(soname):
                continue
            resolved = find_library_artifact(target_dir, soname, require_dynamic=True)
            if resolved:
                replace_needed.append((soname, resolved))
    source_libc = find_library_artifact(target_dir, 'libc.so.6', require_dynamic=True)
    if not source_libc:
        raise RuntimeError(f"runtime libc not found in {target_dir}")
    return {
        'schema_version': PATCH_SCHEMA_VERSION,
        'elf_path': elf_path,
        'target_dir': target_dir,
        'mode': mode,
        'loader_path': loader_path,
        'main_rpath': compute_main_rpath(elf_path, target_dir),
        'library_rpath': '$ORIGIN',
        'replace_needed': replace_needed,
        'patch_libraries': iter_patchable_shared_objects(target_dir),
        'backup_path': get_patch_backup_path(elf_path),
        'source_libc': source_libc,
        'source_build_id': build_id_from_elf(source_libc),
        'source_sha256': sha256_of_file(source_libc),
    }

def inspect_runtime_dir_for_patch(target_dir, elf_path, extra_needed=None):
    target_dir = os.path.abspath(target_dir)
    result = {
        'ok': False,
        'reason': None,
        'target_dir': target_dir,
        'runtime_libc': None,
        'loader_path': None,
        'missing_libraries': [],
    }
    if not os.path.isdir(target_dir):
        result['reason'] = 'dir_missing'
        return result
    runtime_libc = find_library_artifact(target_dir, 'libc.so.6', require_dynamic=True)
    if not runtime_libc:
        result['reason'] = 'libc_missing'
        return result
    result['runtime_libc'] = runtime_libc
    loader_path = resolve_runtime_loader(target_dir, elf_path)
    if not loader_path:
        result['reason'] = 'loader_missing'
        return result
    result['loader_path'] = loader_path
    missing_libraries = get_missing_needed_libraries(
        elf_path,
        target_dir,
        extra_needed=extra_needed,
    )
    if missing_libraries:
        result['reason'] = 'libraries_missing'
        result['missing_libraries'] = sorted(missing_libraries)
        return result
    result['ok'] = True
    result['reason'] = 'ok'
    return result

def inspect_local_runtime_dir_for_libc(libc_path, elf_path, extra_needed=None):
    libc_path = os.path.abspath(libc_path)
    result = inspect_runtime_dir_for_patch(
        os.path.dirname(libc_path),
        elf_path,
        extra_needed=extra_needed,
    )
    result['provided_libc_path'] = libc_path
    runtime_libc = result.get('runtime_libc')
    if runtime_libc and not files_share_identity(runtime_libc, libc_path):
        result['ok'] = False
        result['reason'] = 'libc_mismatch'
    return result

def describe_local_libc(libc_path):
    """Return a short package/version label for a locally supplied libc."""
    ubuntu_version = get_ubuntu_glibc_package_version(libc_path)
    if ubuntu_version:
        return f"Ubuntu GLIBC {ubuntu_version.split('-', 1)[0]}"
    debian_version = get_debian_glibc_package_version(libc_path)
    if debian_version:
        return f"Debian GLIBC {debian_version.split('-', 1)[0]}"
    versions = sorted(
        value[len('glibc_'):]
        for value in get_glibc_version_from_elf(libc_path)
        if value.startswith('glibc_')
    )
    if versions:
        return f"GLIBC {versions[-1]}"
    return 'GLIBC unknown'

def find_local_runtime_for_docker(elf_path, extra_needed=None, quiet=False):
    """Find a directly usable libc beside an ELF without consulting the index."""
    challenge_dir = os.path.dirname(os.path.abspath(elf_path))
    candidates = [
        path for path in list_default_libc_candidates(challenge_dir)
        if os.path.basename(path).lower().startswith('libc')
    ]
    libc_path = choose_default_libc_candidate(candidates)
    if not libc_path:
        return None

    probe = inspect_local_runtime_dir_for_libc(
        libc_path,
        elf_path,
        extra_needed=extra_needed,
    )
    if not probe['ok']:
        if not quiet:
            log.info(
                f"检测到本地 libc {stderr_path(libc_path)}，但不能直接用于 Docker: "
                f"{format_runtime_probe_failure(probe)}"
            )
        return None
    return {
        'libc_path': libc_path,
        'runtime_dir': probe['target_dir'],
        'probe': probe,
        'version': describe_local_libc(libc_path),
    }

def format_runtime_probe_failure(result):
    reason = (result or {}).get('reason')
    if reason == 'dir_missing':
        return '运行库目录不存在'
    if reason == 'libc_missing':
        return '同目录未找到可用的 libc.so.6'
    if reason == 'loader_missing':
        return '同目录未找到匹配的 loader'
    if reason == 'libraries_missing':
        missing = ', '.join((result or {}).get('missing_libraries') or ())
        return f"同目录仍缺少依赖: {missing}"
    if reason == 'libc_mismatch':
        return '给定 libc 与目录内实际用于 patch 的 libc.so.6 不一致'
    return '本地运行库不完整'

def run_patchelf(args):
    require_command('patchelf', feature='patching ELF')
    try:
        result = subprocess.run(
            ['patchelf'] + list(args),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as e:
        raise RuntimeError(f"failed to execute patchelf: {e}") from e
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or '').strip()
        raise RuntimeError(f"patchelf {' '.join(args)} failed: {detail or 'unknown error'}")
    return result.stdout

def apply_patch_plan(plan):
    for library_path in plan.get('patch_libraries', ()):
        run_patchelf(['--force-rpath', '--set-rpath', plan['library_rpath'], library_path])
    main_path = plan.get('staged_elf_path', plan['elf_path'])
    run_patchelf(['--set-interpreter', plan['loader_path'], main_path])
    if plan['mode'] == 'rpath':
        run_patchelf(['--force-rpath', '--set-rpath', plan['main_rpath'], main_path])
    else:
        for soname, resolved_path in plan.get('replace_needed', ()):
            run_patchelf(['--replace-needed', soname, resolved_path, main_path])
    return main_path

def verify_patch_plan(plan):
    main_path = plan.get('staged_elf_path', plan['elf_path'])
    loader_path = plan['loader_path']
    library_path = ':'.join([
        plan['target_dir'],
        os.path.dirname(main_path),
    ])
    result = subprocess.run(
        [loader_path, '--library-path', library_path, '--list', main_path],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or '').strip()
        raise RuntimeError(f"loader verification failed: {detail or 'unknown error'}")
    return result.stdout

def patch_elf_with_runtime_dir(
    elf_path,
    target_dir,
    mode='rpath',
    verify=True,
    extra_needed=None,
    in_place_runtime=False,
):
    elf_path = os.path.abspath(elf_path)
    source_runtime_dir = os.path.abspath(target_dir)
    source_runtime_sha256 = runtime_tree_fingerprint(source_runtime_dir)
    manifest_path = get_patch_manifest_path(elf_path)
    if os.path.exists(manifest_path):
        raise RuntimeError(
            f"目标 ELF 已由 libc_tool patch 管理: {manifest_path}; 请先执行 restore"
        )
    runtime_dir = source_runtime_dir
    isolated_runtime_dir = None
    isolated_created = False
    backup_existed = os.path.exists(get_patch_backup_path(elf_path))
    backup_path = None
    plan = None
    try:
        if not in_place_runtime:
            isolated_runtime_dir = get_isolated_runtime_dir(source_runtime_dir)
            isolated_created = prepare_isolated_runtime_dir(
                source_runtime_dir,
                isolated_runtime_dir,
                elf_path,
            )
            runtime_dir = isolated_runtime_dir
        plan = build_patch_plan(elf_path, runtime_dir, mode=mode, extra_needed=extra_needed)
        plan['source_runtime_dir'] = source_runtime_dir
        plan['isolated_runtime_dir'] = isolated_runtime_dir
        plan['in_place_runtime'] = bool(in_place_runtime)
        plan['runtime_backup_dir'] = None
        backup_path = backup_patch_target(elf_path)
        original_state = snapshot_patch_target_state(backup_path)
        managed_before = snapshot_managed_runtime_files(
            plan.get('patch_libraries', ()),
            runtime_dir,
            'before_sha256',
        )
        if in_place_runtime:
            plan['runtime_backup_dir'] = backup_managed_runtime_files(
                plan.get('patch_libraries', ()),
                runtime_dir,
                get_runtime_backup_dir(source_runtime_dir),
            )
    except Exception:
        if plan and plan.get('runtime_backup_dir'):
            shutil.rmtree(plan['runtime_backup_dir'], ignore_errors=True)
        if isolated_created and isolated_runtime_dir and os.path.isdir(isolated_runtime_dir):
            shutil.rmtree(isolated_runtime_dir)
        if backup_path and not backup_existed and os.path.exists(backup_path):
            os.unlink(backup_path)
        raise
    fd, staged_path = tempfile.mkstemp(
        prefix=os.path.basename(elf_path) + '.patch.',
        suffix='.tmp',
        dir=os.path.dirname(elf_path),
    )
    os.close(fd)
    try:
        shutil.copy2(backup_path, staged_path)
        plan['staged_elf_path'] = staged_path
        apply_patch_plan(plan)
        if verify:
            verify_patch_plan(plan)
        os.replace(staged_path, elf_path)
    except Exception:
        if in_place_runtime and plan.get('runtime_backup_dir'):
            for item in managed_before:
                relative = item['path']
                backup_file = os.path.join(plan['runtime_backup_dir'], relative)
                target_file = os.path.join(runtime_dir, relative)
                if os.path.isfile(backup_file):
                    os.makedirs(os.path.dirname(target_file), exist_ok=True)
                    shutil.copy2(backup_file, target_file)
            shutil.rmtree(plan['runtime_backup_dir'], ignore_errors=True)
        elif isolated_created and isolated_runtime_dir and os.path.isdir(isolated_runtime_dir):
            shutil.rmtree(isolated_runtime_dir)
        if not backup_existed and os.path.exists(backup_path):
            os.unlink(backup_path)
        raise
    finally:
        if os.path.exists(staged_path):
            os.unlink(staged_path)
    patched_state = snapshot_patch_target_state(elf_path)
    plan['original_state'] = original_state
    plan['patched_state'] = patched_state
    managed_after = snapshot_managed_runtime_files(
        plan.get('patch_libraries', ()),
        runtime_dir,
        'after_sha256',
    )
    managed_by_path = {item['path']: item for item in managed_before}
    for item in managed_after:
        managed_by_path.setdefault(item['path'], {}).update(item)
    manifest = {
        'schema_version': PATCH_SCHEMA_VERSION,
        'elf_path': elf_path,
        'elf_original_sha256': original_state['sha256'],
        'elf_patched_sha256': patched_state['sha256'],
        'source_runtime_dir': source_runtime_dir,
        'isolated_runtime_dir': isolated_runtime_dir,
        'source_runtime_sha256': source_runtime_sha256,
        'patched_runtime_sha256': runtime_tree_fingerprint(runtime_dir),
        'in_place_runtime': bool(in_place_runtime),
        'runtime_backup_dir': plan.get('runtime_backup_dir'),
        'managed_files': [managed_by_path[key] for key in sorted(managed_by_path)],
    }
    try:
        write_patch_manifest(elf_path, manifest)
    except Exception:
        if in_place_runtime and plan.get('runtime_backup_dir'):
            restore_managed_runtime_files({**manifest, 'managed_files': managed_after})
            shutil.rmtree(plan['runtime_backup_dir'], ignore_errors=True)
        elif isolated_created and isolated_runtime_dir and os.path.isdir(isolated_runtime_dir):
            shutil.rmtree(isolated_runtime_dir)
        if not backup_existed and os.path.exists(backup_path):
            os.unlink(backup_path)
        raise
    plan['manifest_path'] = manifest_path
    return plan
