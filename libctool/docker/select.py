"""libctool: docker / select."""

import os
import re
import sys

from ..compat import log
from ..core.output import (
    die,
    stdout_heading,
)
from .labels import normalize_docker_image_display_name
from ..core.report import abort, can_prompt, diagnose
from ..ui.selector import (
    _PROMPT_TOOLKIT_UNAVAILABLE,
    prompt_input,
    try_prompt_toolkit_selector,
)


def build_grouped_image_target(image_items):
    first = image_items[0]
    deploy_dir = first.get('deploy_dir') or ''
    deploy_name = os.path.basename(os.path.normpath(deploy_dir)) if deploy_dir else ''
    image_ids = [item.get('image_id') or '' for item in image_items if item.get('image_id')]
    image_name = ''
    for item in image_items:
        if item.get('image_name'):
            image_name = item['image_name']
            break
    port_values = sort_ports_for_display({item.get('host_port') for item in image_items if item.get('host_port')})
    gdb_values = sort_ports_for_display({item.get('gdb_port') for item in image_items if item.get('gdb_port')})
    display_name = deploy_name or normalize_docker_image_display_name(image_name or (image_ids[0] if image_ids else '<none>'))
    return {
        'kind': 'image',
        'display_name': display_name,
        'container_id': '',
        'container_name': '',
        'image_id': image_ids[0] if image_ids else '',
        'image_ids': image_ids,
        'image_items': image_items,
        'image_name': image_name,
        'status': 'unused',
        'deploy_dir': deploy_dir,
        'elf_path': first.get('elf_path') or '',
        'challenge_dir': first.get('challenge_dir') or '',
        'runtime_dir': first.get('runtime_dir') or '',
        'host_port': ",".join(port_values),
        'gdb_port': ",".join(gdb_values),
        'group_size': len(image_items),
    }

def sort_ports_for_display(values):
    normalized = []
    for value in values or ():
        value = str(value or '').strip()
        if not value:
            continue
        if value.isdigit():
            normalized.append((0, int(value), value))
        else:
            normalized.append((1, value, value))
    normalized.sort()
    return [item[2] for item in normalized]

def show_libc_tool_docker_targets(targets):
    sys.stdout.write(stdout_heading("libc_tool Docker 资源\n"))
    for index, target in enumerate(targets):
        if target.get('kind') == 'deployment':
            kind_label = 'deployment'
        elif (target.get('group_size') or 0) > 1:
            kind_label = 'image-group'
        else:
            kind_label = 'image'
        summary_parts = []
        if target.get('status'):
            summary_parts.append(target['status'])
        if target.get('host_port'):
            summary_parts.append(f"port={target['host_port']}")
        if target.get('gdb_port'):
            summary_parts.append(f"gdb={target['gdb_port']}")
        if target.get('image_name'):
            summary_parts.append(f"image={normalize_docker_image_display_name(target['image_name'])}")
        if (target.get('group_size') or 0) > 1:
            summary_parts.append(f"layers={target['group_size']}")
        headline = f"[{index}] {kind_label} {target['display_name']}"
        if summary_parts:
            headline += " (" + ", ".join(summary_parts) + ")"
        sys.stdout.write(headline + "\n")
        if target.get('elf_path'):
            sys.stdout.write(f"    elf: {target['elf_path']}\n")
        if target.get('deploy_dir'):
            sys.stdout.write(f"    deploy: {target['deploy_dir']}\n")

def parse_docker_target_selection(choice, target_count):
    choice = str(choice or '').strip().lower()
    if choice in {'all', 'a', '*'}:
        return list(range(target_count))
    if not choice:
        return [0]

    selected = set()
    for token in re.split(r'[,\s]+', choice):
        if not token:
            continue
        if '-' in token:
            bounds = token.split('-', 1)
            if len(bounds) != 2 or not all(bound.isdigit() for bound in bounds):
                raise ValueError(f"无效选择: {token}")
            start, end = (int(bound) for bound in bounds)
            if start > end:
                start, end = end, start
            indices = range(start, end + 1)
        elif token.isdigit():
            indices = (int(token),)
        else:
            raise ValueError(f"无效选择: {token}")
        for index in indices:
            if index < 0 or index >= target_count:
                raise ValueError(f"编号超出范围: {index}")
            selected.add(index)
    return sorted(selected)

def choose_libc_tool_docker_targets(targets, auto_yes=False):
    if not targets:
        return []
    if auto_yes:
        raise ValueError('--yes 不能隐式授权批量销毁，请显式使用 --all -y')
    if not can_prompt():
        diagnose(
            'TARGET_REQUIRED',
            '需要选择要销毁的 Docker 资源，但当前不可交互',
            severity='error',
            suggestions=('--deploy-dir DIR', '--all -y'),
        )
        abort(
            'TARGET_REQUIRED',
            '需要选择要销毁的 Docker 资源，但当前不可交互',
            status=2,
            suggestions=('--deploy-dir DIR', '--all -y'),
        )
    tui_selected = try_prompt_toolkit_selector(
        '批量选择 Docker 资源',
        '上下键移动，Space 勾选/取消，Enter 确认，q 取消。',
        build_docker_selector_entries(targets),
        detail_title='Docker 详情',
        multi=True,
    )
    if tui_selected is not _PROMPT_TOOLKIT_UNAVAILABLE:
        if not tui_selected:
            abort('CANCELLED', '已取消销毁', status=130)
        log.info(f"已选择 {len(tui_selected)} 个 Docker 资源。")
        return tui_selected
    show_libc_tool_docker_targets(targets)
    while True:
        try:
            choice = prompt_input(
                f"\n请选择要销毁的 Docker 资源 (可输入 0,2 或 1-3，输入 all 全选)，默认 0，输入 q 取消。"
            ).strip()
        except EOFError:
            abort('CANCELLED', '输入结束，已取消销毁', status=2)
        if choice.lower() in {'q', 'quit', 'exit'}:
            abort('CANCELLED', '已取消销毁', status=130)
        try:
            indices = parse_docker_target_selection(choice, len(targets))
        except ValueError:
            log.warning("请输入有效编号、范围或 all。")
            continue
        selected_targets = [targets[index] for index in indices]
        log.info(f"已选择 {len(selected_targets)} 个 Docker 资源。")
        return selected_targets

def build_docker_selector_entries(targets):
    entries = []
    for index, target in enumerate(targets):
        if target.get('kind') == 'deployment':
            kind_label = '容器'
        elif (target.get('group_size') or 0) > 1:
            kind_label = '镜像组'
        else:
            kind_label = '镜像'
        label_parts = [f"[{index}] {kind_label} {target.get('display_name', '<unknown>')}"]
        if target.get('status'):
            label_parts.append(str(target['status']))
        if target.get('host_port'):
            label_parts.append(f"port={target['host_port']}")
        if target.get('gdb_port'):
            label_parts.append(f"gdb={target['gdb_port']}")
        label = " | ".join(label_parts)
        detail_lines = [
            f"类型: {kind_label}",
            f"名称: {target.get('display_name', '<unknown>')}",
        ]
        if (target.get('group_size') or 0) > 1:
            detail_lines.append(f"镜像层数量: {target['group_size']}")
        if target.get('container_name'):
            detail_lines.append(f"容器名: {target['container_name']}")
        if target.get('status'):
            detail_lines.append(f"状态: {target['status']}")
        if target.get('image_name'):
            detail_lines.append(
                f"镜像: {normalize_docker_image_display_name(target['image_name'])}"
            )
        elif target.get('image_id'):
            detail_lines.append(f"镜像 ID: {target['image_id']}")
        image_items = target.get('image_items') or ()
        if image_items:
            for item in image_items[:6]:
                detail_lines.append(f"层: {(item.get('image_id') or '')[:19]}")
            if len(image_items) > 6:
                detail_lines.append(f"... 其余 {len(image_items) - 6} 层省略")
        if target.get('host_port'):
            detail_lines.append(f"服务端口: {target['host_port']}")
        if target.get('gdb_port'):
            detail_lines.append(f"GDB 端口: {target['gdb_port']}")
        if target.get('elf_path'):
            detail_lines.append(f"ELF: {target['elf_path']}")
        if target.get('deploy_dir'):
            detail_lines.append(f"部署目录: {target['deploy_dir']}")
        entries.append({
            'label': label,
            'detail_lines': detail_lines,
            'value': target,
        })
    return entries
