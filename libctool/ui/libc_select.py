"""libctool: ui / libc_select."""

import os
import sys

from ..compat import log
from ..core.distro import (
    extract_target_profile,
    get_glibc_version_from_elf,
)
from ..core.elf import inspect_elf_metadata
from ..core.match import auto_find_libc
from ..core.report import abort, can_prompt, diagnose, effect
from ..core.output import (
    stderr_name,
    stderr_number,
    stdout_heading,
)
from .args import cli_auto_yes
from .selector import (
    _PROMPT_TOOLKIT_UNAVAILABLE,
    prompt_input,
    prompt_toolkit_selector_available,
    truncate_ui_text,
    try_prompt_toolkit_selector,
    tui_kv,
)


def build_elf_selector_context_lines(elf_path, matches):
    build_id, arch = inspect_elf_metadata(elf_path)
    profile = extract_target_profile(get_glibc_version_from_elf(elf_path))
    context_lines = [
        tui_kv('ELF', os.path.basename(elf_path), value_color=255, bold_value=True),
        tui_kv('路径', truncate_ui_text(elf_path, max_length=110), value_color=250),
        tui_kv('架构', arch or 'unknown', value_color=229, bold_value=True),
        tui_kv('GLIBC', profile['target_glibc'] or 'unknown', value_color=213, bold_value=True),
        tui_kv('发行版', profile['distro_display'], value_color=222, bold_value=(profile['distro_display'] != 'unknown')),
        tui_kv('来源', profile['distro_source'] or 'unknown', value_color=186, dim_value=(profile['distro_source'] == '')),
        tui_kv('候选数', len(matches), value_color=226, bold_value=True),
    ]
    if build_id:
        context_lines.append(
            tui_kv('Build ID', truncate_ui_text(build_id, max_length=40), value_color=150)
        )
    if profile['distro_warning']:
        context_lines.append(
            tui_kv('状态', profile['distro_warning'], label_color=203, value_color=203, bold_value=True)
        )
    return context_lines

def build_libc_selector_entries(matches):
    entries = []
    for index, match in enumerate(matches):
        reason = match.get('reason', match.get('match_type', ''))
        label = (
            f"[{index}] {match.get('name', '<unknown>')} | "
            f"GLIBC {match.get('glibc_ver', 'unknown')} | "
            f"score {match.get('score', 'N/A')}"
        )
        detail_lines = [
            tui_kv('名称', match.get('name', '<unknown>'), value_color=255, bold_value=True),
            tui_kv('GLIBC', match.get('glibc_ver', 'unknown'), value_color=213, bold_value=True),
            tui_kv('架构', match.get('arch', 'unknown'), value_color=229),
            tui_kv('匹配度', match.get('score', 'N/A'), value_color=226, bold_value=True),
            tui_kv('原因', reason, value_color=186),
        ]
        if match.get('info'):
            detail_lines.append(tui_kv('信息', match['info'], value_color=250))
        if match.get('variants', 1) > 1:
            detail_lines.append(tui_kv('子版本', f"{match['variants']} 个", value_color=222, bold_value=True))
        detail_lines.append(tui_kv('路径', match.get('path', ''), value_color=250))
        entries.append({
            'label': label,
            'compact_label': truncate_ui_text(
                f"{match.get('name', '<unknown>')} {match.get('glibc_ver', 'unknown')}",
                max_length=72,
            ),
            'name': match.get('name', '<unknown>'),
            'glibc_ver': match.get('glibc_ver', 'unknown'),
            'arch': match.get('arch', 'unknown'),
            'score': match.get('score', 'N/A'),
            'variants': match.get('variants', 1),
            'detail_lines': detail_lines,
            'value': match,
        })
    return entries

def show_libc_candidates_for_selection(matches):
    sys.stdout.write(stdout_heading("libc 候选\n"))
    for index, match in enumerate(matches):
        sys.stdout.write(
            f"[{index}] {match.get('name', '<unknown>')} "
            f"(GLIBC {match.get('glibc_ver', 'unknown')}, score={match.get('score', 'N/A')})\n"
        )
        if match.get('info'):
            sys.stdout.write(f"    info: {match['info']}\n")
        sys.stdout.write(f"    path: {match.get('path', '')}\n")

def choose_libc_candidate_for_elf(elf_path, args):
    quiet_yes = cli_auto_yes(args)
    candidate_index = getattr(args, 'candidate_index', None)
    matches = auto_find_libc(
        elf_path,
        candidate_limit=getattr(args, 'candidate_limit', 20),
        group_variants=not getattr(args, 'all_variants', False),
        quiet=True,
    )
    if not matches:
        diagnose('NO_MATCH', '未找到匹配的 libc', severity='error')
        raise RuntimeError('未找到匹配的 libc')
    if candidate_index is not None:
        if candidate_index < 0 or candidate_index >= len(matches):
            raise ValueError(f'--candidate-index 超出范围: {candidate_index} (共 {len(matches)} 个候选)')
        return matches[candidate_index]
    if quiet_yes:
        return matches[0]
    unique_sha1 = (
        len(matches) == 1
        and matches[0].get('match_type') == 'exact_sha1'
        and matches[0].get('unique_sha1') is True
    )
    if not can_prompt():
        if unique_sha1:
            return matches[0]
        diagnose(
            'SELECTION_REQUIRED',
            '需要选择一个 libc 候选，但当前不可交互',
            severity='error',
            suggestions=('--candidate-index 0', '-y'),
        )
        abort(
            'SELECTION_REQUIRED',
            '需要选择一个 libc 候选，但当前不可交互',
            status=2,
            suggestions=('--candidate-index 0', '-y'),
        )
    if unique_sha1:
        log.info(f"唯一 SHA1 精确匹配，自动选择: {stderr_name(matches[0]['name'])}")
        return matches[0]
    entries = build_libc_selector_entries(matches)
    tui_selected = try_prompt_toolkit_selector(
        '选择 libc 候选',
        (
            '上下键选择候选 libc，Enter 确认，q 取消。'
            if len(matches) > 1 else
            '找到 1 个候选 libc，按 Enter 确认，或按 q 取消。'
        ),
        entries,
        detail_title='libc 详情',
        context_lines=build_elf_selector_context_lines(elf_path, matches),
    )
    if tui_selected is not _PROMPT_TOOLKIT_UNAVAILABLE:
        if tui_selected is None:
            abort('CANCELLED', '已取消操作', status=130)
        return tui_selected
    if os.environ.get('LIBC_TOOL_DISABLE_TUI') != '1':
        show_libc_candidates_for_selection(matches)
    while True:
        try:
            choice = prompt_input(
                f"\n请选择要使用的 libc (0-{len(matches)-1})，默认 0，q 取消。"
            ).strip()
        except EOFError:
            abort('CANCELLED', '选择输入结束', status=2)
        if not choice:
            selected_match = matches[0]
            break
        if choice.lower() == 'q':
            abort('CANCELLED', '已取消操作', status=130)
        try:
            idx = int(choice)
        except ValueError:
            log.warning('无效输入，请输入数字下标或 q')
            continue
        if 0 <= idx < len(matches):
            selected_match = matches[idx]
            break
        log.warning(f'索引 {stderr_number(idx)} 超出范围，请输入有效下标')
    log.info(f"已选择 libc: {stderr_name(selected_match['name'])}")
    return selected_match
