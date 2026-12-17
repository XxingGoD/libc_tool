"""libctool: docker / ports."""

import socket
import sys

from ..compat import log
from ..core.output import (
    die,
    stdout_heading,
)
from ..core.report import abort, can_prompt, diagnose
from .cli import collect_libc_tool_docker_targets
from ..ui.selector import (
    _PROMPT_TOOLKIT_UNAVAILABLE,
    prompt_input,
    try_prompt_toolkit_selector,
)


def local_tcp_port_available(port, bind_host='0.0.0.0'):
    try:
        port = int(port)
    except Exception:
        return False, 'invalid port'
    if port < 1 or port > 65535:
        return False, 'port out of range'
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((bind_host, port))
        return True, ''
    except OSError as e:
        return False, str(e)
    finally:
        sock.close()

def scan_available_tcp_ports(start_port, count=8, exclude_ports=None, limit=256):
    exclude_ports = {int(item) for item in (exclude_ports or ())}
    candidates = []
    current = max(1, int(start_port))
    scanned = 0
    while current <= 65535 and scanned < limit and len(candidates) < count:
        scanned += 1
        if current not in exclude_ports:
            ok, _detail = local_tcp_port_available(current)
            if ok:
                candidates.append(current)
        current += 1
    return candidates

def collect_managed_docker_port_owners():
    owners = {}
    try:
        targets = collect_libc_tool_docker_targets()
    except Exception:
        return owners
    for target in targets:
        display = target.get('display_name') or target.get('container_name') or '<unknown>'
        kind = target.get('kind') or 'docker'
        for field, role in (('host_port', 'service'), ('gdb_port', 'gdb')):
            raw_value = str(target.get(field) or '').strip()
            if not raw_value:
                continue
            for item in raw_value.split(','):
                item = item.strip()
                if not item.isdigit():
                    continue
                owners.setdefault(int(item), []).append({
                    'display_name': display,
                    'kind': kind,
                    'role': role,
                })
    return owners

def describe_managed_port_owner(port, owners):
    records = owners.get(int(port), [])
    if not records:
        return ''
    return '; '.join(
        f"{item['display_name']} ({item['kind']}/{item['role']})"
        for item in records
    )

def build_port_selector_entries(port_role_label, requested_port, candidate_ports, owner_map, unavailable_reason):
    entries = []
    for index, port in enumerate(candidate_ports):
        owner_text = describe_managed_port_owner(port, owner_map)
        detail_lines = [
            f"用途: {port_role_label}",
            f"候选端口: {port}",
            "状态: 可用",
        ]
        if unavailable_reason:
            detail_lines.append(f"原端口 {requested_port}: {unavailable_reason}")
        if owner_text:
            detail_lines.append(f"同项目历史占用: {owner_text}")
        entries.append({
            'label': f"[{index}] {port_role_label} -> {port}",
            'detail_lines': detail_lines,
            'value': port,
        })
    return entries

def choose_alternate_host_port(requested_port, port_role_label, auto_yes=False, exclude_ports=None, occupied_reason=None):
    exclude_ports = {int(item) for item in (exclude_ports or ())}
    owner_map = collect_managed_docker_port_owners()
    suggestions = scan_available_tcp_ports(
        max(1, int(requested_port)),
        count=8,
        exclude_ports=exclude_ports,
        limit=512,
    )
    if not suggestions:
        raise RuntimeError(f"{port_role_label}未找到可用端口，请手动使用 --port/--gdb-port 指定。")

    reason_text = occupied_reason or f"已被占用，建议改用其他宿主机端口"
    if auto_yes:
        return suggestions[0]
    if not can_prompt():
        flag = '--gdb-port N' if 'gdb' in str(port_role_label).lower() else '--port N'
        diagnose(
            'PORT_REQUIRED',
            f"{port_role_label}{requested_port} 不可用（{reason_text}）",
            severity='error',
            suggestions=(flag,),
        )
        abort(
            'PORT_REQUIRED',
            f"{port_role_label}{requested_port} 不可用（{reason_text}）",
            status=2,
            suggestions=(flag,),
        )

    tui_selected = try_prompt_toolkit_selector(
        f'选择{port_role_label}',
        f'{port_role_label}{requested_port} {reason_text}。上下键选择新端口，Enter 确认，q 取消。',
        build_port_selector_entries(
            port_role_label,
            requested_port,
            suggestions,
            owner_map,
            reason_text,
        ),
        detail_title='端口详情',
    )
    if tui_selected is not _PROMPT_TOOLKIT_UNAVAILABLE:
        if tui_selected is None:
            abort('CANCELLED', '已取消启动', status=130)
        return int(tui_selected)

    sys.stdout.write(stdout_heading(f"{port_role_label}候选端口\n"))
    for index, port in enumerate(suggestions):
        owner_text = describe_managed_port_owner(port, owner_map)
        detail = f"  {owner_text}" if owner_text else ""
        sys.stdout.write(f"[{index}] {port}{detail}\n")
    while True:
        try:
            choice = prompt_input(
                f"\n{port_role_label}{requested_port} {reason_text}。"
                f"请输入新端口，回车使用 {suggestions[0]}，输入 q 取消。"
            ).strip()
        except EOFError:
            abort('CANCELLED', '输入结束，已取消启动', status=2)
        if not choice:
            return int(suggestions[0])
        if choice.lower() in {'q', 'quit', 'exit'}:
            abort('CANCELLED', '已取消启动', status=130)
        try:
            selected_port = int(choice)
        except ValueError:
            log.warning("请输入有效端口号。")
            continue
        if selected_port < 1 or selected_port > 65535:
            log.warning("端口号必须在 1-65535 之间。")
            continue
        if selected_port in exclude_ports:
            log.warning(f"端口 {selected_port} 与当前 Docker 配置冲突，请重新选择。")
            continue
        ok, detail = local_tcp_port_available(selected_port)
        if not ok:
            log.warning(f"端口 {selected_port} 不可用: {detail}")
            continue
        return selected_port

def resolve_docker_host_ports(service_port, enable_gdbserver=False, gdb_port=None, auto_yes=False):
    selected_service_port = int(service_port)
    selected_gdb_port = int(gdb_port) if gdb_port is not None else 1234

    service_ok, service_detail = local_tcp_port_available(selected_service_port)
    if not service_ok:
        selected_service_port = choose_alternate_host_port(
            selected_service_port,
            '服务端口',
            auto_yes=auto_yes,
            exclude_ports=set(),
            occupied_reason=service_detail,
        )

    if enable_gdbserver:
        gdb_reason = None
        if selected_gdb_port == selected_service_port:
            gdb_reason = '与服务端口冲突'
        else:
            gdb_ok, gdb_detail = local_tcp_port_available(selected_gdb_port)
            if not gdb_ok:
                gdb_reason = gdb_detail
        if gdb_reason:
            selected_gdb_port = choose_alternate_host_port(
                selected_gdb_port,
                'GDB 端口',
                auto_yes=auto_yes,
                exclude_ports={selected_service_port},
                occupied_reason=gdb_reason,
            )

    return selected_service_port, selected_gdb_port
