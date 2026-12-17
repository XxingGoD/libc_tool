"""libctool: core / match."""

import os

from ..compat import (
    ELF,
    context,
    log,
)
from .distro import (
    extract_target_profile,
    get_glibc_version_from_elf,
)
from .elf import (
    get_elf_arch,
    inspect_elf_metadata,
    sha1_of_file,
    should_try_build_id_match,
)
from .index import (
    attach_entry_metadata_to_match,
    ensure_index_cache,
    get_entry_by_id,
)
from .report import diagnose
from .output import (
    stderr_choice,
    stderr_hash,
    stderr_hint,
    stderr_name,
    stderr_number,
    stderr_path,
    stderr_style,
    stderr_version,
)
from .tables import COMMON_LIBC_SYMBOLS
from .version import (
    deduplicate_candidates,
    libc_candidate_sort_key,
    merge_duplicate_matches,
    normalize_debian_release,
    preferred_arch_package_score,
    preferred_distro_package_score,
    symbol_count,
    truncate_candidates,
    version_tuple,
)


def find_by_sha1(target_sha1, index):
    """Exact SHA1 match - fastest path"""
    entry_ids = index["by_sha1"].get(target_sha1, [])
    if isinstance(entry_ids, str):
        entry_ids = [entry_ids]
    matches = []
    for entry_id in entry_ids:
        entry = get_entry_by_id(index, entry_id)
        if not entry:
            continue
        matches.append(attach_entry_metadata_to_match({
            'path': entry['path'],
            'name': os.path.basename(entry['path']),
            'match_type': 'exact_sha1',
            'score': 9999,
            'reason': 'exact_sha1_match',
            'glibc_ver': entry.get('version', 'unknown'),
            'arch': entry.get('arch', 'unknown'),
            'info': entry.get('info', ''),
            'symbol_count': symbol_count(entry),
        }, entry))
    if matches:
        return matches
    return []

def find_by_build_id_cached(target_build_id, index):
    """Build ID lookup via cached index - O(1) instead of O(N) readelf calls"""
    matches = []
    target = target_build_id.lower()
    seen = set()

    exact_ids = index.get("by_build_id", {}).get(target, [])
    if isinstance(exact_ids, str):
        exact_ids = [exact_ids]

    for entry_id in exact_ids:
        entry = get_entry_by_id(index, entry_id)
        if not entry:
            continue
        seen.add(entry_id)
        matches.append(attach_entry_metadata_to_match({
            'path': entry['path'],
            'name': os.path.basename(entry['path']),
            'match_type': 'exact',
            'score': 5000,
            'reason': 'exact_build_id_match',
            'glibc_ver': entry.get('version', 'unknown'),
            'arch': entry.get('arch', 'unknown'),
            'info': entry.get('info', ''),
            'symbol_count': symbol_count(entry),
        }, entry))

    partial_ids = index.get("by_build_id_prefix", {}).get(target[:16], [])
    if isinstance(partial_ids, str):
        partial_ids = [partial_ids]

    for entry_id in partial_ids:
        if entry_id in seen:
            continue
        entry = get_entry_by_id(index, entry_id)
        if not entry:
            continue
        cached_bid = entry.get("build_id", "")
        matches.append(attach_entry_metadata_to_match({
            'path': entry['path'],
            'name': os.path.basename(entry['path']),
            'match_type': 'partial',
            'score': 3000,
            'reason': f'partial_build_id_match ({cached_bid[:24]}...)',
            'glibc_ver': entry.get('version', 'unknown'),
            'arch': entry.get('arch', 'unknown'),
            'info': entry.get('info', ''),
            'symbol_count': symbol_count(entry),
        }, entry))
    return matches

def find_by_version_cached(version_info, index, target_arch, quiet=False):
    """Version-based lookup using cached index - no filesystem scan needed"""
    profile = extract_target_profile(version_info)
    target_glibc = profile['target_glibc']
    target_ubuntu = profile['effective_target_ubuntu']
    target_debian = profile['effective_target_debian']
    distro_display = profile['distro_display']
    if profile['distro_source']:
        distro_display += f" ({profile['distro_source']})"


    candidate_ids = set()
    if target_glibc:
        version_arch_index = index.get("by_version_arch", {})
        for file_ver in index.get("versions_sorted", []):
            if file_ver == target_glibc or file_ver.startswith(target_glibc + '.') or target_glibc.startswith(file_ver + '.'):
                arch_bucket = version_arch_index.get(file_ver, {})
                if target_arch != 'unknown':
                    candidate_ids.update(arch_bucket.get(target_arch, []))
                    candidate_ids.update(arch_bucket.get('unknown', []))
                else:
                    for ids in arch_bucket.values():
                        candidate_ids.update(ids)

    if not candidate_ids:
        if target_arch != 'unknown':
            candidate_ids.update(index.get('by_arch', {}).get(target_arch, []))
            candidate_ids.update(index.get('by_arch', {}).get('unknown', []))
        else:
            candidate_ids.update(index.get('by_id', {}).keys())

    required_min = profile.get('required_glibc_min')
    matches = []
    rejected_too_old = 0
    for entry_id in sorted(candidate_ids):
        entry = get_entry_by_id(index, entry_id)
        if not entry:
            continue
        entry_arch = entry.get('arch', 'unknown')
        if target_arch != 'unknown' and entry_arch != 'unknown' and entry_arch != target_arch:
            continue
        # A libc older than the binary's highest GLIBC_x.y symbol version
        # requirement cannot run it, no matter how well the rest scores.
        if required_min:
            entry_ver = entry.get('version')
            if not entry_ver or version_tuple(entry_ver) < version_tuple(required_min):
                rejected_too_old += 1
                continue

        score = 0
        match_reason = []
        score += 100
        match_reason.append("potential_match")
        version_match_rank = 0

        file_ver = entry.get('version')
        sym_count = symbol_count(entry)
        if file_ver and target_glibc:
            if file_ver == target_glibc:
                score += 200
                version_match_rank = 3
                match_reason.append(f"exact_glibc_{file_ver}")
            elif file_ver.startswith(target_glibc + '.'):
                score += 150
                version_match_rank = 2
                match_reason.append(f"prefix_glibc_{file_ver}")
            elif target_glibc.startswith(file_ver + '.'):
                score += 50
                version_match_rank = 1
                match_reason.append(f"parent_glibc_{file_ver}")

        distro_score = 0
        if target_ubuntu:
            ubuntu_tag = target_ubuntu.replace('.', '')
            entry_id = entry.get('id', '')
            if ubuntu_tag in entry_id:
                score += 30
                match_reason.append(f"ubuntu_{target_ubuntu}")
        if target_debian:
            entry_id = entry.get('id', '')
            entry_info = entry.get('info', '')
            debian_version_tag = f'+deb{target_debian}'
            debian_codename = normalize_debian_release(target_debian)
            if debian_version_tag in entry_id or 'debian' in entry_info.lower():
                score += 30
                match_reason.append(f"debian_{target_debian}")
            elif debian_codename and debian_codename in entry_id:
                score += 30
                match_reason.append(f"debian_{debian_codename}")

        if sym_count:
            score += 10
            match_reason.append(f"symbols_{sym_count}")

        distro_score = preferred_distro_package_score(
            entry.get('id', ''),
            entry.get('info', ''),
            target_ubuntu=target_ubuntu,
            target_debian=target_debian,
        )
        if distro_score:
            score += distro_score
            if distro_score > 0:
                match_reason.append(
                    f"{'ubuntu' if target_ubuntu else 'debian'}_preferred"
                )
            else:
                match_reason.append(
                    f"{'debian' if target_ubuntu else 'ubuntu'}_preferred"
                )

        if score > 100:
            name = os.path.basename(entry['path'])
            matches.append(attach_entry_metadata_to_match({
                'path': entry['path'],
                'name': name,
                'match_type': 'version',
                'score': score,
                'reason': ', '.join(match_reason),
                'glibc_ver': file_ver or 'unknown',
                'arch': entry_arch,
                'info': entry.get('info', ''),
                'symbol_count': sym_count,
                'version_match_rank': version_match_rank,
                'distro_score': distro_score,
                'arch_score': preferred_arch_package_score(name, target_arch),
            }, entry))

    if rejected_too_old and not quiet:
        log.info(
            f"已排除 {stderr_number(rejected_too_old)} 个低于 GLIBC "
            f"{stderr_version(required_min)} 下限的候选"
        )
    matches.sort(key=lambda x: libc_candidate_sort_key(x, target_arch), reverse=True)
    return matches

def find_by_symbol_address(elf_path, index, target_arch=None):
    """
    Use libc_find-style matching: extract symbol addresses from the ELF
    and find libc entries whose .symbols files have matching last 3 hex digits.
    """
    try:
        with context.local(log_level='error'):
            elf = ELF(elf_path, checksec=False)
    except Exception:
        return []

    if target_arch is None:
        target_arch = get_elf_arch(elf_path)
    symbol_constraints = []
    for sym_name in COMMON_LIBC_SYMBOLS:
        try:
            addr = elf.symbols.get(sym_name)
            if addr and addr != 0:
                addr_hex = format(addr, 'x')
                last3 = addr_hex[-3:].lower()
                symbol_constraints.append((sym_name, last3))
        except Exception:
            pass

    if len(symbol_constraints) < 1:
        return []

    symbol_index = index.get("by_symbol_suffix", {})
    candidates = None
    for sym_name, last3 in symbol_constraints:
        matched_ids = set(symbol_index.get(sym_name, {}).get(last3, []))
        if target_arch != 'unknown':
            matched_ids = {
                entry_id for entry_id in matched_ids
                if (get_entry_by_id(index, entry_id) or {}).get('arch') in ('unknown', target_arch)
            }

        if candidates is None:
            candidates = matched_ids
        else:
            candidates &= matched_ids

        if not candidates:
            break

    if not candidates:
        return []

    matches = []
    for entry_id in sorted(candidates):
        entry = get_entry_by_id(index, entry_id)
        if not entry:
            continue
        name = os.path.basename(entry['path'])
        matches.append(attach_entry_metadata_to_match({
            'path': entry['path'],
            'name': name,
            'match_type': 'symbol_address',
            'score': 4000,
            'reason': f'symbol_address_match ({len(symbol_constraints)} symbols)',
            'glibc_ver': entry.get('version', 'unknown'),
            'arch': entry.get('arch', 'unknown'),
            'info': entry.get('info', ''),
            'symbol_count': symbol_count(entry),
            'matched_symbol_count': len(symbol_constraints),
            'arch_score': preferred_arch_package_score(name, target_arch),
        }, entry))

    return matches

def auto_find_libc(elf_path, candidate_limit=20, group_variants=True, quiet=False):
    index = ensure_index_cache()
    if not index:
        return []

    if not quiet:
        log.info(f"分析文件: {stderr_path(elf_path)}")
    build_id, arch = inspect_elf_metadata(elf_path)
    if not quiet:
        log.info(f"架构: {stderr_name(arch)}")

    # Strategy 1: SHA1 exact match (fastest)
    file_sha1 = sha1_of_file(elf_path)
    sha1_matches = find_by_sha1(file_sha1, index)
    if sha1_matches:
        if len(sha1_matches) == 1:
            sha1_matches[0]['unique_sha1'] = True
        visible_sha1 = truncate_candidates(sha1_matches, candidate_limit)
        if not quiet:
            log.success(f"SHA1 精确匹配: {stderr_name(sha1_matches[0]['name'])}")
        return visible_sha1

    # Strategy 2: Build ID match via cache
    all_matches = []

    if not should_try_build_id_match(elf_path):
        build_id = None

    if build_id:
        if not quiet:
            log.success(f"Build ID: {stderr_hash(build_id)}")
        bid_matches = find_by_build_id_cached(build_id, index)
        if bid_matches:
            if not quiet:
                log.success(f"通过 Build ID 找到 {stderr_number(len(bid_matches))} 个匹配:")
                for m in bid_matches[:3]:
                    match_type = "精确" if m['match_type'] == 'exact' else "部分"
                    log.info(f"  [{stderr_choice(match_type)}] {stderr_name(m['name'])}")
                    log.info(f"      路径: {stderr_path(m['path'])}")
            all_matches.extend(bid_matches)

    sym_matches = find_by_symbol_address(elf_path, index, arch)
    if sym_matches:
        if not quiet:
            log.success(f"通过符号地址找到 {stderr_number(len(sym_matches))} 个匹配:")
            for m in sym_matches[:3]:
                log.info(f"  {stderr_name(m['name'])} (GLIBC {stderr_version(m['glibc_ver'])})")
        all_matches.extend(sym_matches)

    # Strategy 4: Version-based matching
    versions = get_glibc_version_from_elf(elf_path)
    if versions and not quiet:
        log.success("检测到版本信息:")
        for v in sorted(versions):
            log.info(f"  - {stderr_version(v)}")

    ver_matches = find_by_version_cached(versions, index, arch, quiet=quiet)
    if ver_matches:
        all_matches.extend(ver_matches)

    if not all_matches:
        diagnose('NO_MATCH', '未找到匹配的 libc', severity='error')
        if not quiet:
            log.failure("未找到匹配的 libc")
        return []

    unique_matches = merge_duplicate_matches(all_matches)
    unique_matches.sort(key=lambda m: m.get('path', ''))
    unique_matches.sort(
        key=lambda m: libc_candidate_sort_key(m, arch),
        reverse=True,
    )
    if group_variants:
        ranked_matches = deduplicate_candidates(unique_matches)
    else:
        ranked_matches = unique_matches

    visible_matches = truncate_candidates(ranked_matches, candidate_limit)
    if not quiet:
        log.success(
            f"找到 {stderr_number(len(ranked_matches))} 个候选 libc（按匹配度排序）"
            + (
                f"，当前显示 {stderr_number(len(visible_matches))} 个"
                if len(visible_matches) != len(ranked_matches) else ""
            )
            + ":"
        )
        for i, m in enumerate(visible_matches):
            log.info(f"[{stderr_choice(i)}] {stderr_name(m['name'])}")
            log.info(
                f"    匹配度: {stderr_number(m.get('score', 'N/A'))}, "
                f"原因: {stderr_style(m.get('reason', m.get('match_type', '')), 'yellow')}"
            )
            log.info(f"    GLIBC: {stderr_version(m.get('glibc_ver', 'unknown'))}")
            log.info(f"    信息: {m.get('info', '')}")
            log.info(f"    路径: {stderr_path(m['path'])}")
            if group_variants and m.get('variants', 1) > 1:
                log.info(f"    子版本: {stderr_number(m['variants'])} 个，可使用 {stderr_hint('--all-variants')} 查看全部")
            if i == 0:
                log.info(f"    {stderr_hint('>>> 推荐 <<<')}")

    return visible_matches
