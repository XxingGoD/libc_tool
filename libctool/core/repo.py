"""libctool: core / repo."""

import gzip
import json
import lzma
import os
import re
from urllib.parse import urlsplit, urlunsplit

from ..compat import (
    log,
    text,
)
from .cache import fetch_url_cached
from .distro import (
    distro_from_package_version,
    get_glibc_release_from_libc,
    get_debian_glibc_package_version,
    get_ubuntu_glibc_package_version,
    infer_debian_release_from_libc,
    infer_ubuntu_release_from_libc,
    release_from_package_version,
)
from .elf import (
    get_elf_arch,
    normalize_deb_arch_name,
)
from .output import (
    stderr_name,
    stderr_path,
    stderr_version,
)
from .paths import (
    LIBC_DB_PATH,
    PACKAGE_METADATA_CACHE,
)
from .proc import run_rust_core
from .tables import (
    DEBIAN_CODENAME_SEARCH_ORDER,
    UBUNTU_CODENAME_MAP,
)
from .version import normalize_debian_release


def ensure_ubuntu_repo_root(base_url):
    repo_root = (base_url or '').rstrip('/')
    if not repo_root:
        return None
    if not repo_root.endswith('/ubuntu'):
        repo_root += '/ubuntu'
    return repo_root

def ensure_debian_repo_root(base_url):
    repo_root = (base_url or '').rstrip('/')
    if not repo_root:
        return None
    return repo_root

def iter_ubuntu_package_indexes(ubuntu_release, arch):
    codename = UBUNTU_CODENAME_MAP.get(ubuntu_release)
    if not codename:
        return
    archive_base = ensure_ubuntu_repo_root(
        os.environ.get('PWN_UBUNTU_ARCHIVE_URL', 'https://archive.ubuntu.com')
    )
    security_base = ensure_ubuntu_repo_root(
        os.environ.get('PWN_UBUNTU_SECURITY_URL', 'https://security.ubuntu.com')
    )
    old_releases_base = ensure_ubuntu_repo_root(
        os.environ.get('PWN_UBUNTU_OLD_RELEASES_URL', 'https://old-releases.ubuntu.com')
    )
    pocket_roots = [
        (f'{codename}-updates', archive_base),
        (f'{codename}-security', security_base),
        (codename, archive_base),
        (f'{codename}-updates', old_releases_base),
        (f'{codename}-security', old_releases_base),
        (codename, old_releases_base),
    ]
    components = ['main', 'universe', 'multiverse', 'restricted']
    seen = set()
    for pocket, repo_root in pocket_roots:
        if not repo_root:
            continue
        for component in components:
            index_url = f'{repo_root}/dists/{pocket}/{component}/binary-{arch}/Packages.gz'
            if index_url in seen:
                continue
            seen.add(index_url)
            yield (
                repo_root,
                index_url,
            )

def iter_debian_package_indexes(debian_release, arch):
    requested_codename = normalize_debian_release(debian_release)
    current_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_ARCHIVE_URL', 'https://deb.debian.org/debian')
    )
    security_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_SECURITY_URL', 'https://security.debian.org/debian-security')
    )
    archive_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_OLD_RELEASES_URL', 'https://archive.debian.org/debian')
    )
    archive_security_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_OLD_SECURITY_URL', 'https://archive.debian.org/debian-security')
    )

    codenames = []
    if requested_codename:
        codenames.append(requested_codename)
    elif debian_release:
        codenames.append(str(debian_release).strip())
    codenames.extend(DEBIAN_CODENAME_SEARCH_ORDER)

    seen_codenames = set()
    ordered_codenames = []
    for codename in codenames:
        if not codename or codename in seen_codenames:
            continue
        seen_codenames.add(codename)
        ordered_codenames.append(codename)

    components = ['main']
    seen = set()
    for codename in ordered_codenames:
        suite_roots = [
            (codename, current_base),
            (f'{codename}-updates', current_base),
            (f'{codename}-security', security_base),
            (codename, archive_base),
            (f'{codename}-updates', archive_base),
            (f'{codename}/updates', archive_security_base),
            (f'{codename}-security', archive_security_base),
        ]
        for suite, repo_root in suite_roots:
            if not repo_root:
                continue
            for component in components:
                for suffix in ('.gz', '.xz'):
                    index_url = f'{repo_root}/dists/{suite}/{component}/binary-{arch}/Packages{suffix}'
                    if index_url in seen:
                        continue
                    seen.add(index_url)
                    yield repo_root, index_url

def iter_ubuntu_debug_package_indexes(ubuntu_release, arch):
    codename = UBUNTU_CODENAME_MAP.get(ubuntu_release)
    if not codename:
        return
    ddebs_base = ensure_debian_repo_root(
        os.environ.get('PWN_UBUNTU_DDEBS_URL', 'https://ddebs.ubuntu.com')
    )
    pockets = [
        codename,
        f'{codename}-updates',
        f'{codename}-security',
        f'{codename}-proposed',
    ]
    components = ['main', 'universe', 'multiverse', 'restricted']
    seen = set()
    for pocket in pockets:
        for component in components:
            for suffix in ('.gz', '.xz'):
                index_url = f'{ddebs_base}/dists/{pocket}/{component}/binary-{arch}/Packages{suffix}'
                if index_url in seen:
                    continue
                seen.add(index_url)
                yield ddebs_base, index_url

def iter_debian_debug_package_indexes(debian_release, arch):
    requested_codename = normalize_debian_release(debian_release)
    debug_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_DEBUG_URL', 'https://deb.debian.org/debian-debug')
    )
    archive_debug_base = ensure_debian_repo_root(
        os.environ.get('PWN_DEBIAN_OLD_DEBUG_URL', 'https://archive.debian.org/debian-debug')
    )
    codenames = []
    if requested_codename:
        codenames.append(requested_codename)
    elif debian_release:
        codenames.append(str(debian_release).strip())
    if not codenames:
        codenames.extend(DEBIAN_CODENAME_SEARCH_ORDER)

    seen_codenames = set()
    ordered_codenames = []
    for codename in codenames:
        if not codename or codename in seen_codenames:
            continue
        seen_codenames.add(codename)
        ordered_codenames.append(codename)

    seen = set()
    for codename in ordered_codenames:
        suites = [
            f'{codename}-debug',
            f'{codename}-updates-debug',
            f'{codename}-security-debug',
            f'{codename}-proposed-updates-debug',
        ]
        for repo_root in (debug_base, archive_debug_base):
            if not repo_root:
                continue
            for suite in suites:
                for suffix in ('.xz', '.gz'):
                    index_url = f'{repo_root}/dists/{suite}/main/binary-{arch}/Packages{suffix}'
                    if index_url in seen:
                        continue
                    seen.add(index_url)
                    yield repo_root, index_url

def iter_debian_control_entries(text):
    entry = {}
    current_key = None
    for line in text.splitlines():
        if not line:
            if entry:
                yield entry
                entry = {}
                current_key = None
            continue
        if line[0].isspace() and current_key:
            entry[current_key] += '\n' + line[1:]
            continue
        if ':' not in line:
            continue
        key, value = line.split(':', 1)
        current_key = key.strip()
        entry[current_key] = value.strip()
    if entry:
        yield entry

def package_metadata_from_control_entry(entry, repo_root, distro=None, release=None):
    filename = str(entry.get('Filename') or '').strip()
    if not filename:
        return {}
    package_url = normalize_repository_package_url(
        f"{str(repo_root or '').rstrip('/')}/{filename.lstrip('/')}"
    )
    metadata = {
        'package_url': package_url,
        'package_name': entry.get('Package'),
        'package_version': entry.get('Version'),
        'package_filename': os.path.basename(filename),
        'package_arch': entry.get('Architecture'),
        'package_sha256': (entry.get('SHA256') or '').strip().lower() or None,
        'package_size': None,
        'package_distro': distro,
        'package_release': release,
    }
    try:
        if entry.get('Size') is not None:
            metadata['package_size'] = int(str(entry['Size']).strip())
    except (TypeError, ValueError):
        metadata['package_size'] = None
    return {key: value for key, value in metadata.items() if value is not None}

def decode_debian_package_index(raw_data, index_url):
    if index_url.endswith('.gz'):
        return gzip.decompress(raw_data).decode(errors='ignore')
    if index_url.endswith('.xz'):
        return lzma.decompress(raw_data).decode(errors='ignore')
    return raw_data.decode(errors='ignore')

def iter_deb_package_urls(package_names, distro, release, arch, package_version=None, package_filename=None):
    if not package_names or not distro or not arch:
        return
    wanted = set(package_names)
    package_order = {name: index for index, name in enumerate(package_names)}
    distro_label = 'Ubuntu' if distro == 'ubuntu' else 'Debian'
    if distro == 'ubuntu':
        index_iter = iter_ubuntu_package_indexes(release, arch)
    elif distro == 'debian':
        index_iter = iter_debian_package_indexes(release, arch)
    else:
        return
    seen_urls = set()
    for repo_root, index_url in index_iter:
        try:
            raw_data = fetch_url_cached(index_url, timeout=20)
            if not raw_data:
                continue
            index_text = decode_debian_package_index(raw_data, index_url)
        except Exception as e:
            log.warning(f"获取 {distro_label} 包索引失败: {index_url} ({e})")
            continue
        core_args = [
            'filter-package-urls',
            repo_root,
            arch,
            ','.join(package_names),
            package_version or '',
            package_filename or '',
        ]
        core_output = run_rust_core(core_args, index_text, timeout=10)
        if core_output is not None:
            valid_core_output = True
            parsed_lines = []
            for output_line in core_output.splitlines():
                stripped = output_line.strip()
                if not stripped:
                    continue
                try:
                    parsed_candidate = json.loads(stripped)
                except ValueError:
                    valid_core_output = False
                    break
                if not isinstance(parsed_candidate, dict):
                    valid_core_output = False
                    break
                if any(field in parsed_candidate and parsed_candidate[field] is not None and not isinstance(parsed_candidate[field], str) for field in ('package_url', 'package_name', 'package_version', 'package_arch', 'package_size')):
                    valid_core_output = False
                    break
                parsed_lines.append(stripped)
            if not valid_core_output:
                diagnose('CORE_FALLBACK', '原生 core 包索引输出无效，回退 control-entry 解析', severity='warning')
                core_output = None
            else:
                core_output = '\n'.join(parsed_lines)
        if core_output is not None:
            for output_line in core_output.splitlines():
                output_line = output_line.strip()
                if not output_line:
                    continue
                metadata = {}
                try:
                    parsed_output = json.loads(output_line)
                except json.JSONDecodeError:
                    parsed_output = None
                if isinstance(parsed_output, dict):
                    metadata = parsed_output
                    package_url = metadata.get('package_url')
                else:
                    package_url = output_line
                package_url = normalize_repository_package_url(package_url)
                if not package_url or package_url in seen_urls:
                    continue
                metadata.update(
                    package_metadata_from_control_entry(
                        {
                            'Filename': metadata.get('package_filename') or os.path.basename(package_url),
                            'Package': metadata.get('package_name'),
                            'Version': metadata.get('package_version'),
                            'Architecture': metadata.get('package_arch'),
                            'SHA256': metadata.get('package_sha256'),
                            'Size': metadata.get('package_size'),
                        },
                        package_url.rsplit('/', 1)[0],
                        distro=distro,
                        release=release,
                    )
                )
                metadata['package_url'] = package_url
                metadata.setdefault('package_distro', distro)
                metadata.setdefault('package_release', release)
                remember_package_metadata(package_url, metadata)
                seen_urls.add(package_url)
                yield package_url
            continue
        entries = []
        for entry in iter_debian_control_entries(index_text):
            if entry.get('Package') not in wanted:
                continue
            entry_arch = entry.get('Architecture')
            if entry_arch not in {arch, 'all'}:
                continue
            if package_version and entry.get('Version') != package_version:
                continue
            filename = entry.get('Filename')
            if not filename:
                continue
            basename = os.path.basename(filename)
            if package_filename and basename != package_filename:
                continue
            package_name = entry.get('Package')
            arch_score = 0 if entry_arch == arch else 1
            entries.append((package_order.get(package_name, len(package_order)), arch_score, entry))
        for _package_rank, _arch_score, entry in sorted(entries, key=lambda item: item[:2]):
            filename = entry.get('Filename')
            metadata = package_metadata_from_control_entry(
                entry,
                repo_root,
                distro=distro,
                release=release,
            )
            package_url = metadata.get('package_url')
            if package_url in seen_urls:
                continue
            remember_package_metadata(package_url, metadata)
            seen_urls.add(package_url)
            yield package_url

def find_deb_package_url(package_names, distro, release, arch, package_version=None, package_filename=None):
    if not package_names or not distro or not arch:
        return None
    exact_match_required = bool(package_version or package_filename)
    for package_url in iter_deb_package_urls(
        package_names,
        distro,
        release,
        arch,
        package_version=package_version,
        package_filename=package_filename,
    ):
        return package_url
    if exact_match_required:
        return None
    return None

def iter_source_package_indexes(distro, release, arch):
    """Index URLs worth checking for glibc-source.

    glibc-source lives in universe on Ubuntu and main on Debian.  Scanning the
    full pocket x component cross product costs many multi-megabyte downloads
    per miss, so try the plausible spots first and only then fall back to the
    complete list.
    """
    if distro == 'ubuntu':
        codename = UBUNTU_CODENAME_MAP.get(release)
        if not codename:
            return
        archive_base = ensure_ubuntu_repo_root(
            os.environ.get('PWN_UBUNTU_ARCHIVE_URL', 'https://archive.ubuntu.com')
        )
        security_base = ensure_ubuntu_repo_root(
            os.environ.get('PWN_UBUNTU_SECURITY_URL', 'https://security.ubuntu.com')
        )
        ordered = [
            (f'{codename}-updates', archive_base, 'universe'),
            (f'{codename}-security', security_base, 'universe'),
            (codename, archive_base, 'universe'),
            (f'{codename}-updates', archive_base, 'main'),
            (codename, archive_base, 'main'),
        ]
        seen_urls = set()
        for pocket, repo_root, component in ordered:
            if not repo_root:
                continue
            index_url = f'{repo_root}/dists/{pocket}/{component}/binary-{arch}/Packages.gz'
            if index_url in seen_urls:
                continue
            seen_urls.add(index_url)
            yield repo_root, index_url
        return
    if distro == 'debian':
        for repo_root, index_url in iter_debian_package_indexes(release, arch):
            yield repo_root, index_url


def find_libc_source_package_url(libc_path):
    """Locate the glibc-source .deb that matches this libc.

    glibc-source ships the upstream tarball used for source-level debugging.
    It is an ``Architecture: all`` package (universe on Ubuntu), so the arch
    passed to the index lookup is the target ELF arch while the package
    architecture filter still accepts ``all``.
    """
    arch = normalize_deb_arch_name(get_elf_arch(libc_path))
    if arch == 'unknown':
        log.warning("无法识别 libc 架构，跳过源码包查找")
        return None
    package_version = (
        get_ubuntu_glibc_package_version(libc_path)
        or get_debian_glibc_package_version(libc_path)
    )
    distro = distro_from_package_version(package_version) if package_version else None
    if not distro:
        if infer_ubuntu_release_from_libc(libc_path):
            distro = 'ubuntu'
        elif infer_debian_release_from_libc(libc_path):
            distro = 'debian'
    if not distro:
        log.warning("无法推断 libc 发行版，跳过源码包查找")
        return None
    release = (
        infer_ubuntu_release_from_libc(libc_path)
        if distro == 'ubuntu'
        else infer_debian_release_from_libc(libc_path)
    )

    # The libc may come from a security update (2.31-0ubuntu9.9) while the
    # archive still ships glibc-source for the base version (2.31-0ubuntu9);
    # the source tree is identical for the same upstream glibc.
    wanted_versions = []
    if package_version:
        wanted_versions.append(package_version)
        # 2.31-0ubuntu9.9 -> 2.31-0ubuntu9, but leave 2.43-2ubuntu2 alone:
        # only strip a trailing purely-numeric revision segment.
        head, _, tail = package_version.rpartition('.')
        base_version = head if head and tail.isdigit() else package_version
        if base_version != package_version:
            wanted_versions.append(base_version)

    for wanted in (wanted_versions or [None]):
        package_url = _scan_source_indexes(distro, release, arch, wanted)
        if package_url:
            source_version = (parse_deb_package_filename(package_url) or {}).get('version') or ''
            source_glibc = source_version.split('-', 1)[0]
            libc_glibc = get_glibc_release_from_libc(libc_path)
            if libc_glibc and source_glibc and source_glibc != libc_glibc:
                log.warning(
                    f"源码包 GLIBC {source_glibc} 与 libc 自身 {libc_glibc} 不一致，"
                    f"为避免 GDB 显示错误源码，跳过源码下载"
                )
                return None
            return package_url
    log.warning(
        f"未在 {distro} 仓库索引中找到 glibc-source"
        f"（版本 {package_version or 'unknown'}，架构 {arch}）"
    )
    return None


def _scan_source_indexes(distro, release, arch, package_version):
    wanted = {'glibc-source'}
    seen_urls = set()
    for repo_root, index_url in iter_source_package_indexes(distro, release, arch):
        try:
            raw_data = fetch_url_cached(index_url, timeout=20)
            if not raw_data:
                continue
            index_text = decode_debian_package_index(raw_data, index_url)
        except Exception as e:
            log.debug(f"获取源码包索引失败: {index_url} ({e})")
            continue
        for entry in iter_debian_control_entries(index_text):
            if entry.get('Package') not in wanted:
                continue
            entry_arch = entry.get('Architecture')
            if entry_arch not in {arch, 'all'}:
                continue
            if package_version and entry.get('Version') != package_version:
                continue
            filename = entry.get('Filename')
            if not filename:
                continue
            metadata = package_metadata_from_control_entry(
                entry,
                repo_root,
                distro=distro,
                release=release,
            )
            package_url = metadata.get('package_url')
            if not package_url or package_url in seen_urls:
                continue
            remember_package_metadata(package_url, metadata)
            seen_urls.add(package_url)
            return package_url
    return None


def find_deb_debug_package_url(package_names, distro, release, arch, package_version=None, package_filename=None):
    if not package_names or not distro or not arch:
        return None
    wanted = set(package_names)
    distro_label = 'Ubuntu' if distro == 'ubuntu' else 'Debian'
    if distro == 'ubuntu':
        index_iter = iter_ubuntu_debug_package_indexes(release, arch)
    elif distro == 'debian':
        index_iter = iter_debian_debug_package_indexes(release, arch)
    else:
        return None
    for repo_root, index_url in index_iter:
        try:
            raw_data = fetch_url_cached(index_url, timeout=20)
            if not raw_data:
                continue
            index_text = decode_debian_package_index(raw_data, index_url)
        except Exception as e:
            log.warning(f"获取 {distro_label} debug 包索引失败: {index_url} ({e})")
            continue
        for entry in iter_debian_control_entries(index_text):
            if entry.get('Package') not in wanted:
                continue
            entry_arch = entry.get('Architecture')
            if entry_arch not in {arch, 'all'}:
                continue
            if package_version and entry.get('Version') != package_version:
                continue
            filename = entry.get('Filename')
            if not filename:
                continue
            basename = os.path.basename(filename)
            if package_filename and basename != package_filename:
                continue
            package_url = normalize_repository_package_url(
                f"{repo_root}/{filename.lstrip('/')}"
            )
            remember_package_metadata(
                package_url,
                package_metadata_from_control_entry(
                    entry,
                    repo_root,
                    distro=distro,
                    release=release,
                ),
            )
            return package_url
    return None

def find_ubuntu_package_url(package_names, ubuntu_release, arch, package_version=None, package_filename=None):
    return find_deb_package_url(
        package_names,
        'ubuntu',
        ubuntu_release,
        normalize_deb_arch_name(arch),
        package_version=package_version,
        package_filename=package_filename,
    )

def find_debian_package_url(package_names, debian_release, arch, package_version=None, package_filename=None):
    return find_deb_package_url(
        package_names,
        'debian',
        debian_release,
        normalize_deb_arch_name(arch),
        package_version=package_version,
        package_filename=package_filename,
    )

def find_matching_ubuntu_libc_package_url(libc_path):
    ubuntu_release = infer_ubuntu_release_from_libc(libc_path)
    if not ubuntu_release:
        return None

    arch = normalize_deb_arch_name(get_elf_arch(libc_path))
    if arch == 'unknown':
        log.warning("无法识别 libc 架构，无法回退到仓库索引下载 libc")
        return None

    package_version = get_ubuntu_glibc_package_version(libc_path)
    if not package_version:
        log.warning("无法识别 libc 对应的 Ubuntu 包版本，无法回退到仓库索引下载 libc")
        return None

    package_filename = f'libc6_{package_version}_{arch}.deb'
    package_url = find_ubuntu_package_url(
        ['libc6'],
        ubuntu_release,
        arch,
        package_version=package_version,
        package_filename=package_filename,
    )
    if not package_url:
        log.warning(
            f"未在 Ubuntu 仓库索引中找到精确匹配的 libc 包: "
            f"{stderr_name(package_filename)} (Ubuntu {stderr_version(ubuntu_release)})"
        )
        return None

    log.info(
        f"仓库索引命中 libc 包: {stderr_path(package_url)} "
        f"(Ubuntu {stderr_version(ubuntu_release)}, 架构 {stderr_version(arch)})"
    )
    return package_url

def find_matching_debian_libc_package_url(libc_path):
    if not get_debian_glibc_package_version(libc_path):
        return None
    debian_release = infer_debian_release_from_libc(libc_path)
    arch = normalize_deb_arch_name(get_elf_arch(libc_path))
    if arch == 'unknown':
        log.warning("无法识别 libc 架构，无法回退到 Debian 仓库索引下载 libc")
        return None

    package_version = get_debian_glibc_package_version(libc_path)
    if not package_version:
        log.warning("无法识别 libc 对应的 Debian 包版本，无法回退到 Debian 仓库索引下载 libc")
        return None

    package_filename = f'libc6_{package_version}_{arch}.deb'
    package_url = find_debian_package_url(
        ['libc6'],
        debian_release,
        arch,
        package_version=package_version,
        package_filename=package_filename,
    )
    if not package_url:
        release_text = f"Debian {debian_release}" if debian_release else "Debian 仓库"
        log.warning(
            f"未在 Debian 仓库索引中找到精确匹配的 libc 包: "
            f"{stderr_name(package_filename)} ({stderr_version(release_text)})"
        )
        return None

    log.info(
        f"仓库索引命中 libc 包: {stderr_path(package_url)} "
        f"(Debian {stderr_version(debian_release or 'auto')}, 架构 {stderr_version(arch)})"
    )
    return package_url

def parse_deb_package_filename(package_url):
    basename = os.path.basename(package_url or '')
    match = re.match(r'(?P<name>[A-Za-z0-9.+-]+)_(?P<version>.+)_(?P<arch>[A-Za-z0-9]+)\.d(?:d)?eb$', basename)
    if not match:
        return None
    return match.groupdict()

def derive_ubuntu_debug_package_urls(package_url):
    info = parse_deb_package_filename(package_url)
    if not info:
        return []
    version = info['version']
    arch = info['arch']
    base_dir = package_url.rsplit('/', 1)[0] if '/' in package_url else ''
    candidates = []
    if base_dir:
        candidates.extend([
            f'{base_dir}/libc6-dbg_{version}_{arch}.deb',
            f'{base_dir}/libc6-dbgsym_{version}_{arch}.ddeb',
            f'{base_dir}/libc6-dbgsym_{version}_{arch}.deb',
        ])
    candidates.extend([
        f'https://launchpad.net/ubuntu/+archive/primary/+files/libc6-dbg_{version}_{arch}.deb',
        f'https://launchpad.net/ubuntu/+archive/primary/+files/libc6-dbgsym_{version}_{arch}.ddeb',
        f'http://ddebs.ubuntu.com/pool/main/g/glibc/libc6-dbgsym_{version}_{arch}.ddeb',
        f'http://ddebs.ubuntu.com/pool/main/e/eglibc/libc6-dbg_{version}_{arch}.deb',
    ])
    deduped = []
    seen = set()
    for candidate in candidates:
        normalized = re.sub(r'(?<!:)//+', '/', candidate)
        if normalized in seen:
            continue
        seen.add(normalized)
        deduped.append(normalized)
    return deduped

def iter_matching_debug_package_urls(package_url, distro=None, release=None):
    info = parse_deb_package_filename(package_url)
    if not info:
        return
    version = info['version']
    arch = info['arch']
    if distro == 'ubuntu' or 'ubuntu' in version:
        for candidate_url in derive_ubuntu_debug_package_urls(package_url):
            yield candidate_url
    if distro == 'debian' or '+deb' in version:
        debian_release = release
        deb_match = re.search(r'\+deb(\d+)u\d+', version)
        if deb_match:
            debian_release = deb_match.group(1)
        debug_url = find_deb_debug_package_url(
            ['libc6-dbg', 'libc6-dbgsym'],
            'debian',
            debian_release,
            arch,
            package_version=version,
        )
        if debug_url:
            yield debug_url

def find_local_libc_database_url(libc_path):
    abs_path = os.path.abspath(libc_path)
    db_path = os.path.abspath(LIBC_DB_PATH)
    try:
        in_db = os.path.commonpath([abs_path, db_path]) == db_path
    except ValueError:
        in_db = False
    if not in_db:
        return None
    url_path = os.path.splitext(abs_path)[0] + '.url'
    if not os.path.exists(url_path):
        return None
    try:
        with open(url_path, 'r') as f:
            package_url = f.read().strip()
    except OSError:
        return None
    if not package_url:
        return None
    return normalize_repository_package_url(package_url)

def normalize_repository_package_url(package_url):
    text_value = str(package_url or '').strip()
    if not text_value:
        return None
    parsed = urlsplit(text_value)
    if parsed.scheme and parsed.netloc:
        path = re.sub(r'/+', '/', parsed.path)
        return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, parsed.fragment))
    return re.sub(r'/+', '/', text_value)

def normalize_package_metadata(metadata=None, package_url=None):
    normalized = dict(metadata or {})
    normalized_url = normalize_repository_package_url(
        package_url or normalized.get('package_url')
    )
    if normalized_url:
        normalized['package_url'] = normalized_url
    if normalized.get('package_sha256'):
        normalized['package_sha256'] = str(normalized['package_sha256']).strip().lower()
    try:
        if normalized.get('package_size') is not None:
            normalized['package_size'] = int(normalized['package_size'])
    except (TypeError, ValueError):
        normalized.pop('package_size', None)
    if normalized.get('package_filename'):
        normalized['package_filename'] = os.path.basename(
            str(normalized['package_filename']).strip()
        )
    return normalized

def remember_package_metadata(package_url, metadata=None):
    normalized = normalize_package_metadata(metadata, package_url=package_url)
    normalized_url = normalized.get('package_url')
    if not normalized_url:
        return normalized
    current = dict(PACKAGE_METADATA_CACHE.get(normalized_url) or {})
    current.update({key: value for key, value in normalized.items() if value is not None})
    PACKAGE_METADATA_CACHE[normalized_url] = current
    return current

def package_metadata_for_url(package_url, metadata=None):
    normalized_url = normalize_repository_package_url(package_url)
    cached = dict(PACKAGE_METADATA_CACHE.get(normalized_url) or {})
    if metadata:
        cached.update(normalize_package_metadata(metadata, package_url=normalized_url))
    if normalized_url:
        cached.setdefault('package_url', normalized_url)
        parsed = parse_deb_package_filename(normalized_url) or {}
        cached.setdefault('package_version', parsed.get('version'))
        cached.setdefault('package_filename', os.path.basename(normalized_url))
        cached.setdefault('package_arch', parsed.get('arch'))
    return cached

def build_repository_metadata_from_package_url(package_url, package_version=None, arch=None):
    package_url = normalize_repository_package_url(package_url)
    if not package_url:
        return {}
    parsed = parse_deb_package_filename(package_url) or {}
    package_version = package_version or parsed.get('version')
    arch = arch or parsed.get('arch')
    distro = distro_from_package_version(package_version)
    release = release_from_package_version(package_version)
    metadata = {
        'package_url': package_url,
        'package_version': package_version,
        'package_filename': os.path.basename(package_url),
        'package_arch': arch,
        'package_distro': distro,
        'package_release': release,
    }
    return metadata

def enrich_index_entry_metadata(entry):
    enriched = dict(entry or {})
    package_url = normalize_repository_package_url(enriched.get('package_url'))
    if not package_url:
        return enriched
    package_meta = build_repository_metadata_from_package_url(
        package_url,
        package_version=enriched.get('package_version'),
        arch=enriched.get('package_arch') or enriched.get('arch'),
    )
    for key, value in package_meta.items():
        if value is not None:
            enriched.setdefault(key, value)
    enriched['package_url'] = package_url
    remember_package_metadata(package_url, enriched)
    return enriched

def enrich_index_cache_metadata(index):
    if not isinstance(index, dict):
        return index
    enriched = dict(index)
    enriched['entries'] = [
        enrich_index_entry_metadata(entry)
        for entry in index.get('entries', [])
    ]
    return enriched

def iter_repository_package_urls(package_names, distro, release, arch, package_version=None, package_filename=None):
    if distro == 'ubuntu':
        yield from iter_deb_package_urls(
            package_names,
            'ubuntu',
            release,
            normalize_deb_arch_name(arch),
            package_version=package_version,
            package_filename=package_filename,
        )
        return
    if distro == 'debian':
        yield from iter_deb_package_urls(
            package_names,
            'debian',
            release,
            normalize_deb_arch_name(arch),
            package_version=package_version,
            package_filename=package_filename,
        )

def find_repository_package_url(package_names, distro, release, arch, package_version=None, package_filename=None):
    return next(
        iter_repository_package_urls(
            package_names,
            distro,
            release,
            arch,
            package_version=package_version,
            package_filename=package_filename,
        ),
        None,
    )
