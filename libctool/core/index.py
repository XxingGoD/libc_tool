"""libctool: core / index."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from functools import partial

from ..compat import log
from .distro import (
    get_debian_glibc_package_version,
    get_ubuntu_glibc_package_version,
)
from .elf import (
    inspect_elf_metadata,
    normalize_deb_arch_name,
    parse_filename_id,
    sha1_of_file,
)
from .output import (
    stderr_path,
    stdout_heading,
    stdout_number,
    stdout_ok,
    stdout_path,
)
from .paths import (
    CACHE_SCHEMA_VERSION,
    INDEX_BUILD_MAX_WORKERS,
    LIBC_DB_PATH,
    LIBC_INDEX_CACHE,
)
from .proc import (
    find_rust_core_binary,
    run_native_core,
    run_rust_core,
)
from .report import diagnose, effect, set_data
from .repo import (
    build_repository_metadata_from_package_url,
    enrich_index_cache_metadata,
    enrich_index_entry_metadata,
    find_local_libc_database_url,
    remember_package_metadata,
)
from .tables import COMMON_LIBC_SYMBOLS
from .version import version_tuple


def load_index_cache():
    if os.path.exists(LIBC_INDEX_CACHE):
        try:
            with open(LIBC_INDEX_CACHE, 'r') as f:
                return enrich_index_cache_metadata(json.load(f))
        except Exception as e:
            log.warning(f"读取索引缓存失败: {e}")
    return None

def cache_source_mtime(db_path=None):
    db_path = db_path or LIBC_DB_PATH
    return max(
        (
            os.path.getmtime(os.path.join(db_path, name))
            for name in os.listdir(db_path)
            if name.endswith(('.so', '.symbols', '.info', '.url'))
        ),
        default=0
    )

def index_cache_is_compatible(index):
    if not isinstance(index, dict):
        return False
    required_keys = {
        'schema_version',
        'by_id',
        'by_arch',
        'by_build_id',
        'by_build_id_prefix',
        'by_sha1',
        'by_version',
        'by_version_arch',
        'by_symbol_suffix',
        'versions_sorted',
        'entries',
    }
    if index.get('schema_version') != CACHE_SCHEMA_VERSION or not required_keys.issubset(index):
        return False
    entries = index.get('entries')
    if not isinstance(entries, list):
        return False
    return all(isinstance(entry, dict) and 'package_url' in entry for entry in entries)

def index_cache_is_fresh(cache_path=None, db_path=None):
    cache_path = cache_path or LIBC_INDEX_CACHE
    db_path = db_path or LIBC_DB_PATH
    if not os.path.exists(cache_path):
        return False
    return cache_source_mtime(db_path) <= os.path.getmtime(cache_path)

def load_symbol_suffixes(symbols_path):
    symbol_suffixes = {}
    if not os.path.exists(symbols_path):
        return symbol_suffixes

    remaining = set(COMMON_LIBC_SYMBOLS)
    try:
        with open(symbols_path, 'r') as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) != 2:
                    continue
                symbol_name, symbol_addr = parts
                if symbol_name not in remaining:
                    continue
                symbol_suffixes[symbol_name] = symbol_addr.lower()[-3:]
                remaining.remove(symbol_name)
                if not remaining:
                    break
    except Exception:
        pass

    return symbol_suffixes

def build_index_entry(so_file, db_path):
    so_path = os.path.join(db_path, so_file)
    entry_id = so_file.replace('.so', '')
    build_id, arch = inspect_elf_metadata(so_path)
    sha1 = sha1_of_file(so_path)
    file_ver, file_arch = parse_filename_id(so_file)
    if arch == 'unknown' and file_arch:
        arch = file_arch

    info = ""
    info_path = os.path.join(db_path, entry_id + '.info')
    if os.path.exists(info_path):
        with open(info_path, 'r') as f:
            info = f.read().strip()

    package_url = find_local_libc_database_url(so_path)
    repository_meta = build_repository_metadata_from_package_url(
        package_url,
        package_version=(
            get_ubuntu_glibc_package_version(so_path)
            or get_debian_glibc_package_version(so_path)
        ),
        arch=normalize_deb_arch_name(arch),
    )
    symbol_suffixes = load_symbol_suffixes(
        os.path.join(db_path, entry_id + '.symbols')
    )

    return {
        "id": entry_id,
        "path": so_path,
        "build_id": build_id,
        "sha1": sha1,
        "arch": arch,
        "version": file_ver,
        "info": info,
        "package_url": repository_meta.get('package_url'),
        "package_version": repository_meta.get('package_version'),
        "package_filename": repository_meta.get('package_filename'),
        "package_arch": repository_meta.get('package_arch'),
        "package_distro": repository_meta.get('package_distro'),
        "package_release": repository_meta.get('package_release'),
        "symbol_suffixes": symbol_suffixes,
    }

def index_build_worker_count(total):
    cpu_count = os.cpu_count() or 4
    return max(1, min(total, INDEX_BUILD_MAX_WORKERS, cpu_count))

def _write_index_cache(cache_path, index):
    temp_path = None
    try:
        import tempfile
        cache_dir = os.path.dirname(os.path.abspath(cache_path)) or '.'
        os.makedirs(cache_dir, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(prefix=os.path.basename(cache_path) + '.', suffix='.tmp', dir=cache_dir)
        with os.fdopen(fd, 'w') as handle:
            json.dump(index, handle)
        os.replace(temp_path, cache_path)
        temp_path = None
    except OSError as exc:
        log.warning(f"索引缓存写入失败，将使用内存索引继续: {exc}")
        diagnose('INDEX_CACHE_WRITE_FAILED', f"索引缓存写入失败: {exc}", severity='warning')
        return False
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
    return True


def build_index_cache_with_rust(db_path=None, cache_path=None, emit=None):
    db_path = db_path or LIBC_DB_PATH
    cache_path = cache_path or LIBC_INDEX_CACHE
    if emit is None:
        emit = print
    core_path = find_rust_core_binary()
    if not core_path:
        return None
    total = sum(1 for name in os.listdir(db_path) if name.endswith('.so'))
    emit(
        f"{stdout_heading('Native core scanning')} {stdout_number(total)} libc files..."
    )
    core_output = run_rust_core(
        [
            'build-index',
            db_path,
            str(CACHE_SCHEMA_VERSION),
            ','.join(COMMON_LIBC_SYMBOLS),
        ],
        '',
        timeout=120,
    )
    if core_output is None:
        return None
    try:
        index = json.loads(core_output)
    except json.JSONDecodeError as e:
        log.warning(f"原生 core 索引 JSON 解析失败: {e}")
        return None
    index = enrich_index_cache_metadata(index)
    if not index_cache_is_compatible(index):
        log.warning("原生 core 生成的索引不兼容，回退 Python 索引构建")
        return None

    emit("")
    emit(stdout_ok("Rust index built:"))
    emit(f"  Entries: {stdout_number(len(index['entries']))}")
    emit(f"  Build IDs: {stdout_number(len(index['by_build_id']))}")
    emit(f"  SHA1 hashes: {stdout_number(len(index['by_sha1']))}")
    emit(f"  Versions: {stdout_number(len(index['by_version']))}")
    emit(f"  Symbol indices: {stdout_number(sum(len(v) for v in index['by_symbol_suffix'].values()))}")

    if _write_index_cache(cache_path, index):
        emit("")
        emit(f"{stdout_ok('Cache saved to:')} {stdout_path(cache_path)}")
        set_data(entriesCount=len(index.get('entries', [])), cachePath=cache_path, persisted=True)
        effect('index_cache_written', cache_path)
    else:
        set_data(entriesCount=len(index.get('entries', [])), cachePath=cache_path, persisted=False)
    return index

def build_index_cache(db_path=None, cache_path=None, emit=None):
    db_path = db_path or LIBC_DB_PATH
    cache_path = cache_path or LIBC_INDEX_CACHE
    if emit is None:
        emit = print

    rust_index = build_index_cache_with_rust(db_path, cache_path, emit=emit)
    if rust_index is not None:
        return rust_index

    index = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "by_id": {},
        "by_arch": {},
        "by_build_id": {},
        "by_build_id_prefix": {},
        "by_sha1": {},
        "by_version": {},
        "by_version_arch": {},
        "by_symbol_suffix": {symbol: {} for symbol in COMMON_LIBC_SYMBOLS},
        "versions_sorted": [],
        "entries": []
    }

    so_files = sorted(name for name in os.listdir(db_path) if name.endswith('.so'))
    total = len(so_files)
    worker_count = index_build_worker_count(total)
    emit(
        f"{stdout_heading('Scanning')} {stdout_number(total)} libc files with "
        f"{stdout_number(worker_count)} workers..."
    )

    entry_builder = partial(build_index_entry, db_path=db_path)
    if worker_count == 1:
        entry_iter = map(entry_builder, so_files)
    else:
        executor = ThreadPoolExecutor(max_workers=worker_count)
        entry_iter = executor.map(entry_builder, so_files)

    try:
        for i, entry in enumerate(entry_iter):
            entry_id = entry["id"]

            if (i + 1) % 50 == 0 or i == 0:
                emit(
                    f"  [{stdout_number(i + 1)}/{stdout_number(total)}] "
                    f"{stdout_path(os.path.basename(entry['path']))}"
                )

            build_id = entry.get("build_id")
            sha1 = entry["sha1"]
            arch = entry.get("arch", "unknown")
            file_ver = entry.get("version")

            if build_id:
                index["by_build_id"].setdefault(build_id, []).append(entry_id)
                index["by_build_id_prefix"].setdefault(build_id[:16], []).append(entry_id)
            index["by_sha1"].setdefault(sha1, []).append(entry_id)
            index["by_arch"].setdefault(arch, []).append(entry_id)

            if file_ver:
                index["by_version"].setdefault(file_ver, []).append(entry_id)
                version_arch_bucket = index["by_version_arch"].setdefault(file_ver, {})
                version_arch_bucket.setdefault(arch, []).append(entry_id)

            index["entries"].append(entry)
            index["by_id"][entry_id] = len(index["entries"]) - 1

            for symbol_name, suffix in entry.get("symbol_suffixes", {}).items():
                index["by_symbol_suffix"][symbol_name].setdefault(suffix, []).append(entry_id)
    finally:
        if worker_count != 1:
            executor.shutdown(wait=True)

    index["versions_sorted"] = sorted(index["by_version"], key=version_tuple)

    emit("")
    emit(stdout_ok("Index built:"))
    emit(f"  Entries: {stdout_number(len(index['entries']))}")
    emit(f"  Build IDs: {stdout_number(len(index['by_build_id']))}")
    emit(f"  SHA1 hashes: {stdout_number(len(index['by_sha1']))}")
    emit(f"  Versions: {stdout_number(len(index['by_version']))}")
    emit(f"  Symbol indices: {stdout_number(sum(len(v) for v in index['by_symbol_suffix'].values()))}")

    if _write_index_cache(cache_path, index):
        emit("")
        emit(f"{stdout_ok('Cache saved to:')} {stdout_path(cache_path)}")
        set_data(entriesCount=len(index.get('entries', [])), cachePath=cache_path, persisted=True)
        effect('index_cache_written', cache_path)
    else:
        set_data(entriesCount=len(index.get('entries', [])), cachePath=cache_path, persisted=False)
    return index

def rebuild_index_cache(force=False, quiet=False):
    if not os.path.exists(LIBC_DB_PATH):
        if quiet:
            return None
        log.failure(f"数据库路径不存在: {stderr_path(LIBC_DB_PATH)}")
        return None

    current = load_index_cache()
    if not force and index_cache_is_compatible(current) and index_cache_is_fresh():
        if quiet:
            return current
        print(stdout_ok("Cache is up to date, skipping rebuild."))
        return current

    emit = (lambda *_args, **_kwargs: None) if quiet else print
    return build_index_cache(LIBC_DB_PATH, LIBC_INDEX_CACHE, emit=emit)

def ensure_index_cache():
    index = load_index_cache()
    if index_cache_is_compatible(index) and index_cache_is_fresh():
        return index

    if index is None:
        log.info("索引缓存不存在，正在自动构建...")
    elif not index_cache_is_compatible(index):
        log.info("索引缓存版本过旧，正在重建...")
    else:
        log.info("索引缓存已过期，正在重建...")

    index = rebuild_index_cache(force=True, quiet=True)
    if not index_cache_is_compatible(index):
        diagnose("INDEX_UNAVAILABLE", "索引缓存不可用", severity="error")
        log.failure("索引缓存构建失败")
        return None

    log.success("索引缓存构建完成")
    return index

def get_entry_by_id(index, entry_id):
    entry_pos = index.get('by_id', {}).get(entry_id)
    if isinstance(entry_pos, int) and 0 <= entry_pos < len(index.get('entries', [])):
        return index['entries'][entry_pos]

    for entry in index.get('entries', []):
        if entry.get('id') == entry_id:
            return entry
    return None

def attach_entry_metadata_to_match(match, entry):
    enriched = dict(match)
    if not entry:
        return enriched
    entry = enrich_index_entry_metadata(entry)
    for key in (
        'id',
        'package_url',
        'package_version',
        'package_filename',
        'package_arch',
        'package_distro',
        'package_release',
    ):
        if entry.get(key) is not None:
            enriched[key] = entry.get(key)
    if enriched.get('package_url'):
        remember_package_metadata(enriched['package_url'], enriched)
    return enriched
