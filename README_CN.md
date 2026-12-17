# libc_tool

[English](README.md) · **简体中文**

Linux PWN 环境准备与部署工具。

给一个题目 ELF，libc_tool 判断它运行时用的哪套 libc，取回这套 libc、loader 和调试符号，补全
二进制需要的共享库，然后可以 patch 这个 ELF，或者为它生成一份 Docker 部署。匹配走本地
[libc-database](https://github.com/niklasb/libc-database) 检出，离线可用。

## 目录

- [简介](#简介)
- [功能](#功能)
- [工作流](#工作流)
- [依赖](#依赖)
- [安装](#安装)
- [快速开始](#快速开始)
- [命令参考](#命令参考)
- [文档](#文档)
- [项目结构](#项目结构)
- [开发](#开发)
- [测试](#测试)
- [限制](#限制)
- [许可证](#许可证)

## 简介

PWN 题目通常给二进制，不给 libc。选错 libc，`system` 的偏移就不对。

libc_tool 把周围的活做掉：

- 从 build-id、符号地址、架构和版本信号里找出候选 libc
- 下载 libc、loader、调试符号，补齐每个 `DT_NEEDED` 依赖
- 校验 C++ 运行库的 ABI 需求（`GLIBCXX_*`、`CXXABI_*`、`GCC_*`），避免误拷宿主机过新的版本
- patch ELF 指向下载好的运行库，留下备份和清单，`restore` 会校验后再回滚
- 按模板生成 Docker 部署，必要时挂 gdbserver 现场调试

它不自带 libc 数据库。你要么指向已有的 libc-database 检出，要么让 `install.sh` 克隆一份。
它和 glibc-all-in-one 没有关系，仓库里没有任何地方用到它。

## 功能

| 方面 | 内容 |
|---|---|
| ELF 分析 | build-id、架构、`DT_NEEDED`、`.comment` 里的 GCC 版本、符号版本 |
| libc 匹配 | SHA1、build-id、符号地址，按版本 / 发行版 / 架构排序 |
| 运行库下载 | libc + loader + 调试符号，用 `eu-unstrip` 合并 |
| 依赖处理 | `DT_NEEDED` 解析，soname 到 Debian/Ubuntu 包的映射 |
| ABI 校验 | `libstdc++.so.6` 和 `libgcc_s.so.1` 的版本需求 |
| ELF patch | `rpath` 或 `replace-needed`，备份加清单，`restore` 可验证回滚 |
| Docker | 按模板生成部署目录，管理 compose 生命周期，处理端口占用 |
| 调试 | `debug.gdb` / `debug.sh`，gdbserver 只绑回环端口，可选 glibc 源码 |
| 离线库 | 在 exp 脚本里用 `LibcSearcher` / `LeakReader` |
| 原生 core | 可选 C++23 模块构建，负责 ELF 解析、ABI token 扫描、包索引过滤、索引构建 |

## 工作流

完整链路比任何单条命令都长。不同入口停在不同阶段：

```mermaid
flowchart TD
    A[目标 ELF] --> B[分析 ELF<br/>build-id、架构、.comment、<br/>DT_NEEDED、符号版本]

    B --> C{运行库从哪来}
    C -->|find| D[在索引中匹配<br/>sha1 → build-id → 符号地址 → 排序]
    D --> E[输出候选列表]

    C -->|--dir、--prefer-local| I
    C -->|download、patch、docker| F[在索引中匹配]
    F --> G[下载 libc + loader<br/>+ 调试符号]
    G --> H[解析 DT_NEEDED<br/>校验 GLIBCXX / CXXABI / GCC]
    H --> I[验证运行库目录]

    I -->|download| J[写出 libc_dir]
    I -->|patch| K[复制运行库、patchelf、<br/>写备份和清单]
    I -->|docker| L[复制 bundle、渲染模板、<br/>写 Dockerfile 和 compose]

    L -->|--gdbserver| M[debug.gdb / debug.sh<br/>回环 gdb 端口]
```

`find` 匹配完就停。`download`、`patch`、`docker` 先准备运行库目录；给了 `--dir` 或
`--prefer-local` 命中时跳过匹配和下载，`download ./libc.so` 则直接从给定的 libc 开始，无需匹配。
`patch` 随后改的是 ELF 副本，`docker` 不改 ELF，只把它打进 bundle。`--gdbserver` 只对 `docker` 生效。

`restore` 不在主链路上：它读 patch 清单再还原 ELF。`doctor`、`rebuild-index`、`clear-cache`、
`core-info` 只检查或维护本地状态。

## 依赖

- Linux，Python 3.9 或更高
- `pwntools`，随包安装
- `readelf`、`objdump`、`strings`，来自 binutils
- `patchelf`，`patch` 需要
- `eu-unstrip`，来自 elfutils，用于合并调试符号
- `ar` 或 `unix_ar` 模块，用于解 `.deb`
- 可选：`docker compose` 用于部署，`zstandard` 用于 `data.tar.zst`，
  [mcpp](https://github.com/mcpp-community/mcpp) 用于构建原生 core

## 安装

```bash
pip install .
libc-tool --help
```

`.deb` 如果是 zstd 压缩，需要额外依赖：

```bash
pip install .[zstd]
```

需要连系统工具和 libc 数据库一起装好，用安装脚本：

```bash
bash install.sh
```

它按发行版装包，在 `~/.local/share/libc-tool/venv` 建虚拟环境，把入口软链到 `~/.local/bin`，
再经 `https://gh-proxy.com/` 克隆 libc-database 并执行 `./get ubuntu`。包管理器和 pip 的输出写进
`~/.cache/libctool/install/*.log`，终端每步只显示一行进度。这次同步的详细输出写到
`~/.cache/libctool/dbsync.log`，终端只显示进度条。

常用开关：`--with-core` 构建原生 core，`--without-db` 跳过 libc-database，
`--db-categories "ubuntu kali"` 改同步范围，`--no-db-proxy` 直连 GitHub。

不安装、直接在检出里跑：

```bash
python3 -m libctool <command>
./bin/libc_tool <command>
```

## 快速开始

```sh
libc-tool capabilities --json
libc-tool find ./chall
libc-tool find ./chall --json
libc-tool patch ./chall --candidate-index 0
libc-tool restore ./chall
```

`--json` 和 `--agent` 在 stdout 输出单个机器 JSON envelope 且禁止交互；普通终端仍可交互选择。`-y` 只自动选择推荐候选并确认后续提示，不会授权批量删除 Docker 资源；批量销毁必须显式使用 `docker --destroy --all -y`。

用本地数据库匹配一个二进制：

```bash
libc-tool find ./pwn
```

输出按匹配度排序，标出推荐项，并给出目标 glibc 和推断的发行版：

```
[*] 目标 GLIBC: 2.43, 目标发行版: Ubuntu 26.04 (inferred from GCC 16.2.1), 目标架构: amd64
[+] 找到 6 个候选 libc（按匹配度排序），当前显示 1 个:
[*] [0] libc6_2.43-2ubuntu2_amd64.so
[*]     匹配度: 312, 原因: potential_match, exact_glibc_2.43, symbols_9, ubuntu_preferred, grouped_variants_2
[*]     子版本: 2 个，可使用 --all-variants 查看全部
[*]     >>> 推荐 <<<
```

接着下载运行库并 patch，各一条命令：

```bash
libc-tool download -y ./pwn     # 写出 ./libc_dir
libc-tool patch -y ./pwn        # 写出 ./pwn.bak 和 patch 清单
```

`-y` 直接采用推荐候选，不再询问。不加 `-y` 时，交互终端会启用 TUI 选择器。

生成 Docker 部署：

```bash
libc-tool docker -y ./pwn
```

它在二进制旁边写出 `.libc_tool_docker_pwn/`，并映射到宿主机 `10001` 端口启动。只写文件：

```bash
libc-tool docker -y --generate-only ./pwn
```

加 `--gdbserver` 会额外映射一个回环 gdb 端口，先连上服务端口，再执行生成的 `debug.sh`。

## 命令参考

| 命令 | 用途 |
|---|---|
| `find` | 给 ELF 的候选 libc 排序 |
| `download` | 下载 libc、loader、调试符号和缺失依赖 |
| `patch` | 让 ELF 指向运行库目录，改写 interpreter / RPATH |
| `docker` | 生成或启动 Docker 部署；`--down` / `--destroy` 管理它 |
| `restore` | 从备份还原被 patch 的 ELF |
| `doctor` | 检查本地工具、数据库和网络 |
| `rebuild-index` | 重建 libc 索引缓存 |
| `clear-cache` | 清理工具自己的缓存 |
| `core-info` | 显示原生 core 是否启用 |

固定别名：`f`、`dl`/`dlo`、`pt`/`p`、`dk`、`rs`/`r`、`dr`/`do`、`reb`、`cc`、`ci`。
唯一命令前缀也能用，例如 `libc-tool pat ./pwn` 或 `libc-tool cle`。
前缀有歧义时会列出匹配项并退出 1。

每个参数、默认值和副作用的完整说明见 [docs/cli-reference.md](docs/cli-reference.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/installation.md](docs/installation.md) | 安装方式、系统依赖、数据库配置、环境变量、镜像源 |
| [docs/libc-detection.md](docs/libc-detection.md) | ELF 信号、索引缓存、匹配顺序、候选排序 |
| [docs/runtime-dependencies.md](docs/runtime-dependencies.md) | 下载链路、`DT_NEEDED`、soname 映射、ABI 校验、包完整性 |
| [docs/patching.md](docs/patching.md) | `rpath` 与 `replace-needed` 的差异、patch 产物、restore 校验 |
| [docs/docker-deployment.md](docs/docker-deployment.md) | 模板、bundle 布局、端口、容器生命周期 |
| [docs/remote-debugging.md](docs/remote-debugging.md) | gdbserver、`debug.gdb`、`debug.sh`、源码级调试 |
| [docs/library-usage.md](docs/library-usage.md) | 在 exp 脚本里使用 `LibcSearcher` 和 `LeakReader` |
| [docs/cli-reference.md](docs/cli-reference.md) | 每条命令的参数、默认值和副作用 |
| [docs/architecture.md](docs/architecture.md) | Python 包结构、原生 core、缓存位置 |

这些页面的中英对照索引在 [docs/README.md](docs/README.md)。

## 项目结构

```
bin/libc_tool           检出里直接运行的入口
install.sh              一键安装脚本
pyproject.toml          打包配置（console script: libc-tool）
cpp/                    原生 core，C++23 模块，mcpp 构建
    mcpp.toml
    src/{cli,elf,index,packages,abi,digest,json}.cppm
libctool/
    cli.py              命令解析、别名、前缀补全
    commands/           每个子命令一个模块
    core/               ELF、匹配、下载、patch、缓存、路径
    ui/                 选择器和终端输出
    docker/             模板、渲染、bundle、端口、生命周期
    templates/          wheel 内的纯文本模板副本
deploy_pwn_template/    完整模板，含预编译 x86-64 二进制
tools/sync_templates.py 把 deploy_pwn_template 同步进 libctool/templates
tests/                  单元测试、docker 冒烟测试、容器矩阵
```

## 开发

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
bash tests/docker_smoke/run_smoke.sh
```

改动 `cpp/` 时构建原生 core：

```bash
curl -fsSL https://raw.githubusercontent.com/openxlings/xlings/main/tools/other/quick_install.sh | bash
xlings install mcpp -y
cd cpp && mcpp build --release
```

`mcpp build` 默认是 dev profile，索引构建大约慢 60 倍；做测量或实际使用都要带 `--release`。
没有 core 时 Python 实现照常工作。

改过 `deploy_pwn_template/` 后同步 wheel 里的副本：

```bash
python3 tools/sync_templates.py            # 复制
python3 tools/sync_templates.py --check    # CI 用这个
```

新增子命令：建 `libctool/commands/cmd_<name>.py`，定义 `run_<name>_command(args, parser)`，
再到 `libctool/cli.py:build_cli_parser` 注册。

## 测试

| 套件 | 命令 | 范围 |
|---|---|---|
| 单元测试 | `python3 -m unittest discover -s tests -p 'test_*.py'` | 解析、缓存、匹配、patch 清单、dbsync、模板 |
| Docker 冒烟 | `bash tests/docker_smoke/run_smoke.sh` | 现场编译最小 ELF、提取宿主 libc、验证 `--generate-only` 和 `--gdbserver` 产物 |
| 容器矩阵 | `bash tests/container/run_matrix.sh` | 在真实发行版里跑安装脚本并验证结果 |

容器矩阵覆盖 `ubuntu:26.04`、`ubuntu:24.04`、`debian:latest`、`fedora:latest`、
`archlinux:latest`、`kalilinux/kali-rolling`。每个镜像都检查 `--help`、离线 `doctor`、
core 状态、用镜像自带 libc 建迷你数据库后跑 `find`，以及 `docker --generate-only`。

```bash
bash tests/container/run_matrix.sh --with-core   # 顺带构建原生 core
bash tests/container/run_matrix.sh --with-db     # 顺带同步 libc-database
bash tests/container/run_matrix.sh --keep        # 保留容器以便排查
```

## 限制

- 匹配需要本地 libc-database 检出，包里不带数据库。
- 下载只面向 Debian / Ubuntu 仓库。
- 部署模板里的预编译二进制（xinetd、ynetd、patchelf）只有 x86-64，且留在仓库不进 wheel。
- Docker 相关功能需要 `docker compose`；gdbserver 调试需要宿主机有 gdb。
- 源码级调试只覆盖 glibc，且需要能取到版本匹配的源码包。
- 原生 core 是可选的。没有它一切照常，只是索引构建和 ELF 解析走 Python。

## 许可证

Apache-2.0，见 `pyproject.toml`。仓库目前没有 `LICENSE` 文件。
