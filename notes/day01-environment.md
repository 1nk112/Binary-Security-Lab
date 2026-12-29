# Day 01：项目初始化与 Linux 环境检查

> 对应 ChatGPT 分享会话《二进制漏洞项目建议》中的“Day 01”部分（分享链接：<https://chatgpt.com/share/6b32603b-07a8-83ea-9a03-21336e6e9d4b>，标题“二进制漏洞项目建议”）。本笔记把原始要求、本仓库的落地方式和当前环境的真实状态放在一起，方便之后对照复盘。

## 1. 原始计划中的 Day 01 是什么

ChatGPT 先把项目正式立项为 **ELF Binary Vulnerability Analysis & Verification Lab**，定位为“综合型项目 / 科研型研究 / 每周 10–15 小时 / 8 周”，然后进入 Day 01（第一阶段：环境与项目初始化）。

> 今天我们先完成三个任务：
>
> 1. 建立项目目录。
> 2. 检查 Linux 开发环境。
> 3. 确认后续研究需要的工具。
>
> 今天不急着写漏洞利用代码。

原始计划里还有 Step 3“建立第一份研究记录”，是对任务 3 的落地：创建 `README.md` 与 `notes/research-log.md`。整体对应关系是：

| 原始任务 | 原始 Step | 具体动作 |
|---|---|---|
| 1. 建立项目目录 | Step 1 | 在 Linux 中创建 `~/Binary-Security-Lab` 及 `src/`、`experiments/`、`tools/`、`reports/`、`notes/` |
| 2. 检查 Linux 开发环境 | Step 2 | 执行 `uname -a`、`uname -m`、`gcc --version`、`python3 --version`、`gdb --version`、`readelf --version` |
| 3. 确认后续研究需要的工具 | Step 2 + Step 3 | 确认 GCC / Python / GDB / readelf 的职责；写入 `README.md` 与 `notes/research-log.md` |

原始计划的“Day 01 完成进度”验收清单共 6 项：

1. 成功创建 `Binary-Security-Lab` 目录
2. 创建五个子目录
3. 完成 `README.md`
4. 检查 `uname -m`
5. 检查 GCC 和 Python
6. 检查 GDB 和 readelf

原计划还要求提交三类材料：目录创建完成后的终端截图、`uname -m` 的输出、GCC / Python / GDB / readelf 的版本信息。本仓库用**可复现的文本证据**（`reports/evidence/`）替代手抄和截图，理由与采集方式见 [`screenshots/README.md`](../screenshots/README.md)。

## 2. 目录语义：原计划五个目录与本仓库的扩展

原计划的五个目录各有明确职责，本仓库全部保留并做了工程化扩展：

| 目录 | 原计划用途 | 本仓库中的具体内容 |
|---|---|---|
| `src/` | 存放 C 源代码 | `stack_overflow/`、`format_string/`、`memory_layout/` 的漏洞与修复版本 |
| `experiments/` | 存放漏洞实验 | Exploit、`check_fixed.py`、GDB 脚本、输入夹具和实验 README |
| `tools/` | 存放自己开发的工具 | `elfscope/` 纯标准库 Python 包、`run_elfscope.py`、`tools/README.md` |
| `reports/` | 存放研究报告 | 研究/分析/缓解措施报告；`reports/evidence/` 放真实证据 |
| `notes/` | 存放学习笔记 | 本目录：Day 01、8 周笔记、研究日志、阅读清单 |
| `docs/` | （本仓库扩展） | 工程契约 [`docs/architecture.md`](../docs/architecture.md) 与图表 |
| `scripts/` | （本仓库扩展） | `env_check.sh`、`setup_linux.sh`、`verify_linux.sh` |
| `tests/` | （本仓库扩展） | ELFScope 的 `unittest` 测试与运行时构造的合成 ELF 夹具 |
| `screenshots/` | （本仓库扩展） | 可选的真实终端截图；不伪造 |
| `.github/workflows/` | （本仓库扩展） | Windows 工具测试 + Ubuntu 完整验证的 CI |
| `build/` | （构建产物，不入库） | `make all` 生成的五个 Linux 可执行文件；已在 `.gitignore` 中忽略 |
| `.venv/` | （本地环境，不入库） | pwntools 虚拟环境；已在 `.gitignore` 中忽略 |

几个容易混淆的点：

- **`src/` 与 `experiments/` 分开**：`src/` 只放“被研究/被攻击的 C 程序”；`experiments/` 放攻击脚本、修复验证脚本、GDB 脚本。这样“研究对象”和“研究手段”不会混在一起。
- **`reports/` 与 `notes/` 分开**：`reports/` 是面向读者的正式报告；`notes/` 是学习过程、推导和复盘，允许保留“预期”“待验证”“踩坑记录”。
- **`build/` 由 Makefile 生成**：所有目标都放在 `build/` 下，例如 `build/stack_overflow/vulnerable`；不要在 `src/` 里直接生成可执行文件。
- **原计划把仓库放在 `~/Binary-Security-Lab`**：本次实际交付在 Windows 工作区的 `D:\develop\dsh\PROGRAM\Binary-Security-Lab`，在 WSL 中对应 `/mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab`。这是为了配合当前交付环境；仓库内容与目录语义保持与原计划一致。

## 3. 实际环境与当前状态（重要）

截至本笔记更新时（2026-12-29，Linux 验证完成后）：

| 项目 | 实际情况 |
|---|---|
| 宿主系统 | Windows 11 |
| 项目位置 | `D:\develop\dsh\PROGRAM\Binary-Security-Lab`（WSL 中为 `/mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab`） |
| Windows Python | Python 3.14.6（仅用于 ELFScope 这类纯 Python 工具与测试） |
| Linux 环境（实测） | WSL2，Ubuntu 24.04.5 LTS，x86_64；内核 `6.18.58.1-microsoft-standard-WSL2`；glibc 2.39；GCC 13.3.0；GDB 15.1；Python 3.12.3；pwntools 4.15.1；ASLR=2 |
| WSL 故障与恢复 | 2026-12-28 曾出现 VM 卡死（`wsl --shutdown`、`wsl -l -v` 超时）；**2026-12-29 已恢复**，随后完成 Linux 环境检查与全量验证 |
| 用户选择与最终状态 | 先交付 Windows 可运行部分 + 手工验证步骤；WSL 恢复后已补做 Linux 验证，结果 PASS |
| Windows 工具验证 | 纯 Python ELFScope 的单元测试与 CLI 在 Windows 上有实际执行；证据文件记录了 35 个 unittest 以及真实样本的 `inventory`/`security` CLI 运行（含 ELF32 大端 SPARC 等真实文件）；**Windows 单元测试结果以 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt) 为准** |
| Windows 辅助干跑（非 Linux） | 用 TDM-GCC 编译 MinGW PE 测试目标，在 Windows GDB 8.3.1 上干跑三个 GDB 脚本：`inspect_overflow` 输出 sentinel、exit 0（saved-RIP 槽 = `0x4242...`，`$rip` 停在 `retq`）；`inspect_frame` 输出 sentinel、exit 0（`0x40` / `0x48`）；`inspect_vprintf` 能断在 `show_banner`/`vprintf`，但在 `ap[0].gp_offset` 处因 Windows x64 `va_list` 布局不同报错退出、无 sentinel（预期 ABI 差异）；`quit 1` 的退出码 1 由单独的 GDB 冒烟脚本验证（未单独触发两个栈脚本的 FAIL sentinel 分支）。这些只是脚本/PE 目标的干跑，**不是 Linux 目标/ABI 验证**；详见 [`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt) |
| Windows C 语法检查（非 Linux 构建） | 5 个 C 源文件用 TDM-GCC 9.2.0 `-fsyntax-only` 与 `-Wall -Wextra` 检查；仅源码语法/警告层面，不生成目标文件，不验证 Linux 链接选项或运行行为；详见 [`reports/evidence/windows-c-syntax-check.txt`](../reports/evidence/windows-c-syntax-check.txt) |
| Linux 动态验证 | **已实际执行（2026-12-29）**：`bash scripts/verify_linux.sh` 输出 `RESULT: PASS (26 checks passed, 0 failed)`；Linux 上 35 个 ELFScope unittest、保护矩阵、栈/格式 Exploit、修复版负向检查与三个 GDB sentinel 均完成。总览见 [`reports/evidence/linux/summary.txt`](../reports/evidence/linux/summary.txt)，逐步日志为 `00-environment.log` … `15-gdb-format.log` |
| 截图 | 仍无真实 PNG；Linux 文本证据已齐全，不以合成截图替代，详见 [`screenshots/README.md`](../screenshots/README.md) |

### 3.1 故障现象与已确认的信息（历史记录，2026-12-29 已恢复）

以下信息来自 2026-12-28 的排查记录，保留用于之后判断故障是否复现：

- `wsl --status` 最初能返回发行版信息；启动 Ubuntu-24.04 之后，`wsl -l -v`、`wsl --shutdown`、`wsl --terminate` 均超时。
- 进程列表里能看到 `vmmemWSL`，但 CPU 与内存几乎不活动，像是 VM 启动/关闭流程卡住，而不是 WSL 内某个程序跑满资源。
- 当前用户是普通用户，无法 `Stop-Process` 或重启 `WSLService`。
- 主机物理内存约 15.2 GB，故障当时可用内存约 2.4 GB；`C:\Users\Yzm\.wslconfig` 配置了 `memory=8GB`、`processors=16`。资源紧张**可能是**诱因之一（尚未证实），所以恢复步骤里包含“临时降低 WSL 内存/处理器”的可选项。
- 故障属于本机 WSL 运行环境问题，不是仓库代码问题。**2026-12-29 WSL 已恢复，Linux 环境检查和 26 项验证均已完成**；恢复所用的具体操作由项目组执行，本笔记不虚构其细节。

### 3.2 手动恢复步骤（保留为排障参考，需要管理员权限）

完整版见 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md) 第 1 节。最短路径如下（本次 WSL 恢复后已完成 Linux 验证；以下步骤保留给环境再次故障时使用，本次恢复的具体操作未逐步记录）：

```powershell
# 以管理员身份打开 PowerShell
wsl --shutdown
wsl --status
wsl -l -v
```

如果仍然挂起，重启电脑后再执行 `wsl -l -v`。若重启后仍卡住，可先备份 `%USERPROFILE%\.wslconfig`，临时把它改成较轻的配置（例如 `memory=4GB`、`processors=4`），再执行 `wsl --shutdown` 并重新进入 WSL；验证完成后再按需恢复 8GB / 16 核。

恢复后进入项目目录：

```powershell
wsl -d Ubuntu-24.04
```

```bash
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab
uname -m          # 预期：x86_64
```

如果 WSL 再次不可用，也可以把仓库推到 GitHub，让 `.github/workflows/ci.yml` 的 `linux-lab` job 在 Ubuntu runner 上跑同样的验证；或在一台 Ubuntu 24.04 机器上克隆后执行第 4 节的命令。**GitHub Actions 已于 2026-12-29 实际运行并通过**：公开仓库 `1nk112/Binary-Security-Lab` 的 run `52470602066`，两个 job 均 success，Linux artifact 内 `summary.txt` 记录 26/0；本机 WSL 验证则同样于 2026-12-29 完成（`reports/evidence/linux/summary.txt`）。

### 3.3 如果 `wsl` 命令本身找不到

本机最初还出现过 `wsl` 命令在非管理员 PowerShell 中不可用的情况。再次排障时先确认：

```powershell
wsl -l -v
```

能看到 `Ubuntu-24.04`、`Version 2` 再继续。若命令仍不存在，需要在“启用或关闭 Windows 功能”中确认“适用于 Linux 的 Windows 子系统”和“虚拟机平台”已启用，并按系统提示重启。本机 2026-12-29 已能在 WSL 中运行验证。

## 4. 环境检查脚本怎么用

### 4.1 `scripts/env_check.sh`

```bash
# 默认输出到 reports/evidence/day01-environment.txt
bash scripts/env_check.sh

# 也可以指定其它输出文件
bash scripts/env_check.sh /tmp/day01-environment.txt
```

要点：

- 脚本会自己定位仓库根目录，因此在任何当前目录执行都可以；内部会 `cd` 到根目录。
- 它**只检查、不安装**任何东西。
- 默认把完整输出同时写到终端和 `reports/evidence/day01-environment.txt`。
- 检查项：
  - 系统信息：`uname`、`/etc/os-release`、glibc 版本、`/proc/sys/kernel/randomize_va_space`（ASLR 设置）、CPU 型号；
  - **必需工具**：`gcc`、`gdb`、`make`、`python3`、`readelf`、`objdump`、`nm`；
  - **可选工具**：`file`、`patchelf`、`checksec`（未安装只提示 optional，不算失败）；
  - 版本信息：gcc、gdb、make、python3、readelf；
  - pwntools：优先使用仓库根目录的 `.venv/bin/python`，否则用 `python3`；不可导入时给出虚拟环境与 `requirements.txt` 的安装提示；
  - 项目目录与顶层文件列表。
- 结尾的 Verdict：必需工具齐全返回 0；缺失必需工具时返回非 0。脚本使用 `tee` 写文件，所以退出码来自脚本本身（`pipefail`）。
- **当前状态（2026-12-29）**：该脚本已在 WSL 中实际运行，完整输出保存在 [`reports/evidence/day01-environment.txt`](../reports/evidence/day01-environment.txt)（同一次运行也存入 `reports/evidence/linux/00-environment.log`）。Verdict 为 `PASS: all required base tools are present.`；实际记录：Ubuntu 24.04.5 LTS、x86_64、内核 `6.18.58.1-microsoft-standard-WSL2`、glibc 2.39、GCC 13.3.0、GDB 15.1、Python 3.12.3、pwntools 4.15.1、ASLR=2。
- **收尾时发现并修复的版本检查 bug**：原先检查 pwntools 版本时误用 `pwn.__version__`，导致 `env_check.sh` 误报 `pwntools: NOT IMPORTABLE`、`setup_linux.sh` 最终检查失败；正确写法是 `import pwnlib; pwnlib.__version__`。修复后 `env_check.sh` 正确输出 `pwntools: 4.15.1`；`scripts/env_check.sh`、`scripts/setup_linux.sh` 与 `MANUAL_VERIFICATION.md` 已同步修正。

### 4.2 `scripts/setup_linux.sh`（缺工具时再用）

```bash
bash scripts/setup_linux.sh --apt      # 检查并用 sudo apt-get 安装缺失系统包（build-essential gdb python3-venv python3-pip）
bash scripts/setup_linux.sh            # 检查工具；创建 .venv 并安装 requirements.txt（pwntools）
bash scripts/setup_linux.sh --no-venv  # 只检查，不创建虚拟环境
```

- 这不是 Day 01 原始计划的必需项，只是 Ubuntu/Debian/WSL2 上的便利脚本。
- 没有 `--apt` 而系统工具缺失时，脚本会打印安装命令并退出 1。
- pwntools 是 Exploit 脚本的运行时依赖；ELFScope 本身**不需要**第三方包。
- 安装完成后重跑 `bash scripts/env_check.sh`，确认输出中的 pwntools 状态。

### 4.3 检查通过后的下一步

```bash
bash scripts/verify_linux.sh
```

这是一键验证入口：它会按顺序执行环境检查、`make clean all`、ELFScope 单元测试、ELF 分析与保护矩阵、内存布局演示、栈溢出 Exploit 与修复版检查、格式化字符串 Exploit 与修复版检查、三个 GDB 证据脚本，并把每一步日志写到 `reports/evidence/linux/`，最后生成 `summary.txt`。步骤编号与日志名见 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md) 第 3 节和 `scripts/verify_linux.sh` 源码。**该入口已于 2026-12-29 实际运行**，结果为 `RESULT: PASS (26 checks passed, 0 failed)`，见 [`reports/evidence/linux/summary.txt`](../reports/evidence/linux/summary.txt)。

## 5. 工具分工：为什么是这些工具

| 工具 | 在项目中的职责 | 在本仓库中的使用位置 |
|---|---|---|
| GCC | 把 C 源码编译成 Linux ELF，并用不同编译选项构造“漏洞版/修复版” | `Makefile`、`make all` |
| Python 3 | 写自动化分析与验证脚本；ELFScope 的实现语言 | `tools/elfscope/`、`experiments/*/*.py`、`tests/` |
| GDB | 动态调试：断点、单步、寄存器、栈、内存与反汇编 | `experiments/stack_overflow/gdb/`、`experiments/format_string/gdb/` |
| readelf | 查看 ELF Header、Program/Section Header、符号、动态段 | 第 1 周与第 8 周；ELFScope 的对照参考 |
| objdump | 反汇编 `.text`、查看指令与符号 | 第 4 周、GDB 外的静态反汇编对照 |
| nm | 查看符号表（`nm` / `nm -D`） | 第 4 周确认 `win`、`handle_input` 等符号 |
| make | 按 `Makefile` 构建全部目标 | `make all` / `make clean` / `make test` / `make verify` |
| file | 快速判断文件类型、位数、是否 PIE | 第 1 周 ELF 识别 |
| checksec（可选） | 常用的保护机制检查脚本 | 与 ELFScope 的 `security` 输出互相印证；未安装不影响项目 |
| pwntools | 本地进程交互、ELF 符号解析、ROP gadget 查找 | 第 5、6 周的 Exploit 脚本 |

> 注意：Linux ELF 目标、GDB 与 pwntools 的验证已于 2026-12-29 在 WSL2 Ubuntu 24.04.5 中实际完成。Windows 上的 Python 3.14.6 仍可运行 ELFScope 的测试与 CLI；Windows 上也有 TDM-GCC 9.2.0 与 GDB 8.3.1，可对 MinGW PE 测试目标做语法检查与 GDB 干跑，但**不能**用来编译或运行这些 Linux ELF 目标；Windows 的 PE 干跑与语法检查只是补充性非 Linux 证据。

## 6. Day 01 验收对照

| ChatGPT Day 01 验收项 | 本仓库对应产物 | 当前状态 |
|---|---|---|
| 成功创建 `Binary-Security-Lab` 目录 | `D:\develop\dsh\PROGRAM\Binary-Security-Lab`（WSL 路径 `/mnt/d/...`） | 仓库已在 Windows 工作区建立 |
| 创建五个子目录 | `src/`、`experiments/`、`tools/`、`reports/`、`notes/`，另扩展 `docs/`、`scripts/`、`tests/`、`screenshots/`、`.github/` | 已建立（以仓库实际目录为准） |
| 完成 `README.md` | 根目录 `README.md`（项目总览）；另有 `MANUAL_VERIFICATION.md`、`tools/README.md` 等 | 根目录 `README.md` 已落盘（含验证状态、快速开始、8 周路线）；`MANUAL_VERIFICATION.md`、`tools/README.md` 已存在 |
| 检查 `uname -m` | `scripts/env_check.sh` 输出；`reports/evidence/day01-environment.txt`、`linux/00-environment.log` | **已实际执行**：记录 `architecture : x86_64`（Linux 6.18.58.1-microsoft-standard-WSL2） |
| 检查 GCC 和 Python | 同上：`gcc` 与 `python3` 的版本记录 | **已实际执行**：GCC 13.3.0，`/usr/bin/python3` 3.12.3；`.venv` 中 pwntools 4.15.1 |
| 检查 GDB 和 readelf | 同上：`gdb` 与 `readelf` 的版本记录 | **已实际执行**：GDB 15.1（加载 pwndbg）、readelf 2.42；Windows 上另有 TDM-GCC 9.2.0 的 GDB 8.3.1 用于 MinGW PE 干跑（补充性非 Linux 证据） |
| 建立研究记录 | [`notes/research-log.md`](research-log.md)；根目录 `README.md` 的研究主题列表 | 研究日志与根 `README.md` 均已建立；2026-12-29 的 Linux 实测记录已补入 |
| 提交目录截图 / 版本输出 | 以 `reports/evidence/` 的文本日志为主；截图可选 | 真实文本证据已生成（`day01-environment.txt` + Linux `00`–`15` 日志）；**PNG 截图仍未采集** |

关于“成功创建仓库”的诚实说明：本次交付是把 ChatGPT 的 Day 01 任务直接落在一个 Windows 工作区仓库里，**没有**在 WSL 的 `~/Binary-Security-Lab` 再建一份；2026-12-29 在 WSL 中通过挂载路径 `/mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab` 执行了环境检查与全部验证，真实版本以 `reports/evidence/day01-environment.txt` 为准。目录语义与原计划一致，只是位置不同。

## 7. 安全边界

- 本项目的漏洞程序只在本仓库内编写，用于本地隔离进程的教学实验；不针对真实服务、生产系统或第三方软件。
- `src/stack_overflow/vulnerable.c` 中的可执行栈、无 PIE、无 Canary 等选项是**刻意弱化**，只用于教学，不代表部署建议。
- 本地 flag 是教学占位符，不是真实秘密。
- Day 01 阶段只做目录初始化与环境检查，不编写或运行漏洞利用代码；Exploit 只连接本机启动的进程，不包含远程连接能力。

## 8. 下一步

1. **已完成（2026-12-29）**：WSL 已恢复，`bash scripts/env_check.sh` 与 `bash scripts/verify_linux.sh` 已实际运行；`reports/evidence/day01-environment.txt` 与 `reports/evidence/linux/summary.txt`（`RESULT: PASS (26 checks passed, 0 failed)`）均已生成，结果已回填 `research-log.md` 与 `reports/`。
2. 如需复查环境或工具版本变化，重跑 `bash scripts/env_check.sh` 与 `bash scripts/verify_linux.sh`，以新的日志为准；若缺工具，再用 `bash scripts/setup_linux.sh --apt` / `bash scripts/setup_linux.sh`。
3. 进入第 1 周：读 [`week01-elf-basics.md`](week01-elf-basics.md)，用 `readelf` 和 ELFScope 对照观察同一个可执行文件（真实 Linux 观察见 `03`–`07` 日志）。
4. 仍可选的后续事项：手动多次运行 `layout_demo` 观察 ASLR（脚本只运行一次）；采集真实终端 PNG（当前为 0 张）；把仓库推到 GitHub 让 Actions 实际运行（当前未跑）。
