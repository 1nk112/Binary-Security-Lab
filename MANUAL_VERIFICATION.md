# 验证手册（含 2026-12-29 WSL 实测记录）

> **当前状态（2026-12-29）**
>
> - **Linux 动态验证已经执行并通过。** WSL2 Ubuntu 24.04.5 LTS 在重启 Windows 后恢复；在仓库根目录运行 `bash scripts/verify_linux.sh`，结果为 **`RESULT: PASS (26 checks passed, 0 failed)`**。证据：[reports/evidence/linux/summary.txt](reports/evidence/linux/summary.txt) 与同目录 `00`–`15` 步骤日志。
> - Windows 可运行部分保持已验证：ELFScope 的 35 个 unittest 与真实样本扫描（[windows-tool-verification.txt](reports/evidence/windows-tool-verification.txt)）；另有 TDM-GCC 语法检查与补充性 Windows PE GDB 烟雾测试（均不是 Linux 验证）。
> - **GitHub Actions 已实际运行并通过（2026-12-29）**：仓库 `1nk112/Binary-Security-Lab`（私有）的 `Lab Verification` run `52470602066` 中 `windows-tool` 与 `linux-lab` 均为 success；`linux-lab` 的 `linux-verification-evidence` artifact 已上传，其 `summary.txt` 记录 `passed 26 / failed 0`、时间 `2026-12-29T07:12:06Z`。CI 是 `ubuntu-latest` 上的独立复核，不替代本机 WSL 证据。
> - 仍保留的边界：`screenshots/` 没有 PNG；`verify_linux.sh` 只做一次内存布局运行（多轮 ASLR 对照需手动另做）；修复版负向检查只证明给定 payload 未成功。详见 [`README.md`](README.md) 的“当前验证状态”。
> - 这份文档同时是**复现手册**和**实测记录**。命令现在应输出成功结果；如果重跑时出现与第 4 节不符的结果，先检查环境/编译器/地址变化，并优先保留新日志、再更新报告，不要为了“看起来通过”而修改证据。

## 0. 当前状态与复现路径

2026-12-29 已经完成的最短路径是：

1. 重启 Windows（2026-12-29 14:24 启动）；WSL 服务恢复，`wsl --status`、`wsl -l -v` 和 Ubuntu 24.04 命令均可正常返回。
2. 在仓库根目录执行 `bash scripts/env_check.sh` 和 `bash scripts/setup_linux.sh`（创建 `.venv`，安装 pwntools 4.15.1）。
3. 执行 `bash scripts/verify_linux.sh`，得到 **26 checks passed, 0 failed**，退出码 0。
4. 证据已写入 `reports/evidence/linux/` 和 `reports/evidence/day01-environment.txt`；报告/笔记已据此更新。
5. 仓库已推送到 GitHub（私有）：<https://github.com/1nk112/Binary-Security-Lab>；首次 GitHub Actions 运行（run `52470602066`）两个 job 均通过，并上传了 Linux 验证 artifact。

如需重新执行（或环境改变后复核），最短命令：

```bash
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab   # 或其他 Ubuntu 仓库路径
bash scripts/setup_linux.sh
bash scripts/verify_linux.sh
cat reports/evidence/linux/summary.txt
```

> 如果 WSL 再次故障，第 1 节的历史排查仍然适用；当前不再是“WSL 不可用”的状态。

---

## 1. 恢复 WSL（历史记录与再次故障时的排查）

### 1.1 本次故障与恢复

2026-12-28 的故障现象：

- `wsl --status` 最初能返回发行版信息；
- 启动 Ubuntu-24.04 后，`wsl -l -v`、`wsl --shutdown`、`wsl --terminate` 均超时；
- 进程列表中存在 `vmmemWSL`，但几乎不活动；
- 当时用户为普通用户（没有管理员权限），主机物理内存约 15.2 GB，`.wslconfig` 配置为 `memory=8GB`、`processors=16`。

2026-12-29 的处理：保存工作后**重启 Windows**（14:24 启动）。重启后立即验证：

- `wsl --status`：约 0.2 秒返回，退出码 0；
- `wsl -l -v`：约 0.1 秒返回，退出码 0；
- `wsl -d Ubuntu-24.04 -- uname -a`：成功返回 x86-64 Linux 内核信息。

之后 `uname`、`gcc`、`gdb` 等均正常。**如果再次遇到同样的 WSL 卡死，先尝试重启 Windows**；若仍不行，再按下面步骤排查。

### 1.2 管理员 PowerShell 排查

以管理员身份打开 PowerShell：

```powershell
wsl --shutdown
wsl --status
wsl -l -v
```

正常情况下应显示 `Ubuntu-24.04`、`Version 2`；若命令仍然挂起，重启电脑后再试。内存紧张时可临时把 `%USERPROFILE%\.wslconfig` 的 `memory` 调为 `4GB`、`processors` 调为 `4`（先备份）；确认验证通过后再按需恢复。

### 1.3 进入项目目录

```powershell
wsl -d Ubuntu-24.04
```

在 WSL 中：

```bash
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab
uname -m
```

预期：`x86_64`。Windows 路径 `D:\develop\...` 在 WSL 中对应 `/mnt/d/develop/...`。

### 1.4 如果 WSL 仍无法使用

不必强行处理；可以使用第 7 节的任意 Ubuntu 24.04 环境或 GitHub Actions。Windows 部分的 ELFScope 工具与测试仍然可运行。

---

## 2. 环境检查与安装

### 2.1 先检查（不安装任何东西）

```bash
bash scripts/env_check.sh
```

脚本会保存 `reports/evidence/day01-environment.txt`，检查 `gcc`、`gdb`、`make`、`python3`、`readelf`、`objdump`、`nm`、`file`，记录 OS/内核/glibc/ASLR/CPU/目录结构，并检测 pwntools 是否可导入（优先 `.venv`）。

**2026-12-29 实测环境**：

| 项目 | 实测值 |
|---|---|
| OS | Ubuntu 24.04.5 LTS (WSL2) |
| 内核 | `6.18.58.1-microsoft-standard-WSL2` x86-64 |
| glibc | 2.39 |
| GCC | 13.3.0 |
| GDB | 15.1（加载 pwndbg） |
| make / readelf | GNU Make 4.3 / GNU readelf 2.42 |
| Python / pwntools | 3.12.3 / 4.15.1 |
| ASLR | `/proc/sys/kernel/randomize_va_space=2` |

完整输出见 [`reports/evidence/linux/00-environment.log`](reports/evidence/linux/00-environment.log) 与 [`reports/evidence/day01-environment.txt`](reports/evidence/day01-environment.txt)。

### 2.2 安装系统依赖

如果缺少基础工具：

```bash
sudo apt-get update
sudo apt-get install -y build-essential gdb python3 python3-venv python3-pip
```

也可以让脚本调用 apt（需要 sudo）：

```bash
bash scripts/setup_linux.sh --apt
```

### 2.3 安装 pwntools

```bash
bash scripts/setup_linux.sh
```

脚本会创建 `.venv`、升级 pip、安装 `requirements.txt`（pwntools 4.15.1），最后打印版本并检查导入。验证：

```bash
.venv/bin/python -c "import pwnlib; print(pwnlib.__version__)"
```

**本次踩坑记录**：pwntools 4.15.1 的版本属性是 `pwnlib.__version__`，不是 `pwn.__version__`。旧版 `env_check.sh`/`setup_linux.sh` 用 `pwn.__version__` 检查，会误报 “pwntools: NOT IMPORTABLE”，并导致 `setup_linux.sh` 的最终检查失败。现已修复为 `pwnlib.__version__`，并重跑生成最终证据；`notes/week05` 的示例也同步修正。如果只看到 `import pwn` 失败，先确认用的是 `.venv/bin/python`。

`scripts/verify_linux.sh` 会自动优先使用 `.venv/bin/python`；若没有 `.venv`，则使用系统 `python3`。

---

## 3. 一键验证（已实际运行）

```bash
bash scripts/verify_linux.sh
```

脚本按顺序执行（从仓库根目录）：

| 步骤 | 内容 | 本次结果 |
|---|---|---|
| `00-environment` | `env_check.sh`，生成 Day 01 环境证据 | PASS |
| `01-build` | `make clean all`，编译五个实验目标 | PASS |
| `02-elfscope-tests` | ELFScope 全部单元测试 | PASS（Linux 上 35 tests OK） |
| `03-elfscope-info-stack-vuln` | 对 `stack_overflow/vulnerable` 的完整 ELF 报告 | PASS |
| `04-elfscope-security` | 五个目标的保护机制矩阵 | PASS |
| `05` / `06` | 栈 / 格式化字符串漏洞版与修复版对比 | PASS |
| `07-elfscope-inventory` | 递归识别 `build/` 下 ELF | PASS |
| `08-memory-layout` | 运行内存布局演示程序 | PASS |
| `09-stack-exploit` | 栈溢出 exploit + marker/flag 断言 | PASS |
| `10-stack-fixed-check` | 栈修复版负向检查 | PASS |
| `11-format-exploit` | 格式化字符串 exploit + grant/flag 断言 | PASS |
| `12-format-fixed-check` | 格式化字符串修复版负向检查 | PASS |
| `13`–`15` | 三个 GDB 证据脚本 + sentinel 断言 | PASS |
| `summary` | 汇总并写入 `summary.txt` | **26 passed, 0 failed** |

**成功标准**：退出码 0、输出末尾 `RESULT: PASS (26 check(s) passed)`，且 `reports/evidence/linux/summary.txt` 中 `failed : 0`。本次已满足。

如果个别步骤失败，先查看 `reports/evidence/linux/<步骤名>.log`，再按第 4 节排查；不要把失败日志当作通过证据。

常见原因：

- **`gcc: command not found` / `make` 缺失**：回到 2.2。
- **`ModuleNotFoundError: No module named 'pwn'`**：回到 2.3；确认 `.venv` 存在并使用了正确的解释器。
- **Exploit 在 `recvuntil` 处超时**：确认架构 x86-64、目标已构建；栈实验检查偏移/对齐（见 4.2）。
- **`%n` 被拒绝或输出异常**：确认 `build/format_string/vulnerable` 的 FORTIFY 为 disabled；用 `elfscope` 检查。
- **GDB 脚本找不到输入文件**：必须从仓库根目录运行；GDB 脚本内部使用仓库根相对路径。

---

## 4. 分步验证与实际观察

### 4.1 构建与 ELF 保护机制

```bash
make clean all
ls -l build/stack_overflow build/format_string build/memory_layout
```

**实际结果（2026-12-29）**：`make clean all` 退出码 0，五个目标全部生成。`stack_overflow/vulnerable` 构建时出现 `read` 写入 256 字节到 64 字节区域的 `-Wstringop-overflow` 警告——这正是故意的漏洞，不是构建失败；无需也不应通过修改它们来消除警告（修复版没有该警告）。

**实际保护矩阵**（来源：[`04-elfscope-security.log`](reports/evidence/linux/04-elfscope-security.log)）：

| 目标 | PIE | NX | Stack Canary | RELRO | FORTIFY | Stripped |
|---|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | no |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled | no |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled | no |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled | no |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | no |

与 Makefile 的设计预期一致。关键符号/字段的实际观察：

- `stack_overflow/fixed`：`__printf_chk`、`__stack_chk_fail`；`PT_GNU_RELRO + BIND_NOW`；`PT_GNU_STACK` 无 PF_X；ET_DYN + PT_INTERP + DF_1_PIE。
- `format_string/vulnerable`：PIE/NX/Canary/Full RELRO 全开，但 FORTIFY disabled（`#error` 守卫 + Makefile 显式关闭，否则 `%n` 会被 glibc 阻止）。
- `memory_layout/layout_demo`：ET_EXEC、NX enabled、无 canary/RELRO/FORTIFY。
- FORTIFY 是通过 `__*_chk` 导入符号的启发式；若更换编译器、优化级别或代码，仍应辅以 `readelf`/反汇编核对。本次 `04` 日志是实际检测结果，不是设计表抄写。

独立交叉查看（可选，本次自动验证未以 `readelf` 作为断言）：

```bash
readelf -hW build/stack_overflow/fixed
readelf -lW build/stack_overflow/fixed | grep -E 'GNU_STACK|GNU_RELRO|INTERP'
readelf -dW build/stack_overflow/fixed | grep -E 'BIND_NOW|FLAGS|NEEDED'
readelf -sW build/format_string/fixed | grep -E '__printf_chk|__stack_chk_fail'

python3 tools/run_elfscope.py security \
  build/stack_overflow/vulnerable build/stack_overflow/fixed \
  build/format_string/vulnerable build/format_string/fixed \
  build/memory_layout/layout_demo --format markdown
```

### 4.2 栈溢出实验

```bash
.venv/bin/python experiments/stack_overflow/exploit.py
.venv/bin/python experiments/stack_overflow/check_fixed.py
```

**实际结果（[`09`](reports/evidence/linux/09-stack-exploit.log) / [`10`](reports/evidence/linux/10-stack-fixed-check.log)）**：

- `exploit.py`：offset **72**、ret gadget **0x40101a**、`win()` **0x401216**、payload **88 字节**；输出 `[+] WIN: reached win() - spawning local /bin/sh`、`PWNED_BY_RET2WIN`、`uid=1000(yzm)`、`FLAG{stack_overflow_lab_local_only}`，退出码 0。
- `check_fixed.py`：修复版用 `fgets` 截断，输出 `Hello, AAAA... (name length: 63 bytes)`；无 WIN marker/PWNED/flag；退出码 0。

偏移/对齐背景：

- `char name[64]` + saved RBP 8 字节，因此 saved RIP 位于 `name + 72`；payload 形如 `A*72 + p64(ret) + p64(win)`。
- 环境/编译器不同导致偏移变化时，先用 GDB 反汇编 `handle_input` 确认 `name` 相对 `rbp` 的位置，再调整；不要靠猜。
- 本次 GCC 13.3.0 构建的值已通过 GDB 验证（见 4.3）。

### 4.3 GDB 证据

```bash
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb \
  --args build/format_string/vulnerable
```

**实际结果（[`13`](reports/evidence/linux/13-gdb-stack-overflow.log) / [`14`](reports/evidence/linux/14-gdb-stack-frame.log) / [`15`](reports/evidence/linux/15-gdb-format.log)）**：三个 sentinel 均出现，GDB 退出码 0。

- `13-gdb-stack-overflow`：saved-RIP 槽 = `0x4242424242424242`，saved RBP = `0x4141414141414141`；`$rip` 停在 `ret` 指令（`0x4012b2`，`handle_input+93`），而不是 `0x4242...`；`bt` 第 1 帧为 `0x4242424242424242`。这符合“`ret` 把非规范地址装入 RIP 时才触发异常”的机制。sentinel：`GDB_EVIDENCE_OK: stack_overflow`。
- `14-gdb-stack-frame`：`$rbp - &name = 0x40`、`$rbp + 8 - &name = 0x48`（72）；sentinel：`GDB_EVIDENCE_OK: stack_frame`。
- `15-gdb-format`：在 `vprintf` 中断，格式串指针等于 `main` 的 `input[]`；`va_list` 的 `gp_offset=0x8`、`fp_offset=0x30`，首个变参 = `&g_authorized = 0x555555558030`；sentinel：`GDB_EVIDENCE_OK: format_string`。

本次 GDB 加载了 pwndbg（输出中有其 banner）；脚本只依赖 GDB 基础命令和 sentinel，不依赖 pwndbg 功能。若脚本因 GDB 版本/符号差异失败，可参照旧版手册的交互式排查（`disassemble handle_input`、`break printf`、`bt`、`up`、`p &name` 等）；但本次这些脚本在 GDB 15.1 上直接通过。

### 4.4 格式化字符串实验

```bash
.venv/bin/python experiments/format_string/exploit.py
.venv/bin/python experiments/format_string/check_fixed.py
```

**实际结果（[`11`](reports/evidence/linux/11-format-exploit.log) / [`12`](reports/evidence/linux/12-format-fixed-check.log)）**：

- `exploit.py`：`g_authorized` ELF 偏移 `0x4030`；run 1 的 `%1$p` 泄露地址为 `0x63249763b030`（ASLR 示例），据此得到 PIE 基址 `0x632497637000`，与 `/proc/<pid>/maps` 交叉验证一致；run 2 的 `%4919c%1$hn` 产生 4919 字节，`[+] Access granted.` 从字节 4920 开始，输出 `FLAG{format_string_lab_local_only}`，退出码 0。
- `check_fixed.py`：两个 probe 被逐字回显（`(length=4)` / `(length=11)`），只输出 `[-] Access denied.`，无 grant/flag，退出码 0。

注意：

- 具体泄露地址随 ASLR 变化，每次运行不同；上例只是日志示例，不能作为固定常量。
- `%4919c` 必须在单独的一次 `printf` 中产生恰好 4919 字节，否则写入值会偏移；保持 `exploit.py` 的设计。
- `%hn` 要求 `short *`，本实验把 `unsigned long *`（`&g_authorized`）传入；在 glibc/x86-64 小端上只写最低 2 字节，这就是 `0x1337` 生效的原因。该行为不是可移植保证；混用 positional/non-positional 格式说明符按 POSIX 属于未定义行为，依赖 glibc 实现。
- FORTIFY 若误开启，可写格式串中的 `%n` 会被 glibc 阻止；`build/format_string/vulnerable` 的 FORTIFY 必须是 disabled（实际矩阵见 4.1）。

### 4.5 内存布局演示

```bash
./build/memory_layout/layout_demo
```

**实际结果（[`08`](reports/evidence/linux/08-memory-layout.log)，一次运行）**：

```text
code      (main)         0x401216
rodata    (g_rodata)     0x402008
data      (g_data)       0x403550
bss       (g_bss)        0x403568
heap      (malloc)       0x2c7192a0
stack     (&stack_var)   0x7ffda1e14484
```

- no-PIE 的 code/rodata/data/bss 位于 `0x40xxxx` 附近；heap/stack 位于更高地址；栈在高地址。
- **本次只运行了一次**，因此证据只记录这一组地址。`heap`/`stack` 随 ASLR 每次变化、`code` 等相对稳定是机制层面的预期；要测量多次变化需手动重复运行，不能从单次日志断言变化幅度。
- 如需关闭 ASLR 做对照，可在允许环境尝试 `setarch "$(uname -m)" -R ./build/memory_layout/layout_demo`；容器/沙箱可能禁止 `personality(2)`，失败时忽略，不要修改系统设置。
- `readelf`/`nm` 交叉观察属于可选手动步骤，本次自动验证未把它们记录为证据。

### 4.6 ELFScope 的 Linux 实测（03–07）

- `03`：`info` 显示 `stack_overflow/vulnerable` 为 ELF64 little-endian、ET_EXEC、EM_X86_64；PIE/NX/Canary/RELRO/FORTIFY 均为 disabled/none；可执行栈 `PT_GNU_STACK PF_X`；FORTIFY 无 `__*_chk`。
- `04`：5 个目标保护矩阵（见 4.1）。
- `05`：栈漏洞版 vs 修复版差异包括 ET_EXEC→ET_DYN、PIE/NX/Canary/RELRO/FORTIFY 开启、可执行栈关闭。
- `06`：格式漏洞版 vs 修复版只差 FORTIFY（disabled→enabled）与 entry/build-id 等；PIE/NX/Canary/Full RELRO 两边均开。
- `07`：`inventory build` 找到 5 个 ELF、跳过 0、错误 0。
- `02`：Linux 上 35 个 unittest 通过（Windows 上也有 35 个通过）。

---

## 5. 证据与截图采集

### 5.1 自动证据（已生成）

```text
reports/evidence/
├── day01-environment.txt          # 2026-12-29 Linux 实测环境
├── windows-tool-verification.txt  # Windows 工具证据
├── windows-c-syntax-check.txt     # Windows C 语法检查（非 Linux 构建）
├── windows-gdb-pe-dryrun.txt      # Windows PE GDB 烟雾（非 Linux 验证）
└── linux/
    ├── 00-environment.log
    ├── 01-build.log
    ├── 02-elfscope-tests.log
    ├── 03-elfscope-info-stack-vuln.log
    ├── 04-elfscope-security.log
    ├── 05-elfscope-compare-stack.log
    ├── 06-elfscope-compare-format.log
    ├── 07-elfscope-inventory.log
    ├── 08-memory-layout.log
    ├── 09-stack-exploit.log
    ├── 10-stack-fixed-check.log
    ├── 11-format-exploit.log
    ├── 12-format-fixed-check.log
    ├── 13-gdb-stack-overflow.log
    ├── 14-gdb-stack-frame.log
    ├── 15-gdb-format.log
    ├── day01-environment.txt
    └── summary.txt
```

`summary.txt` 记录：2026-12-29T06:49:36Z、`.venv/bin/python`、**passed 26 / failed 0**、`RESULT: PASS`。

### 5.2 截图（可选，仍缺失）

本仓库不使用合成/伪造截图；`screenshots/` 目前仍只有说明文档，没有 PNG。如果之后需要配图，请在真实 WSL 终端中执行命令后截图（构建、`elfscope security`、栈 exploit、GDB、格式 exploit 等）；**没有截图不影响文本证据的有效性**。

### 5.3 报告与笔记回填（已完成）

- 2026-12-29 已按实际结果更新 `README.md`、本手册、四份 `reports/*.md`、`docs/architecture.md`、notes 与实验 README 中的 Linux 状态和实际观察。
- 证据目录已纳入版本库；`.gitignore` 不忽略 `reports/evidence/`。
- 再次运行后如出现不同结果：优先保留新的真实日志，记录环境、地址与差异，再更新报告；不要覆盖旧异常而不留痕。

---

## 6. 安全提醒

- 所有目标都是本仓库内的教学程序，只在本地、隔离进程中运行；不要暴露到公网或真实服务。
- 漏洞版本刻意弱化保护（例如关闭 NX、关闭 PIE），仅用于学习；不要复制这些编译选项到真实项目。
- 利用脚本不会连接远程目标，flag 是本地占位符。
- 使用完漏洞目标后直接关闭进程即可，不需要也不应将其部署到任何服务。

---

## 7. 备选验证路径

### 7.1 GitHub Actions

`.github/workflows/ci.yml` 包含：

- `windows-tool`：`windows-latest` 上运行 ELFScope 单元测试；
- `linux-lab`：`ubuntu-latest` 上安装 gcc/gdb/pwntools，执行 `scripts/verify_linux.sh`，并上传证据 artifact。

**已于 2026-12-29 在 GitHub 上实际运行并通过**：仓库 `1nk112/Binary-Security-Lab`（私有），workflow `Lab Verification`，run [52470602066](https://github.com/1nk112/Binary-Security-Lab/actions/runs/52470602066)；`windows-tool` 与 `linux-lab` 均 conclusion=success。`linux-lab` 在 `ubuntu-latest` 上执行了 `bash scripts/verify_linux.sh`，其 artifact `linux-verification-evidence` 的 `summary.txt` 记录 `passed 26 / failed 0`（`2026-12-29T07:12:06Z`）。后续推送到 `main` 会自动触发。CI 是额外复核，不是本机 WSL 证据的替代品。

### 7.2 任意 Ubuntu 24.04 环境

在另一台 Ubuntu 机器（或云主机）上克隆仓库，按第 2–3 节执行。实验只需本地权限，不需要外部目标；依赖安装需要网络或本地镜像（本机 pip 使用清华镜像）。

---

## 8. 验收清单（2026-12-29 状态）

- [x] 重启 Windows 后，WSL 恢复正常；
- [x] `bash scripts/env_check.sh` 生成 `reports/evidence/day01-environment.txt`，工具齐全；
- [x] `.venv/bin/python` 可导入 pwntools（版本通过 `pwnlib.__version__` 检查）；
- [x] `make clean all` 无错误（漏洞版有预期的 read 溢出警告）；
- [x] `make test` 全部通过（Linux 与 Windows 均 35 tests）；
- [x] `bash scripts/verify_linux.sh` 输出 `RESULT: PASS`（26 checks passed，0 failed）；
- [x] 栈溢出 exploit 与格式化字符串 exploit 均产生实际标记并读到 flag；
- [x] 两个修复版本均未被给定 payload 利用；
- [x] 已保存 `reports/evidence/linux/summary.txt`、GDB 日志与全部步骤日志；
- [ ] （可选）真实终端截图已补充到 `screenshots/`；
- [x] 报告中“待 Linux 验证”的标记已按实际结果更新；
- [x] GitHub Actions 已在 GitHub 上实际运行：run `52470602066`，两个 job 均通过（[Actions](https://github.com/1nk112/Binary-Security-Lab/actions/runs/52470602066)）。

如果重跑时任何一步失败，把失败步骤名、命令、完整错误行（以及对应 `.log`）保留下来；失败记录同样是研究过程的一部分。
