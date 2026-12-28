# 手动验证指南（WSL 恢复后执行）

> **当前状态（2026-12-28）**
>
> - 本仓库的 Windows 可运行部分（纯 Python `elfscope` 工具与其单元测试，35 个测试）已在 Windows 11 + Python 3.14.6 上实际验证，证据见 [reports/evidence/windows-tool-verification.txt](reports/evidence/windows-tool-verification.txt)。
> - 另外做过补充性的 **Windows PE GDB 烟雾测试**（TDM-GCC 9.2.0 编译临时 Windows PE；Windows GDB 8.3.1）：两个栈脚本原样输出 OK sentinel；格式脚本在 MinGW 的 `va_list` 断言处按预期失败。它只验证 GDB 命令/控制流，**不是 Linux 目标或 Linux ABI 验证**，证据见 [reports/evidence/windows-gdb-pe-dryrun.txt](reports/evidence/windows-gdb-pe-dryrun.txt)。
> - Linux 动态部分（C 编译、Protection 实测、栈溢出/格式化字符串 Exploit、固定版本验证、GDB 证据）**尚未执行**：本机 WSL2 Ubuntu 24.04 的 VM 卡死，`wsl --shutdown`、`wsl -l -v` 均超时，且当前会话没有管理员权限重启 WSL 服务。本文档就是在 WSL 恢复后，由你手动完成并回填证据的操作手册。
> - 所有脚本都不编造结果；`reports/research-report.md` 与 `notes/` 中与 Linux 运行结果有关的内容均标注了“待 Linux 验证”。执行完本文档后，请以 `reports/evidence/linux/summary.txt` 的真实结果为准，更新报告中的对应标记。

## 0. 需要你手动完成的最短清单

1. 用管理员 PowerShell 执行 `wsl --shutdown`；如果仍然无响应，重启电脑。若内存紧张，临时把 `C:\Users\Yzm\.wslconfig` 中 `memory` 调为 `4GB`、`processors` 调为 `4`（详见 1.2）。
2. 进入 WSL，确认 `gcc`、`gdb`、`make`、`python3`、`readelf` 可用。
3. 在项目根目录执行 `bash scripts/env_check.sh`，再执行 `bash scripts/setup_linux.sh`（必要时用 `--apt`）。
4. 执行 `bash scripts/verify_linux.sh`，把终端输出或 `reports/evidence/linux/summary.txt` 发回给我。
5. （可选）运行 GDB 脚本后截图，保存到 `screenshots/`；截图不要伪造，以真实终端为准。

---

## 1. 恢复 WSL

### 1.1 管理员 PowerShell

以管理员身份打开 PowerShell，依次执行：

```powershell
wsl --shutdown
wsl --status
wsl -l -v
```

正常情况下 `wsl --status` 会返回 WSL 版本与默认发行版；`wsl -l -v` 会显示 `Ubuntu-24.04`、`Version 2`。如果命令仍然挂起，重启电脑后再试。

本次故障现象（供排查参考）：

- `wsl --status` 最初能返回发行版信息；
- 启动 Ubuntu-24.04 后，`wsl -l -v`、`wsl --shutdown`、`wsl --terminate` 均超时；
- 任务管理器 / 进程列表中存在 `vmmemWSL`，但 CPU 与内存几乎不活动；
- 当前用户为普通用户（非管理员），无法执行 `Stop-Process` 或重启 `WSLService`；
- 主机物理内存约 15.2 GB，当时可用仅约 2.4 GB；`.wslconfig` 配置了 `memory=8GB`、`processors=16`。

### 1.2 如果重启后仍卡住：临时降低 WSL 资源

先备份配置，再编辑（可选，不影响项目文件）：

```powershell
Copy-Item "$env:USERPROFILE\.wslconfig" "$env:USERPROFILE\.wslconfig.bak"
notepad "$env:USERPROFILE\.wslconfig"
```

建议临时改成：

```ini
[wsl2]
memory=4GB
processors=4
swap=4GB
localhostForwarding=true

[experimental]
autoMemoryReclaim=gradual
```

关闭占用内存较大的程序后，在管理员 PowerShell 中执行 `wsl --shutdown`，再启动 WSL。确认项目验证通过后，可根据个人需要恢复原来的 8GB/16 核配置。

> 如果 WSL 仍然不可用，不必强行处理。Windows 可运行的工具与全部 Linux 验证脚本已准备好；你可以之后在任何 Ubuntu 24.04 机器或 GitHub Actions 上完成验证（见第 7 节）。

### 1.3 进入项目目录

```powershell
wsl -d Ubuntu-24.04
```

在 WSL 中：

```bash
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab
uname -m
```

预期：`x86_64`。

> 注意：WSL 中访问 `/mnt/d/...` 时，Windows 路径 `D:\develop\...` 对应 `/mnt/d/develop/...`。

---

## 2. 环境检查与安装

### 2.1 先检查（不安装任何东西）

```bash
bash scripts/env_check.sh
```

脚本会：

- 输出并保存 `reports/evidence/day01-environment.txt`；
- 检查 `gcc`、`gdb`、`make`、`python3`、`readelf`、`objdump`、`nm`；
- 记录 OS、内核、glibc、ASLR、CPU、项目目录结构；
- 检测 `pwntools` 是否可导入（优先使用 `.venv`）。

然后把输出发给我，或直接继续。

### 2.2 安装系统依赖

如果缺少基础工具，执行：

```bash
sudo apt-get update
sudo apt-get install -y build-essential gdb python3 python3-venv python3-pip
```

也可以采用脚本方式（`--apt` 会调用 `sudo apt-get`）：

```bash
bash scripts/setup_linux.sh --apt
```

### 2.3 安装 pwntools

推荐隔离到 `.venv`：

```bash
bash scripts/setup_linux.sh
```

脚本等价于：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

如果 WSL 内无法访问 PyPI，可尝试 Ubuntu 软件包（版本可能较旧，但足够本实验）：

```bash
sudo apt-get install -y python3-pwntools
```

或者在有网络时手动下载 wheel。验证：

```bash
.venv/bin/python -c "import pwn; print(pwn.__version__)"
```

`scripts/verify_linux.sh` 会自动优先使用 `.venv/bin/python`；若没有 `.venv`，则使用系统 `python3`。

---

## 3. 一键验证（推荐）

```bash
bash scripts/verify_linux.sh
```

它会按顺序执行（从仓库根目录）：

| 步骤 | 内容 |
|---|---|
| `00-environment` | `scripts/env_check.sh`，生成 Day 01 环境证据 |
| `01-build` | `make clean all`，编译五个实验目标 |
| `02-elfscope-tests` | ELFScope 的全部单元测试 |
| `03-elfscope-info-stack-vuln` | 对 `stack_overflow/vulnerable` 的完整 ELF 报告 |
| `04-elfscope-security` | 五个目标的保护机制矩阵（Markdown） |
| `05-elfscope-compare-stack` / `06-...-format` | 漏洞版与修复版对照 |
| `07-elfscope-inventory` | 按 magic 递归识别 `build/` 下 ELF |
| `08-memory-layout` | 运行内存布局演示程序 |
| `09-stack-exploit` / `10-stack-fixed-check` | 栈溢出 Exploit 成功、修复版不被劫持 |
| `11-format-exploit` / `12-format-fixed-check` | 格式化字符串驱动成功、修复版不被绕过 |
| `13`–`15` | 三个 GDB 证据脚本 |
| `summary` | 汇总 `PASS/FAIL`，写入 `reports/evidence/linux/summary.txt` |

**成功标准**：输出末尾为 `RESULT: PASS (...)`，退出码 0；`reports/evidence/linux/` 下有各步骤 `.log` 和 `summary.txt`。

如果个别步骤失败，先查看对应的：

```text
reports/evidence/linux/<步骤名>.log
```

常见原因与处理：

- **`gcc: command not found` / `make` 缺失**：回到 2.2。
- **`ModuleNotFoundError: No module named 'pwn'`**：回到 2.3；确认 `.venv` 存在，或 `python3 -c "import pwn"` 成功。
- **Exploit 在 `recvuntil` 处超时**：先确认 `ulimit -c 0`、目标架构为 x86_64；再针对栈实验排查偏移与栈对齐（见 4.2）。
- **`%n` 被拒绝或输出异常**：确认 `build/format_string/vulnerable` 未启用 FORTIFY；用 `elfscope` 查看它的 FORTIFY 字段应为 disabled。
- **GDB 脚本找不到输入文件**：必须从仓库根目录运行；所有 GDB 脚本内部都使用仓库根相对路径。

### 3.1 把结果发回

请把以下内容之一发回给我（或自行更新报告）：

- 终端最后 50 行（含 `RESULT: PASS/FAIL`）；
- `reports/evidence/linux/summary.txt`；
- 如果失败，附上对应步骤的 `.log`。

---

## 4. 分步验证与预期观察

### 4.1 构建与 ELF 保护机制

```bash
make clean all
ls -l build/stack_overflow build/format_string build/memory_layout
```

预期目标（Linux x86-64）：

| 目标 | PIE | NX | Stack Canary | RELRO | FORTIFY |
|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled（启发式检测） |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled（启发式检测） |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled |

> “expected” 指编译选项的设计结果，最终以 `elfscope security` 的实际输出为准。FORTIFY 是通过是否存在 `__*_chk` 导入符号进行启发式判断；如果优化器把某个调用化简为不带 `_chk` 的等价调用，可能显示 disabled，此时应结合 `Makefile` 中的 `-D_FORTIFY_SOURCE=2` 与反汇编判断，并在报告中注明。

工具查看：

```bash
python3 tools/run_elfscope.py security \
  build/stack_overflow/vulnerable build/stack_overflow/fixed \
  build/format_string/vulnerable build/format_string/fixed \
  --format markdown

python3 tools/run_elfscope.py compare \
  build/stack_overflow/vulnerable build/stack_overflow/fixed --format markdown
```

### 4.2 栈溢出实验

```bash
.venv/bin/python experiments/stack_overflow/exploit.py
.venv/bin/python experiments/stack_overflow/check_fixed.py
```

**预期（待 Linux 实测确认）**：

- 第一行命令应出现标记 `[+] WIN: reached win() - spawning local /bin/sh`，随后进入本地 `/bin/sh`，输出 `PWNED_BY_RET2WIN`、`id` 的结果和 `FLAG{stack_overflow_lab_local_only}`；
- 第二条命令应显示修复版没有劫持、没有 `PWNED_BY_RET2WIN`，正常退出；脚本以 0 表示“防护有效”。

偏移/对齐排查：

- 源码约定 `char name[64]`，saved RBP 占 8 字节，所以 saved RIP 偏移设计为 **72**。
- 利用使用 `ret` gadget 做 16 字节栈对齐，payload 形态为 `b"A"*72 + p64(ret) + p64(win)`。
- 如果 GCC 版本不同导致偏移变化，用 GDB 反汇编 `handle_input` 确认 `name` 相对 `rbp` 的位置，然后：
  ```bash
  .venv/bin/python experiments/stack_overflow/exploit.py --offset <新的偏移>
  ```
  同时更新 `experiments/stack_overflow/README.md` 与 `reports/research-report.md` 中的说明。
- 若 `execl("/bin/sh", ...)` 行为异常，可在 GDB 中确认是否已成功到达 `win`；不要通过移除 ret 对齐来“碰运气”。

### 4.3 GDB 证据

```bash
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb \
  --args build/format_string/vulnerable
```

预期（待 Linux 实测）：

- 栈溢出脚本：在崩溃时 GDB 通常停在 `handle_input` 的 `ret` 指令本身（因为 `ret` 尝试把非规范地址 `0x4242424242424242` 装入 RIP 才会触发异常）；**不要只看 `$rip`**：saved-RIP 栈槽和 `bt` 的第 1 帧应显示 `0x4242424242424242`，脚本检查的也是这个槽位。GDB 的不同版本/异常转发方式可能让报告方式略有不同，但只要 sentinel `GDB_EVIDENCE_OK: stack_overflow` 出现，就说明脚本的检查通过；
- 栈帧脚本：在 `handle_input` 的 `printf` 调用附近看到 `name` 地址、`rbp`，以及 `rbp - &name` 为 `0x40`、`rbp + 8 - &name` 为 `0x48`（72）；sentinel 为 `GDB_EVIDENCE_OK: stack_frame`；
- 格式字符串脚本：在 `vprintf` 中断，观察 `&g_authorized` 与格式串内容；脚本验证 `fmt == &input` 且 `va_list` 的第一个 variadic 参数是 `&g_authorized`，两者都成立才输出 sentinel `GDB_EVIDENCE_OK: format_string`。若要在交互式 GDB 中额外观察授权分支，可在 `g_authorized` 被写入 0x1337 后继续执行；脚本本身只做上述断言，不修改程序状态。

如果某个 GDB 脚本因 GDB 版本/符号名差异失败，可在交互式 GDB 中按以下思路查看：

```bash
gdb -q build/stack_overflow/vulnerable
(gdb) set disassembly-flavor intel
(gdb) disassemble handle_input
(gdb) break printf
(gdb) run < experiments/stack_overflow/gdb/safe_input.txt
(gdb) bt
(gdb) up
(gdb) p &name
(gdb) p/x $rbp
(gdb) p/x (char *)$rbp + 8 - (char *)&name
(gdb) x/12gx &name
```

崩溃输入可用：

```bash
cat > /tmp/crash.bin <<'EOF'
... 具体内容以 experiments/stack_overflow/gdb/overflow_input.bin 为准 ...
EOF
gdb -q -batch -ex 'run < /tmp/crash.bin' -ex 'info registers rip rbp rsp' -ex 'bt' --args build/stack_overflow/vulnerable
```

### 4.4 格式化字符串实验

```bash
.venv/bin/python experiments/format_string/exploit.py
.venv/bin/python experiments/format_string/check_fixed.py
```

**预期（待 Linux 实测确认）**：

- `exploit.py` 先发送 `%1$p`，从返回的地址与 `g_authorized` 符号偏移反推出 PIE 基址并打印；
- 再发送 `%4919c%1$hn`，把 `g_authorized` 的 16 位低位改为 `0x1337`（十进制 4919），输出 `[+] Access granted.` 与 `FLAG{format_string_lab_local_only}`；
- `check_fixed.py` 分别发送 `%1$p` 和 `%4919c%1$hn` 两个 payload 文本；两者都被逐字回显、只输出 `Access denied`、无 grant 或 flag，进程正常退出。

如果写入不生效：

- 检查 `build/format_string/vulnerable` 的 `%1$hn` 参数位置：`show_banner(input, &g_authorized)` 中 `&g_authorized` 是第 1 个 variadic 参数；
- 检查 `%4919c` 是否产生了恰好 4919 个输出字符（`%p` 泄露与写入不要放在同一次 `printf` 中，否则计数会被前缀影响）；
- 检查是否误启用了 FORTIFY（glibc 会对 writable format string 的 `%n` 做限制）；
- 确认 `g_authorized` 初值为 0，且检查条件为 `== 0x1337`。

### 4.5 内存布局演示

```bash
./build/memory_layout/layout_demo
```

**预期（待 Linux 实测）**：

- 能打印栈局部变量、堆、全局、代码（`main`）和字符串字面量的地址；
- 由于编译为 `-no-pie`，代码/全局地址通常落在 `0x40xxxx` 附近；栈在高地址，堆在两者之间；
- 每次运行，栈和堆地址应随 ASLR 变化，而 `-no-pie` 的代码/全局地址相对稳定。
- 不要把具体地址当作固定值写进报告，用区间与变化趋势说明。

---

## 5. 证据与截图采集

### 5.1 自动证据

`scripts/verify_linux.sh` 已生成全部终端日志。建议保留结果：

```text
reports/evidence/linux/
├── 00-environment.log
├── 01-build.log
├── 02-elfscope-tests.log
├── 03-elfscope-info-stack-vuln.log
├── ...
├── summary.txt
```

### 5.2 截图（可选但推荐）

本仓库不使用合成/伪造截图。若需要给简历或报告配图，请在真实 WSL 终端中执行命令后截图，例如：

1. 编译成功与 `make test` 通过；
2. `elfscope security` 对比表；
3. `exploit.py` 出现 `PWNED_BY_RET2WIN` 与 flag；
4. GDB 中 RIP 被 `0x424242...` 覆盖的界面；
5. 格式化字符串 exploit 的 `Access granted`。

保存到 `screenshots/`，命名如 `01-build.png`、`02-protections.png`、`03-stack-exploit.png` 等，并在 `screenshots/README.md` 中补充说明。**如果你没有时间截图，`reports/evidence/linux/` 的文本日志已足以证明结果。**

### 5.3 更新报告与笔记

运行结束后：

- 以 `reports/evidence/linux/summary.txt` 为准更新 `reports/research-report.md` 中“Linux 待验证”的标记和表格；
- 若实际保护矩阵、偏移、GDB 输出与设计不同，优先修改报告，并同步 `docs/architecture.md` 或实验 README 中已过时的说明；
- 将 `reports/evidence/linux/` 提交；本仓库的 `.gitignore` 不忽略证据目录；
- 在 `notes/research-log.md` 中记录实际日期、命令、异常和修正。

---

## 6. 安全提醒

- 所有目标都是本仓库内的教学程序，只在本地、隔离进程中运行；不要暴露到公网或真实服务。
- 漏洞版本刻意弱化保护（例如关闭 NX、关闭 PIE），仅用于学习；不要复制这些编译选项到真实项目。
- 利用脚本不会连接远程目标，flag 是本地占位符。
- 使用完漏洞目标后直接关闭进程即可，不需要也不应将其部署到任何服务。

---

## 7. 备选：不依赖本机 WSL 的验证路径

### 7.1 GitHub Actions

仓库已包含 `.github/workflows/ci.yml`：

- `windows-tool`：在 `windows-latest` 上运行 ELFScope 单元测试；
- `linux-lab`：在 `ubuntu-latest` 上安装 gcc/gdb/pwntools，执行 `scripts/verify_linux.sh`，并把证据作为 artifact 上传。

将项目推送到 GitHub 后，在仓库 **Actions** 页面即可运行或查看结果。注意：CI 只能在真实 Linux runner 上完成，不能替代你本机 WSL 的证据；但如果 WSL 长期不可用，可用它先验证代码正确性。

### 7.2 任意 Ubuntu 24.04 环境

在另一台 Ubuntu 机器（或云主机）上克隆仓库，按第 2–3 节执行。实验只需本地权限，不需要网络服务或目标主机。

---

## 8. 验收清单

- [ ] 管理员 `wsl --shutdown` 后，WSL 恢复正常；
- [ ] `bash scripts/env_check.sh` 生成 `reports/evidence/day01-environment.txt` 且工具齐全；
- [ ] `.venv/bin/python -c "import pwn"` 成功；
- [ ] `make clean all` 无错误；
- [ ] `make test` 全部通过；
- [ ] `bash scripts/verify_linux.sh` 输出 `RESULT: PASS`；
- [ ] 栈溢出 exploit 与格式化字符串 exploit 均产生预期标记；
- [ ] 两个修复版本均未被利用；
- [ ] 已保存 `reports/evidence/linux/summary.txt` 与 GDB 日志；
- [ ] （可选）真实终端截图已补充到 `screenshots/`；
- [ ] 报告中“待 Linux 验证”的标记已按实际结果更新。

如果以上任何一步失败，把失败步骤名、命令、完整错误行发给我；我会据此调整代码或脚本。
