# 研究日志（Research Log）

本文件按 **Research Question → 方法 → 产出 → 状态 → 下一步** 记录“ELF Binary Vulnerability Analysis & Verification Lab”的研究过程，覆盖 Day 01 和 8 周主线。

> **日志约定（请先读）**
>
> - 本日志区分“**仓库交付状态**”和“**学习进度**”。当前仓库内容按 8 周研究计划组织：工程交付于 2026-12-28 完成，**Linux 动态验证于 2026-12-29 完成**；每节的“学习日期”留给你按自己的 10–15 小时/周节奏填写，不要把本日志误读成“已经用 8 周做了这些实验”。
> - 状态标签：
>   - `已交付`：文件/脚本已在仓库中，可供使用；
>   - `Linux 实测（以证据为准）`：2026-12-29 在 WSL2 Ubuntu 24.04.5 LTS 上运行 `bash scripts/verify_linux.sh`，得到 **`RESULT: PASS (26 checks passed, 0 failed)`**；证据为 [`reports/evidence/linux/summary.txt`](../reports/evidence/linux/summary.txt)、`00`–`15` 日志，以及 [`reports/evidence/day01-environment.txt`](../reports/evidence/day01-environment.txt)；
>   - `GitHub Actions（已实际运行）`：仓库 `1nk112/Binary-Security-Lab`（公开）的 `Lab Verification` run `52470602066` 于 2026-12-29 完成，`windows-tool` 与 `linux-lab` 均 success；Linux artifact 内的 `summary.txt` 记录 `passed 26 / failed 0`（`2026-12-29T07:12:06Z`）。CI 是独立 runner 的复核，不替代本机 WSL 证据；
>   - `Windows 结果（以证据为准）`：Windows 上实际运行的内容，包括纯 Python ELFScope 的测试/CLI（[`windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt)）、MinGW PE GDB 干跑（[`windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)）和 5 个 C 源文件的语法检查（[`windows-c-syntax-check.txt`](../reports/evidence/windows-c-syntax-check.txt)）。这些是补充证据，不是 Linux 目标/ABI 的验证；
>   - `未执行（可选/待手动）`：本轮没有做，例如多次 `layout_demo` ASLR 对照、PNG 截图；不要把它当成已验证。
>   - `待学习`：学习者自己的学习/复现动作尚未发生。
> - 当前环境状态（2026-12-29）：WSL2 已恢复；Ubuntu 24.04.5 LTS / x86_64 / 内核 `6.18.58.1-microsoft-standard-WSL2` / glibc 2.39 / GCC 13.3.0 / GDB 15.1（加载 pwndbg）/ Python 3.12.3 / pwntools 4.15.1 / ASLR=2。2026-12-28 的 WSL 卡死作为故障历史保留在 Day 01 与 [`day01-environment.md`](day01-environment.md)；恢复步骤见 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)。
> - **禁止编造**：Linux 输出、GDB 寄存器值、保护矩阵与测试结果均以 `reports/evidence/` 为准；尚未执行的可选项明确标为“未执行”，不用推测替代实测。
> - Windows 上 ELFScope 的测试结论一律以证据为准：**Windows 单元测试结果以 `reports/evidence/windows-tool-verification.txt` 为准**；Linux 上 35 个 unittest 与真实目标 CLI 结果以 `reports/evidence/linux/02`–`07` 日志为准。

## 0. 8 周研究问题链

| 阶段 | 研究问题 | 主要方法 | 交付/证据 | 当前状态 |
|---|---|---|---|---|
| Day 01 | 项目如何初始化？本机能否作为 Linux 漏洞实验环境？ | 目录初始化、环境检查、建立研究记录 | 仓库结构、`scripts/env_check.sh`、`00-environment.log`、`day01-environment.txt` | Linux 环境检查已实测（Ubuntu 24.04.5 / GCC 13.3.0 / GDB 15.1 / pwntools 4.15.1 / ASLR=2） |
| 第 1 周 | 一个 ELF 文件如何被加载并运行？ | 读 ELF 规范；用 `readelf`/ELFScope 观察 Header/Phdr/Shdr/符号/动态段 | 笔记、5 个目标的 ELF 观察（`03`–`07`） | Linux 实测完成；`readelf` 输出未单独留档 |
| 第 2 周 | 进程运行时，代码、数据、堆、栈各在哪里？ | 运行 `layout_demo`；对照 `nm`/`readelf` 与 ASLR | 地址观测记录、内存布局笔记 | 单次 Linux 运行完成（`08`）；多次 ASLR 对照未执行（可选） |
| 第 3 周 | 过长输入为什么会破坏栈并改写返回地址？ | 源码分析、栈帧推导、最小崩溃输入 | 漏洞版/修复版源码、偏移与崩溃证据（`13`/`14`、`10`） | Linux 实测完成：偏移 72、saved-RIP 槽 `0x4242...`、`$rip` 停在 `ret` |
| 第 4 周 | 如何用 GDB/反汇编证明偏移与崩溃原因？ | GDB 脚本、断点、寄存器/栈观察、`objdump` | GDB 脚本与日志（`13`–`15`） | Linux 三个 sentinel 均 PASS；Windows PE 干跑为补充 |
| 第 5 周 | 如何把偏移变成可靠的控制流劫持，并验证修复？ | ret2win、`ret` 对齐、pwntools、修复版同 payload 回归 | `exploit.py`、`check_fixed.py`、证据（`09`/`10`） | Linux 实测：Exploit 成功；修复版 `name length=63`、无劫持、exit 0 |
| 第 6 周 | 格式化字符串为何在保护齐全时仍能泄露/写入？ | `%1$p` 泄露、`%4919c%1$hn` 写入、PIE 符号验算、对照修复版 | 第二类漏洞样本、Exploit、修复验证（`11`/`12`/`15`） | Linux 实测：泄露、受控写、flag 成功；修复版两个 probe 仅回显 |
| 第 7 周 | 如何把 ELF/保护分析自动化、可测试、可复现？ | 纯标准库实现、合成 ELF 夹具、CLI/JSON、对照 `readelf` | `tools/elfscope/`、`tests/`、`tools/README.md` | Linux 35 tests OK（`02`）+ 真实目标 CLI（`03`–`07`）；Windows 结果另见证据文件 |
| 第 8 周 | 各缓解措施到底挡住了什么？如何证明修复有效？ | 保护矩阵、攻击路径对照、根因 vs 纵深防御、修复验证 | 保护矩阵（`04`）、修复验证（`10`/`12`）、研究报告 | Linux 实测完成；`RESULT: PASS (26 checks passed, 0 failed)`；GitHub Actions 已通过（run `52470602066`）；剩余可选边界：截图 |

## 1. Day 01：项目初始化与环境检查

- **学习日期**：2026-12-28（项目启动；后续学习日期待填）；**Linux 实测日期**：2026-12-29
- **Research Question**：按照 ChatGPT 分享的 8 周计划，Day 01 的三项任务（建立项目目录、检查 Linux 开发环境、确认后续研究需要的工具）在当前环境下如何落地？WSL 曾不可用时如何保证交付不被伪造，恢复后如何用真实输出补齐？
- **方法**：
  1. 还原 ChatGPT 分享会话《二进制漏洞项目建议》中的 Day 01 要求（三任务、Step 1–3、6 项验收标准，见 [`day01-environment.md`](day01-environment.md)）。
  2. 在 Windows 工作区建立项目骨架，并按 `docs/architecture.md` 扩展 `docs/`、`scripts/`、`tests/`、`screenshots/`、`.github/`。
  3. 编写 `scripts/env_check.sh`（只检查不安装）与 `scripts/setup_linux.sh`；把环境检查与证据采集设计成可重复执行。
  4. 尝试进入 WSL 检查环境；2026-12-28 发现 WSL VM 卡死、无管理员权限，记录故障现象。
  5. 与用户确认策略：先交付 Windows 可运行部分与手动 Linux 验证步骤；所有动态实验标注待验证。
  6. **2026-12-29 WSL 恢复**：在 WSL2 Ubuntu 24.04.5 中运行 `bash scripts/env_check.sh` 与 `bash scripts/verify_linux.sh`，用真实输出替换待验证标记；同时发现并修复 pwntools 版本检查 bug。
- **产出**：
  - 目录与工程契约：`docs/architecture.md`、`Makefile`、`requirements.txt`、`.gitignore`、`.gitattributes`。
  - 环境脚本：`scripts/env_check.sh`、`scripts/setup_linux.sh`；后续由 `scripts/verify_linux.sh` 统一调用。
  - 文档：根目录 `README.md`（项目总览与验证状态）、`MANUAL_VERIFICATION.md`、[`day01-environment.md`](day01-environment.md)、本日志。
  - Windows 工具测试证据：[`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt)（已落盘；记录 35 个 unittest 与真实样本 `inventory`/`security` CLI 运行，其中含 ELF32 大端 SPARC 等真实文件；**Windows 单元测试结果以该文件为准**）。
  - Windows GDB 干跑证据：[`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)（MinGW PE 目标，非 Linux 验证）；Windows C 语法检查证据：[`reports/evidence/windows-c-syntax-check.txt`](../reports/evidence/windows-c-syntax-check.txt)（5 个源文件，非 Linux 构建）。
  - Linux 环境证据：[`reports/evidence/day01-environment.txt`](../reports/evidence/day01-environment.txt) 与 [`reports/evidence/linux/00-environment.log`](../reports/evidence/linux/00-environment.log)（2026-12-29，真实运行；`Verdict: PASS`）。
  - Linux 全量验证证据：[`reports/evidence/linux/summary.txt`](../reports/evidence/linux/summary.txt)（`passed 26 / failed 0`）与 `00`–`15` 日志。
- **状态**：
  - `已交付`：目录结构、Day 01 文档、环境检查脚本。
  - `Linux 实测（以证据为准）`：`00` 日志记录 `uname`/架构 `x86_64`、Ubuntu 24.04.5 LTS、内核 `6.18.58.1-microsoft-standard-WSL2`、glibc 2.39、GCC 13.3.0、GDB 15.1、make 4.3、Python 3.12.3、readelf 2.42、pwntools 4.15.1、ASLR=2；`day01-environment.txt` 已生成。
  - `Windows 结果（以证据为准）`：ELFScope 单元测试与真实样本 CLI 的 Windows 运行记录，见证据文件；另有 GDB PE 干跑与 C 语法检查补充证据。
  - `待学习`：由学习者按 Day 01 清单手动复跑并把输出与自己的环境对照。
- **异常与决策**：
  - WSL 卡死（2026-12-28，已恢复）：`wsl --status` 最初可用，启动 Ubuntu-24.04 后 `wsl -l -v`/`wsl --shutdown`/`wsl --terminate` 超时；`vmmemWSL` 存在但几乎不活动；主机内存紧张（约 15.2 GB 总量、可用约 2.4 GB；`.wslconfig` 为 `memory=8GB`、`processors=16`）；无管理员权限处理 WSL 服务。
  - 决策：**不等待 WSL**，不尝试绕过/伪造；把 Windows 可完成部分先做完，Linux 侧以脚本 + 手动步骤交付。**2026-12-29 WSL 恢复后按 `MANUAL_VERIFICATION.md` 补跑，26 项全部通过。**
  - **收尾时发现并修复 env_check/setup 的版本检查 bug**：pwntools 版本应使用 `import pwnlib; pwnlib.__version__`，原先误写为 `pwn.__version__`，导致 `env_check.sh` 误报 `pwntools: NOT IMPORTABLE`、`setup_linux.sh` 最终检查失败。修复后 `env_check.sh` 输出 `pwntools: 4.15.1`（`00` 日志）；`scripts/env_check.sh`、`scripts/setup_linux.sh`、`MANUAL_VERIFICATION.md` 与 `notes/week05` 的示例已同步修正。
  - 与原计划的偏差：原计划在 `~/Binary-Security-Lab` 建仓库并要求截图；实际仓库位于 `D:\develop\dsh\PROGRAM\Binary-Security-Lab`（WSL 中 `/mnt/d/...`），并以文本证据为主、截图为可选（当前无 PNG）。
- **下一步**：Day 01 的 Linux 检查已完成；如需复查环境或版本变化，重跑 `bash scripts/env_check.sh`（以及 `setup_linux.sh`，如缺依赖）并保留新日志。可选项仍是真实终端截图；GitHub Actions 已于 2026-12-29 实际运行通过。

## 2. 第 1 周：环境搭建、ELF 基础

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：ELF 由哪些结构组成？内核/动态链接器如何借助 Header、Program Header、`.dynamic` 和符号表把程序加载运行？
- **方法**：
  - 阅读 ELF Header、Program Header、Section Header、符号表、动态段的结构（`week01-elf-basics.md` 第 2–8 节）。
  - 用 `readelf -h/-lW/-SW/-sW/-dW/-n`、`file`、`nm` 观察 `build/` 中的目标；与 ELFScope `info/security` 输出对照。
  - 用 `objdump -d -M intel` 做静态反汇编，为第 4 周做准备。
  - 重点确认：`e_type`、`e_entry`、`PT_INTERP`、`PT_GNU_STACK`、`PT_GNU_RELRO`、`DT_NEEDED`、`BIND_NOW`、`win` 与 `g_authorized` 的符号值。
- **产出**：[`week01-elf-basics.md`](week01-elf-basics.md)；运行命令清单（笔记第 3–9 节）。
- **状态**：
  - `已交付`：笔记、Makefile 与 ELFScope 的 `info/security` 功能。
  - `Linux 实测（以证据为准）`：`01` 构建成功（`stack_overflow/vulnerable` 有预期的 read 溢出警告）；`03` info 记录 `stack_overflow/vulnerable` 为 `ET_EXEC`、`Entry 0x401130`、`win 0x401216`、`PT_GNU_STACK rwx`、无 `PT_GNU_RELRO`、`BIND_NOW no`；`05` compare 记录 `fixed` 为 `ET_DYN`、`Entry 0x11d0`、带解释器；`04` 保护矩阵与设计一致；`11`/`15` 确认 `g_authorized` ELF 偏移 `0x4030`。`readelf`/`file` 输出未单独留档。
  - `Windows 结果（以证据为准）`：ELFScope 的 Windows 测试结果（35 个 unittest + 真实样本 CLI，含 ELF32 大端 SPARC），见 `reports/evidence/windows-tool-verification.txt`；本日志不抄写测试结论。
  - `待学习`：手写 ELF 观察记录与自测题；可手动补做 `readelf`/`nm` 原始输出对照。
- **实测与设计的一致性**：`vulnerable` 为非 PIE 的 `ET_EXEC`、可执行栈（`PT_GNU_STACK` 权限 `rwx`）、无 RELRO，与 Makefile 设计一致；`fixed` 为 `ET_DYN` PIE、NX/Canary/Full RELRO/FORTIFY 启用，与设计一致。两者都是动态链接（都有解释器、都依赖 `libc.so.6`），所以“非 PIE”不等于“静态链接”。
- **下一步**：核心 ELF 观察已完成（ELFScope 证据 `03`–`07`）；如需 `readelf`/`nm`/`file` 的原始终端记录，可手动重跑并与证据字段对照。

## 3. 第 2 周：C 程序与内存布局

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：`main`、`g_rodata`、`g_data`、`g_bss`、`malloc` 返回的堆块、栈上局部变量分别位于哪里？ASLR 让哪些地址变化？
- **方法**：
  - 阅读 `src/memory_layout/layout_demo.c`，把源码变量与 `.text`/`.rodata`/`.data`/`.bss`/heap/stack 对应。
  - 用 `nm`、`readelf -sW/-SW`、`objdump -s -j .data` 确认静态位置；运行程序多次，记录 6 个地址。
  - 读取 `/proc/sys/kernel/randomize_va_space`；可选在 GDB 中用 `info proc mappings` 观察区间。
  - 结合 CS:APP 第 3、9 章理解栈增长、堆增长、虚拟内存与地址空间。
- **产出**：[`week02-memory-layout.md`](week02-memory-layout.md)；`experiments/memory_layout/{README.md}`、源码与输入；运行记录模板（笔记第 9 节）。
- **状态**：
  - `已交付`：`layout_demo.c`、笔记。
  - `Linux 实测（以证据为准）`：`08-memory-layout.log` 记录单次运行：`code 0x401216`、`rodata 0x402008`、`data 0x403550`、`bss 0x403568`、`heap 0x2c7192a0`、`stack 0x7ffda1e14484`（heap/stack 为当次 ASLR 示例）；相对顺序 `code < rodata < data < bss < heap < stack`。`00` 日志记录 `ASLR=2`。
  - `未执行（可选/待手动）`：连续多次运行 `layout_demo` 对比 heap/stack 是否变化；`readelf`/`nm`/`objdump` 的静态输出未单独留档。
  - `待学习`：记录并用区间而非固定值描述地址；手动多次运行验证 ASLR。
- **实测与风险**：`verify_linux.sh` 只运行 `layout_demo` 一次，因此不能从本轮证据断言“堆/栈每次变化”或量化随机化范围；需要手动多次运行并用 `/proc/sys/kernel/randomize_va_space` 记录环境。`g_data` 的运行值 `0x1122334455667788` 已由 `08` 日志确认；`.data` 小端字节序 `88 77 66 55 44 33 22 11` 需用 `objdump`/`readelf` 手动确认（本轮未留档）。
- **下一步**：手动多次运行（可选）；把区间式观察写入本日志后进入第 3 周。第 3–8 周主线已完成，见下文。

## 4. 第 3 周：栈溢出漏洞研究

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：`read(STDIN_FILENO, name, 256)` 写入 64 字节的 `name` 时，为什么能改写 saved RBP 与 saved RIP？最小崩溃输入是什么？
- **方法**：
  - 阅读 `src/stack_overflow/vulnerable.c`（`handle_input`、`win`、`read`、`printf`）与 `fixed.c`（`fgets`、`strcspn`、`printf` 长度）。
  - 推导 `handle_input` 栈帧：`name` 在 `rbp-0x40`，saved RBP 在 `rbp`，saved RIP 在 `rbp+8`；设计偏移 72。
  - 准备最小崩溃输入 `A*72 + B*8`（`experiments/stack_overflow/gdb/overflow_input.bin`）。
  - 在 Linux 上编译、喂入正常输入与崩溃输入，比较 vulnerable 与 fixed；用 GDB 验证偏移（第 4 周）。
- **产出**：`src/stack_overflow/{vulnerable,fixed}.c`；[`week03-stack-overflow.md`](week03-stack-overflow.md)；GDB 输入文件。
- **状态**：
  - `已交付`：两版源码、笔记、`overflow_input.bin`（80 字节，A×72+B×8）、`safe_input.txt`（`Alice\n`）。
  - `Linux 实测（以证据为准）`：`01` 构建成功，`stack_overflow/vulnerable` 出现预期的 read 溢出编译警告；`13` 日志中 80 字节输入触发 `SIGSEGV`，`$rip = 0x4012b2` 停在 `ret`，saved-RIP 槽 `[0x7fffffffe558] = 0x4242424242424242`，`$rbp = 0x4141414141414141`，`bt #1 = 0x4242424242424242 in ?? ()`；`14` 日志确认偏移 `0x40`/`0x48`；`10` 日志中修复版从 exploit payload 只保留 `name length = 63 bytes`，exit 0、无劫持。
  - `Windows 结果（以证据为准）`：PE 干跑也确认 saved-RIP 槽与 `$rip` 停在 `retq`，仅为补充。
  - `待学习`：自己画栈帧图、解释“为什么是 72”；普通输入（如 `Alice`）的运行输出未在证据中留档。
- **实测与风险**：
  - 实际序言为 `endbr64; push rbp; mov rbp,rsp; sub rsp,0x40`；`name` 在 `rbp-0x40`，saved RBP 在 `rbp`，saved RIP 在 `rbp+8`，偏移 `0x48`。与设计一致。
  - `vulnerable` 的 `read` 不补 NUL，`%s` 可能读超缓冲区；这是该程序的行为，不应误判为另一个独立漏洞。`13` 日志显示溢出后仍打印 `Hello, ...!`，随后在 `ret` 处崩溃。
  - 偏移依赖编译选项与编译器；若重建后不同，以 GDB 为准并用 `--offset`（第 5 周）。本轮 GCC 13.3.0 实测为 72。
- **下一步**：核心 GDB 验证与修复版截断已完成；可手动补做普通输入对照，并把寄存器值摘入报告。进入第 4 周。

## 5. 第 4 周：GDB 与汇编逆向分析

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：如何证明 `name` 到 saved RIP 的偏移、崩溃时的寄存器状态与返回地址被覆盖？GDB 批处理如何变成可复现证据？
- **方法**：
  - `objdump -d -M intel` 或 `disassemble` 找 `handle_input` 的 `lea [rbp-0x40]`、`call read`、`leave; ret`。
  - 用 `inspect_frame.gdb` 在 `handle_input` 与 `printf` 断点停住，打印 `&name`、`$rbp`、`($rbp+8)-&name`、栈内容；脚本自检 `rbp - name == 0x40`。
  - 用 `inspect_overflow.gdb` 在 `handle_input` 原始入口记录 saved-RIP 槽（`[$rsp]`），喂 `overflow_input.bin` 后观察崩溃停点、`$rip/$rbp/$rsp`、`bt`、栈内容；脚本自检 saved-RIP 槽为 `0x4242424242424242`。由于 `ret` 在加载非规范地址时就会触发异常，`$rip` 预期停在 `ret`（不是 `0x4242...`）。
  - 用 `inspect_vprintf.gdb` 在 `show_banner`/`vprintf` 处检查 `fmt == &input`、第一个 variadic 参数为 `&g_authorized`（按 SysV `va_list` 布局；为第 6 周铺垫）。
  - 用 `-batch -x` 运行，采集完整输出并由 `verify_linux.sh` 检查 sentinel 前缀。
  - Windows 上另用 TDM-GCC 编 MinGW PE 目标，在 GDB 8.3.1 上做控制流/命令干跑；结果作为“非 Linux”证据记录，不替代 Linux 目标。
- **产出**：[`week04-gdb-reverse.md`](week04-gdb-reverse.md)；`experiments/stack_overflow/gdb/{inspect_overflow.gdb,inspect_frame.gdb,overflow_input.bin,safe_input.txt}`；`experiments/format_string/gdb/{inspect_vprintf.gdb,safe_input.txt}`；Windows PE 干跑记录见 `reports/evidence/windows-gdb-pe-dryrun.txt`。
- **状态**：
  - `已交付`：GDB 输入夹具（`overflow_input.bin` 80 字节；栈 `safe_input.txt` 为 `Alice\n`；格式化字符串 `safe_input.txt` 为 34 字节正常文本）；三个 GDB 脚本已就绪（sentinel 只在自检通过时打印，失败则 `GDB_EVIDENCE_FAIL` + `quit 1`）。
  - `Windows PE 干跑（非 Linux）`：Windows GDB 8.3.1 + MinGW PE 目标：`inspect_overflow` 输出 sentinel、exit 0（saved-RIP 槽 `0x4242...`，`$rip` 停在 `handle_input+92` 的 `retq`）；`inspect_frame` 输出 sentinel、exit 0（`rbp - &name = 0x40`，`rbp + 8 - &name = 0x48`）；`inspect_vprintf` 能断在 `show_banner`/`vprintf`，但 Windows x64 的 `va_list` 是按指针传递的布局，脚本在 `ap[0].gp_offset` 处报错退出、无 sentinel（预期 ABI 差异）；`quit 1` 的退出码 1 由单独的 GDB 冒烟脚本验证（两个栈脚本的 FAIL sentinel 分支未单独触发）。
  - `Linux 实测（以证据为准）`：三个脚本均通过并输出 sentinel。`13`：`saved-RIP 槽 = 0x4242424242424242`，`$rip = 0x4012b2` 停在 `ret`（`handle_input+93`），`$rbp = 0x4141414141414141`，`$rsp = 0x7fffffffe558`，`bt #1 = 0x4242424242424242 in ?? ()`，backtrace 随后停止；`14`：`rbp = 0x7fffffffe550`、`&name = 0x7fffffffe510`、`rbp-&name = 0x40`、`rbp+8-&name = 0x48`，`name` 前 6 字节为 `41 6c 69 63 65 0a`；`15`：`fmt == &input = 0x7fffffffe450`，`gp_offset = 0x8`、`fp_offset = 0x30`，首个变参 = `0x555555558030` = `&g_authorized`（结合 11 的偏移 `0x4030` 推得该次 PIE base `0x555555554000`；15 日志未直接打印基址）。
  - `待学习`：交互式 GDB 手动复现；`objdump`/`nm` 终端输出未单独留档。
- **实测与风险**：
  - Linux 实测距离 `0x48`；崩溃时 saved-RIP 槽为 `0x4242...`，`$rip` 停在 `ret`，`bt` 不完整（`#1` 为 `0x4242...`，更上层无法访问）。Linux 的 `handle_input` 反汇编确认了 `endbr64`、`sub rsp,0x40`、`leave; ret`。
  - GDB 版本/插件（本机 GDB 15.1 加载 pwndbg）会改变输出格式；证据脚本依赖基础命令与 sentinel，必要时可用 `gdb -nx` 重跑。
  - PIE 程序在 GDB 下可能提示无法关闭 ASLR；不影响符号断点。`15` 日志中的 `0x555555554000` 是该次 GDB 运行的基址示例，不应作为固定地址。
- **下一步**：核心 GDB 验证已完成；可手动重跑交互式命令并对照 `13`–`15`。进入第 5 周。

## 6. 第 5 周：漏洞验证与 Exploit

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：如何构造 ret2win payload，处理栈对齐，使控制流可靠地进入 `win()` 并拿到本地 shell？同一 payload 对修复版是否无效？
- **方法**：
  - 读 `experiments/stack_overflow/exploit.py`：用 `ELF` 取 `win`，用 `ROP` 找 `ret` gadget，构造 `b"A"*offset + p64(ret) + p64(win)`（默认 72）；支持 `--offset`（72–240）与 `--timeout`。
  - 用 `process()` 本地启动；等 `Enter your name: `；发送 payload（不加换行）；等完整 WIN 标记；向 shell 发送 `echo PWNED_BY_RET2WIN; id; cat experiments/stack_overflow/flag.txt; exit`。
  - 读 `check_fixed.py`：把同一 payload（从漏洞版取 `win`/`ret` 地址）加换行发给修复版，确认退出码 0、输出有问候语、没有 `WIN`/shell/flag，且 `(name length: N bytes)` 的 N ≤ 63。
  - 运行 `exploit.py`（默认、`--offset`）、`check_fixed.py`；必要时用 GDB 观察 `ret` 对齐。
- **产出**：[`week05-exploit-pwntools.md`](week05-exploit-pwntools.md)；`experiments/stack_overflow/{exploit.py,check_fixed.py,README.md,flag.txt}`、GDB 输入夹具。
- **状态**：
  - `已交付`：笔记、两份脚本、flag 与 README 已核对；README 的负对照边界与 Windows PE 干跑说明和当前口径一致。
  - `Linux 实测（以证据为准）`：`09` 日志记录 `offset = 72`、`ret gadget = 0x40101a`、`win() = 0x401216`、`payload = 88 bytes = 72 filler + ret + win`；输出 WIN 标记、`PWNED_BY_RET2WIN`、`uid=1000(yzm)`、`FLAG{stack_overflow_lab_local_only}`，exit code 0，脚本报告 SUCCESS。`10` 日志：修复版收到相同 88 字节 payload 后 `name length = 63 bytes`、exit code 0、无 WIN/flag，`check_fixed.py` 输出 PASS。
  - `待学习`：自己解释每个 payload 字段与对齐原因；`ret` 是否必须没有做去掉它的负向对照。
- **实测与风险**：
  - 本轮 vulnerable 成功、fixed 正常退出且未被劫持；`verify_linux.sh` 步骤 09/10 的断言均通过。负向检查只证明给定 payload 在该修复版上未成功，不是对所有可能 payload 的证明。
  - 风险与边界：`ret` 对齐、偏移、`read` 部分读取、pwntools 版本。本轮实际使用 pwntools 4.15.1 与 GCC 13.3.0，偏移 72；若重建后偏移不同，用 `--offset` 并记录，不要修改源码凑 72。
  - 普通 `Alice` 输入与 `09` 的完整 `Hello` 截断输出未在证据日志中留档，可手动运行补充。
- **下一步**：实跑并记录真实输出；修复版检查若失败，查看是否因 Canary abort（那说明根因修复失效，需排查）。

## 7. 第 6 周：格式化字符串漏洞

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：用户输入作为 `vprintf` 格式串时，为什么保护齐全（PIE/Canary/NX/Full RELRO）仍能被利用？`%1$p` 与 `%4919c%1$hn` 分别做了什么？
- **方法**：
  - 阅读 `src/format_string/vulnerable.c`：`show_banner(input, &g_authorized)` → `vprintf(fmt, ap)`；`#error` 守卫确保 FORTIFY 关闭。
  - 分析 variadic 参数位置：`&g_authorized` 是第 1 个 variadic 参数；`%1$p` 泄露地址；结合 ELF 符号偏移验证 PIE 基址。
  - 分析 `%4919c%1$hn`：4919 = 0x1337；`%hn` 写 2 字节；`g_authorized` 初值 0 → 0x1337 → `Access granted`。
  - 读 `fixed.c`：字面量格式串、`%s` 输出、移除变参 helper/授权指针，保留 `Access denied`。
  - 用 GDB 脚本观察 `vprintf` 参数（`fmt == &input`、第 1 个 variadic 参数为 `&g_authorized`）；用 `exploit.py` 做两次本地启动（泄露验证 + 写入），`--skip-leak-check` 调试；写入检查还验证 `[+] Access granted.` 从第 4920 字节开始。
  - 用 `check_fixed.py` 把 `%1$p` 与 `%4919c%1$hn` 两个 probe 发给修复版，确认逐字回显、退出码 0、只有 `Access denied` 且无任何 grant/flag 文本。
- **产出**：[`week06-format-string.md`](week06-format-string.md)；`src/format_string/{vulnerable,fixed}.c`；`experiments/format_string/{exploit.py,check_fixed.py,README.md,flag.txt}`、GDB 脚本与输入。
- **状态**：
  - `已交付`：源码、Exploit/修复检查、GDB 脚本与输入（`safe_input.txt`）、笔记，均已核对。
  - `Linux 实测（以证据为准）`：`11` 日志记录 `g_authorized` ELF 偏移 `0x4030`，`%1$p` 泄露 `0x63249763b030`，PIE base `0x632497637000` 与 `/proc/<pid>/maps` 一致；write run 中 `%4919c` 输出 4919 字节，`[+] Access granted.` 从第 4920 字节开始，输出 flag，exit 0。`12` 日志：修复版两个 probe（`%1$p`、`length=4`；`%4919c%1$hn`、`length=11`）均逐字回显、只输出 `Access denied.`、exit 0、PASS。`15` 日志：SysV `va_list` 首个变参 = `&g_authorized`。
  - `待学习`：手动 `echo '%1$p' | ...` 与 `echo '%4919c%1$hn' | ...` 观察。
- **实测与风险**：
  - 实际泄露地址与 PIE 基址随 ASLR 变化；`0x63249763b030` / `0x632497637000` 是当次示例。`g_authorized` 最终值 `0x1337` 由授权分支与第 4920 字节检查确认，脚本未直接打印该变量。
  - 风险：`%4919c%1$hn` 是“顺序参数 + 位置参数”的混合写法，POSIX 上不够严谨；glibc 2.39（Ubuntu 24.04）上实测按预期工作。其它 libc 若异常，可尝试 `%1$4919c%1$hn` 并记录；以 `docs/architecture.md` 契约为准。
  - `%hn`/`%n`/`%ln`：本实验用 `%hn` 只写 2 字节（规范要求 `short *`，本实验传 `unsigned long *` 并依赖 glibc/x86-64 低 2 字节写入）；`%n` 写 4 字节，`%ln` 写 8 字节。`docs/architecture.md` 的措辞已同步。
  - 实验边界：本实验是“通过程序传入指针的受控写”，**不是**任意地址写；报告中必须说明。
  - FORTIFY 在 `format_string/vulnerable` 中刻意关闭；若开启，可写格式串下的 `%n` 可能被拒绝，因此该目标的“保护齐全”不含 FORTIFY。
- **下一步**：核心 exploit/修复检查已完成；可手动重跑 `echo` 观察并对照日志。进入第 7 周。

## 8. 第 7 周：ELF 自动化分析工具

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：如何用纯 Python 标准库解析 ELF32/ELF64（大小端），稳定地输出保护机制、可比较的差异和目录库存？如何测试不依赖 Linux 的解析器？
- **方法**：
  - 阅读 `tools/elfscope/elf.py`（解析）、`analysis.py`（`describe`/`_security`/`collect_inventory`）、`render.py`（text/markdown/json）、`cli.py`（argparse、退出码）。
  - 对照 `readelf` 验证解析；研究 PIE/NX/Canary/RELRO/FORTIFY/RPATH/TEXTREL/stripped 的判定规则与 evidence。
  - 运行 `python3 tools/run_elfscope.py {info,security,compare,inventory}`；测试 `--format` 三种输出。
  - 在 Windows 上运行 `unittest`（合成 ELF 夹具）；在 Linux 上由 `verify_linux.sh` 步骤 02–07 运行真实目标。
- **产出**：[`week07-elfscope.md`](week07-elfscope.md)；`tools/elfscope/`、`tools/run_elfscope.py`、`tools/README.md`、`tests/{test_elfscope.py,elf_fixtures.py}`。
- **状态**：
  - `已交付`：ELFScope 包、入口与 CLI、README 与合成夹具测试均已就绪（已核对）。
  - `Windows 结果（以证据为准）`：Windows 单元测试（35 个）与真实样本 CLI 结果**以 `reports/evidence/windows-tool-verification.txt` 为准**；GDB 干跑见 `reports/evidence/windows-gdb-pe-dryrun.txt`（非 Linux 验证）。
  - `Linux 实测（以证据为准）`：`02` 日志 `Ran 35 tests in 1.171s ... OK`；`03`–`07` 是真实目标的 `info/security/compare/inventory` 输出；`04` 保护矩阵与设计一致；`05` compare 栈目标多项差异，`06` compare 格式目标仅 FORTIFY 差异（另 Entry/Build ID 元数据不同）；`07` inventory 识别 5 个 ELF、0 non-ELF、0 解析错误。
  - `待学习`：读测试、自己加一个合成 ELF 用例或新检查项；`readelf` 交叉验证的原始输出未单独留档。
- **实测与风险**：
  - 实测矩阵与 `MANUAL_VERIFICATION.md` 第 4.1 节一致；FORTIFY 是符号启发式，本次 `stack_overflow/fixed`、`format_string/fixed` 检测到 `__printf_chk`，但仍不能替代反汇编确认。
  - `compare` 中栈目标差异如预期；格式化字符串目标除 FORTIFY 外还有 `Entry`/Build ID 等元数据差异，但保护项中只有 FORTIFY 变化。
  - 工具的 JSON 字段、测试命令、退出码以 `tools/README.md`/源码为准；如与笔记不一致，以最终代码为准。
- **下一步**：Linux 与 Windows 结果均已记录；可读证据文件并对照 `readelf` 做交叉验证。进入第 8 周。

## 9. 第 8 周：安全修复与总结

- **学习日期**：待填；**Linux 实测日期**：2026-12-29
- **Research Question**：Canary/NX/PIE/RELRO/FORTIFY 各自保护什么？修复版为什么能阻止同一 payload？怎样设计“修复有效”的验证？
- **方法**：
  - 对照 Makefile 编译矩阵理解每个选项；把 ELFScope 的保护矩阵与攻击路径对应（[`week08-mitigations.md`](week08-mitigations.md) 第 2–5 节）。
  - 根因修复 vs 纵深防御：`fgets` / 字面量格式串是根因；Canary/PIE/NX/RELRO/FORTIFY 是后备。
  - 修复验证：同一 payload 在 vulnerable 成功、在 fixed 不成功且进程正常退出；`elfscope compare`；源码/编译选项审查；`verify_linux.sh` 全流程。
  - 讨论残余风险与局限，整理到研究报告。
- **产出**：[`week08-mitigations.md`](week08-mitigations.md)；保护矩阵与修复验证结论；`reports/*.md`（由项目组维护）。
- **状态**：
  - `已交付`：分析框架、笔记、验证脚本。
  - `Linux 实测（以证据为准）`：`04` 保护矩阵与设计一致；`10`/`12` 修复版负向检查 PASS；`09`/`11` 两个 Exploit 成功；`summary.txt` 记录 `passed 26 / failed 0`，`RESULT: PASS (26 checks passed, 0 failed)`；全流程修复验证完成。
  - `待学习`：用自己的话回答“为什么 format vulnerable 保护全开（FORTIFY 除外）仍失败”、“为什么修复版无 WIN 还要检查正常退出”。
- **实测与边界**：
  - 5 个目标的保护矩阵见第 8 周笔记第 4 节（`04` 实测）；`stack_overflow/fixed` 拒绝了同一 ret2win payload，`format_string/fixed` 拒绝了两个格式串 probe。两者均正常 exit 0，没有因 Canary abort 而“伪修复”。
  - 修复版整体保护（PIE/Canary/FORTIFY）与根因修复共同作用；本轮负向检查使用的是“针对漏洞版构造的同一 payload”，只能证明给定 payload 在该修复版上未成功，不能证明对所有 payload 都不可利用。
  - 有界输入修复但保留 `win()`：这是教学对照，真实程序应移除此类功能。
  - 本轮未单独做“去掉 Canary/去掉 FORTIFY”的变体构建，也未检测 Canary 拦截行为；这属于可选扩展。
- **下一步**：第 8 周核心验证已完成，研究报告中 Linux 状态已回填；可选扩展示意：截图（需真实采集）、多次 ASLR 对照。GitHub Actions 已于 2026-12-29 实际运行通过。

## 10. 关键设计决策记录

| 日期 | 决策 | 理由 | 影响/验证结果 |
|---|---|---|---|
| 2026-12-28 | Linux 动态实验先不执行，交付 Windows 可运行部分 + 手动 Linux 验证步骤 | WSL VM 卡死、无管理员权限；不阻塞整体交付 | 临时策略；2026-12-29 已由 Linux 全量验证替代 |
| 2026-12-28 | 初始证据以终端日志为主，截图为可选 | 文本日志可复现、可 diff、不伪造；截图易被合成且不是必需 | 证据目录 `reports/evidence/`；`screenshots/README.md` 规定真实采集；当前仍无 PNG |
| 2026-12-28 | 栈实验设计偏移 72，ret2win 使用 `ret` gadget | 64 字节 buffer + 8 字节 saved RBP；对齐 ABI | Linux 实测确认偏移 72、`ret` gadget `0x40101a`；支持 `--offset`；未做去掉 `ret` 的负向对照 |
| 2026-12-28 | 栈修复版用 `fgets`，保留 `win` 仅作对照 | 根因修复输入边界；同一 payload 可对照 | Linux 实测修复版正常退出、无劫持（`10`） |
| 2026-12-28 | 格式化字符串实验采用 `show_banner(input, &g_authorized)` → `vprintf`，而非把目标地址放到栈上猜偏移 | 参数位置确定、教学清晰、聚焦“输入当格式串”的本质 | Linux 实测成功（`11`/`15`）；限制：受控写、非任意地址写，报告已说明 |
| 2026-12-28 | `format_string/vulnerable` 保留 PIE/Canary/NX/Full RELRO，但关闭 FORTIFY | 说明保护齐全≠安全；FORTIFY 的 `%n` 限制会掩盖漏洞 | 实测确认仅 FORTIFY disabled；源码 `#error` 守卫；修复版开启 FORTIFY |
| 2026-12-28 | ELFScope 纯标准库、Windows 可测；JSON 稳定输出 | 便于当前 Windows 环境验证；离线可用；报告可引用 | Linux 35 tests（`02`）与 Windows 证据均通过；启发式检测不等于反汇编证明 |
| 2026-12-28 | `exploit.py` 仅本地 `process()`，不使用远程 | 安全边界：本地自建目标 | 未使用 remote；`check_fixed` 带超时；`09`/`11` 仅本地运行 |
| 2026-12-28 | 修复验证同时要求“vulnerable 成功 / fixed 失败 / fixed 正常退出” | 防止把“攻击脚本坏”或“崩溃但没 shell”误判为修复有效 | Linux 实测 `09`/`11` 成功，`10`/`12` 负向检查 PASS（exit 0） |
| 2026-12-28 | 保留 `notes/` 待验证标记，不用推测替代结果 | 科研诚信 | 2026-12-29 已逐项用证据替换；剩余可选项标注“未执行” |
| 2026-12-29 | WSL 恢复后立即按 `MANUAL_VERIFICATION.md` 补跑整套 Linux 验证 | 消除“Windows 补充证据”与 Linux 动态验证之间的差距 | `verify_linux.sh` 26 项全部通过；`summary.txt` 与 `00`–`15` 日志落盘 |
| 2026-12-29 | 修复 `env_check`/`setup` 的 pwntools 版本检查 | `pwn.__version__` 不存在，导致 `env_check` 误报 `pwntools: NOT IMPORTABLE`、`setup` 最终检查失败；应使用 `import pwnlib; pwnlib.__version__` | `scripts/env_check.sh`、`scripts/setup_linux.sh`、`MANUAL_VERIFICATION.md` 与笔记已同步；`00` 日志输出 4.15.1 |
| 2026-12-29 | Linux 笔记中的地址一律标注“当次示例”，以最新日志为准 | ASLR 使 heap/stack/PIE 地址每次不同，不能写死 | `08`：heap `0x2c7192a0`、stack `0x7ffda1e14484`；`11`：leak `0x63249763b030`、PIE base `0x632497637000`；`15`：GDB PIE base `0x555555554000` |
| 2026-12-29 | 保留“一次运行”的诚实边界，不把负向检查夸大为完整证明 | 证据只能支持实际做过的实验 | 多次 ASLR 对照、PNG、去掉保护变体均未执行；CI 远程运行已完成（run `52470602066`） |

## 11. 验证清单、文档对齐与已知限制

### 11.1 Linux 验证清单（2026-12-29 已完成）

- [x] `bash scripts/env_check.sh` 成功生成 `reports/evidence/day01-environment.txt`：Ubuntu 24.04.5 LTS、x86_64、GCC 13.3.0、GDB 15.1、make 4.3、Python 3.12.3、readelf 2.42、ASLR=2、pwntools 4.15.1；`Verdict PASS`。
- [x] `make clean all` 成功构建 5 个目标（`01`；`stack_overflow/vulnerable` 有预期的 read 溢出警告）。
- [x] 实测 `handle_input` 的 saved RIP 偏移为 72（`14`：`0x40 + 8`）；三个 GDB sentinel 全部输出（`13`–`15`）。
- [x] 栈 Exploit 成功（`WIN`、`PWNED_BY_RET2WIN`、`uid=1000(yzm)`、flag、exit 0）；修复版无劫持且正常退出（`09`/`10`）。
- [x] 格式化字符串 Exploit 成功（`Access granted`、flag）；修复版两个 probe 均拒绝；泄露/PIE 基址验证通过（`11`/`12`）。
- [x] `elfscope security` 对 5 个目标的实际矩阵；`compare` 差异；`inventory` 对 `build/` 的结果（`04`–`07`）。
- [x] `elfscope` Linux 单元测试：`Ran 35 tests ... OK`（`02`）。
- [x] `bash scripts/verify_linux.sh` 输出 `RESULT: PASS`：`passed 26 / failed 0`，`summary.txt` 与各 `.log` 已生成。
- [x] 以真实输出更新 `reports/` 中对应报告，移除/修订“待 Linux 验证”标记。
- [x] 仓库已推送到 GitHub（公开 `1nk112/Binary-Security-Lab`）；GitHub Actions run `52470602066` 实际运行通过，`windows-tool` 与 `linux-lab` 均 success，Linux artifact 内 `summary.txt` 记录 `passed 26 / failed 0`（`2026-12-29T07:12:06Z`）。
- [ ] （可选，仍未执行）真实终端截图/PNG；不伪造。`verify_linux.sh` 只运行一次 `layout_demo`，多次 ASLR 对照需手动另做；`readelf`/`nm` 原始输出可选手动补录。`check_fixed` 仅证明给定 payload 未成功；Windows PE 仅补充。

### 11.2 文档/代码对齐（审计时间：2026-12-28；2026-12-29 已按 Linux 结果再复核）

- [x] 核对 `notes/` 中的 GDB 脚本路径、三个 sentinel、flag 文本、提示字符串与输出标记：与 `src/`、`experiments/` 当前落盘版本一致；sentinel 契约已由 Lead 统一为 `stack_overflow` / `stack_frame` / `format_string` 三个前缀。
- [x] 核对 ELFScope 的 `tools/README.md`：CLI 四子命令、`--format`、退出码、JSON 字段、测试命令与局限，第 7 周笔记已按它更新；`tests/` 包含 `test_elfscope.py` 与 `elf_fixtures.py`。
- [x] 核对两个 `exploit.py` 与两个 `check_fixed.py`：栈脚本默认偏移 72、`--offset` 72–240、`--timeout`、仅本地、失败时清晰提示；格式化字符串脚本两次启动（泄露验证 + 写入）、`--skip-leak-check`、字节位置 4920 检查；修复版检查都带超时、退出码 0、无获胜输出校验。
- [x] 核对两个 flag 文件：`experiments/stack_overflow/flag.txt` = `FLAG{stack_overflow_lab_local_only}`、`experiments/format_string/flag.txt` = `FLAG{format_string_lab_local_only}`；两份源码也各自硬编码了相同的占位符，Exploit 与修复检查会读取 flag 文件。
- [x] **`docs/architecture.md` 第 5 节的 `%n` 措辞已修订**：现为“`%1$hn` 只写 2 字节；`%n` 写 4 字节、`%ln` 写 8 字节”，并说明 `%hn` 规范要求 `short *`、本实验传 `unsigned long *` 的受控边界；与第 6 周笔记一致。
- [x] **`docs/architecture.md` 对 format fixed 的描述已修订**：现与源码一致，写明 `printf("You said: %s (length=%zu)\n", input, strlen(input))` 及保留 `__printf_chk` 的原因。
- [x] **`docs/architecture.md` 对 format check_fixed 的描述已修订**：现写明发送 `%1$p` 与 `%4919c%1$hn` 两个 probe、逐字回显、正常退出、只有 `Access denied` 且无 grant/FLAG 文本；与脚本一致（脚本另会读取 `flag.txt` 检查其中真实 flag）。
- [x] **Windows GDB 干跑口径已与 Lead 对齐**：Windows 上有 TDM-GCC 的 GDB 8.3.1；用 MinGW PE 目标实际干跑了三个脚本，实际记录见 [`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)（第 5 节有摘要）。`inspect_vprintf.gdb` 在 PE 上因 Windows x64 `va_list` 布局不同而无 sentinel，属预期 ABI 差异；**SysV `va_list` 已由 Linux `15` 日志验证**（首个变参 = `&g_authorized`，sentinel 输出）。
- [x] 核对 `experiments/stack_overflow/README.md` 与 `experiments/format_string/README.md`：均已落盘并核对。`stack_overflow` 版含负对照边界与 Windows PE 干跑说明；`format_string` 版对 `%hn`/`%n`/`%ln` 字节数、类型不匹配与 POSIX/ISO C 边界的说明已与 architecture/notes 对齐。此前反馈的 `static` 代码摘录、`%n` 字节数与 POSIX/ISO C 措辞已由 pwn-lab-dev 修正。
- [x] 核对 `experiments/memory_layout/README.md`：已落盘，并已按 2026-12-29 Linux 实测更新；第 4 节为 `08` 日志实测输出，保护矩阵引用 `04`，并明确 `readelf`/`nm` 未执行、只运行一次 layout、剩余边界；与 `layout_demo.c`/`week02` 对齐。
- [x] Windows 证据已落盘：`reports/evidence/windows-tool-verification.txt`（35 个 unittest、真实样本 `inventory`/`security`，含 ELF32 大端 SPARC）、`reports/evidence/windows-gdb-pe-dryrun.txt`（MinGW PE GDB 干跑）与 `reports/evidence/windows-c-syntax-check.txt`（5 个 C 源文件的 `-fsyntax-only` 检查，非 Linux 构建）。`notes/` 统一使用“Windows 单元测试结果以 `reports/evidence/windows-tool-verification.txt` 为准”的表述，并明确这些 Windows 运行都不是 Linux 验证；GDB 干跑与语法检查也不等于 Linux 目标验证。
- [x] 根目录 `README.md` 与 `reports/` 已落盘：`README.md`（含 Windows/Linux 验证状态）、`research-report.md`、`stack-overflow-analysis.md`、`format-string-analysis.md`、`mitigation-analysis.md`。`notes/` 中对 `README.md` 与各报告的引用/状态已核对；正式报告中的 Linux 结果以 `reports/evidence/linux/` 为准，并已按 2026-12-29 证据更新（含 26 项 PASS 与关键实测数字）。
- [x] **2026-12-29 Linux 数字与措辞核对**：`notes/` 与 `screenshots/README.md` 已清理“待 Linux/尚未执行（Linux）”表述；ASLR 相关地址均标注为当次示例并取用最新日志（`08`：heap `0x2c7192a0`、stack `0x7ffda1e14484`；`11`：leak `0x63249763b030`、PIE base `0x632497637000`；`15`：GDB PIE base `0x555555554000`）。旧版 `08` 第一次运行记录的 heap/stack 地址已被替换为最新日志值，不再作为示例。
- [x] **`env_check`/`setup` 版本检查 bug 已修正并记录**：旧脚本误用 `pwn.__version__`，导致 `env_check.sh` 误报 `pwntools: NOT IMPORTABLE`、`setup_linux.sh` 最终检查失败；改为 `import pwnlib; pwnlib.__version__` 后通过。`scripts/env_check.sh`、`scripts/setup_linux.sh`、`MANUAL_VERIFICATION.md`、`notes/week05` 已同步；`00` 日志输出 `pwntools: 4.15.1`。
- [x] **`notes/week05` 版本示例已改**：`.venv/bin/python -c "import pwnlib; print(pwnlib.__version__)"`，不再使用 `pwn.__version__` 作为可运行示例。
- [x] **Linux GDB 三个 sentinel 已核对**：`13`/`14`/`15` 的完整行分别为 `=== GDB_EVIDENCE_OK: stack_overflow ===`、`stack_frame`、`format_string`，与 `verify_linux.sh` 匹配前缀一致；`objdump`/`nm` 原始输出未留档。

### 11.3 已知限制（不作“免责声明”，而是研究结论的一部分）

- 本轮不交付堆漏洞利用（UAF/Double Free 仅作扩展讨论）。
- ELFScope 的保护判定是启发式，不反汇编；FORTIFY 可能因优化/内联而漏检，Canary 依赖导入符号。
- 格式化字符串实验是受控写，不等于任意地址写；PIE 泄露验证不作攻击前提（写入靠程序传入的指针）。
- 修复版保留 `win()` 是教学对照，不是生产建议。
- Windows 上的 GDB 干跑使用 MinGW PE 目标与 Windows x64 ABI，只能检查脚本控制流、sentinel 与部分偏移约定；它不是 Linux ELF/SysV 的动态验证。`inspect_vprintf.gdb` 的 SysV `va_list` 检查已由 Linux `15` 日志完成。
- **Linux 结果来自一次已记录运行**（2026-12-29，WSL2 Ubuntu 24.04.5，`RESULT: PASS (26 checks passed, 0 failed)`）；它证明该环境/该构建下通过，不等于跨发行版、跨编译器或长期稳定性。
- **负向检查的范围**：`check_fixed.py` 只证明“给定 payload 在同一修复版上未成功、进程正常退出”，不是对所有可能攻击 payload 的完整证明。
- **ASLR 观察有限**：`verify_linux.sh` 只运行一次 `layout_demo`；`08` 中的 heap/stack 地址是一次运行的示例。没有多次运行/关闭 ASLR 的对照日志，因此不声称已实测多次随机化。
- **未留档的原始工具输出**：`readelf`、`file`、`nm`、`objdump`、`ldd` 的终端输出未单独保存；相关结构/保护结论来自 ELFScope、GDB 与 exploit 日志，可手动重跑补录。
- **可选未完成项**：`screenshots/` 仍无 PNG；Windows C 语法检查与 PE 干跑只是补充证据。GitHub Actions 已于 2026-12-29 实际运行通过（run `52470602066`）。
- **确定性边界**：`%4919c%1$hn` 依赖 glibc 对位置/顺序参数混用的具体实现，本次 glibc 2.39 实测通过；其它 libc 需另行验证。

## 12. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-12-28 | 建立项目结构、工程契约、验证脚本与 ELFScope；WSL 不可用 → 确定“Windows 先交付 + Linux 待验证”策略 |
| 2026-12-28 | 撰写 Day 01 与第 1–8 周学习笔记、研究日志、阅读清单、截图说明；笔记中所有动态结果标注“待 Linux 验证” |
| 2026-12-29 | **WSL 恢复**：Ubuntu 24.04.5 上运行 `bash scripts/verify_linux.sh`，26 项全部通过；生成 `summary.txt` 与 `00`–`15` 日志、`day01-environment.txt`；26 项 PASS 覆盖构建、35 个 Linux 测试、ELFScope、layout、两个 exploit、两个修复版负向检查、3 个 GDB sentinel |
| 2026-12-29 | **发现并修复 pwntools 版本检查 bug**：`pwn.__version__` → `import pwnlib; pwnlib.__version__`；修正 `env_check.sh`/`setup_linux.sh`/`MANUAL_VERIFICATION.md`/`notes/week05`，`00` 日志输出 4.15.1 |
| 2026-12-29 | 更新 `notes/` 全部相关文件与 `screenshots/README.md`：Linux 动态验证改为已实测；ASLR 地址标注示例并替换为最新日志值；`week05` 修正 `pwnlib.__version__`；报告/根 README 已回填 Linux 结果 |
| 2026-12-29 | 保留诚实边界：`screenshots/` 无 PNG、`verify_linux.sh` 仅一次 layout 运行、负向检查只证明给定 payload、Windows PE 仅补充 |
| 2026-12-29 | 仓库推送至 GitHub（公开 `1nk112/Binary-Security-Lab`）；首次 GitHub Actions run `52470602066` 完成，`windows-tool` 与 `linux-lab` 均 success；Linux artifact 的 `summary.txt` 记录 26/0（`2026-12-29T07:12:06Z`） |

## 13. 日志维护模板

以后每周结束时，建议按下面的最小模板追加一条记录（保持证据可追溯）：

```markdown
## YYYY-MM-DD：第 N 周复盘

- 实际投入时间：__ 小时
- 研究问题：
- 做的实验/命令：
- 观察到的真实结果（附 evidence 路径/行号）：
- 与预期不一致的地方及原因：
- 产出/修改：
- 风险/未解决问题：
- 下一步：
```

> 如果某一步失败，也请记录失败的命令、完整错误行和排查过程——失败记录同样是研究过程的一部分，比“只留下成功结果”更有价值。
