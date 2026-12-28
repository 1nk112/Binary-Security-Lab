# 研究日志（Research Log）

本文件按 **Research Question → 方法 → 产出 → 状态 → 下一步** 记录“ELF Binary Vulnerability Analysis & Verification Lab”的研究过程，覆盖 Day 01 和 8 周主线。

> **日志约定（请先读）**
>
> - 本日志区分“**仓库交付状态**”和“**学习进度**”。当前仓库内容按 8 周研究计划组织，但工程交付是在 2026-12-28 一次性完成的；因此每节的“学习日期”留给你按自己的 10–15 小时/周节奏填写，不要把本日志误读成“已经用 8 周做了这些实验”。
> - 状态标签：
>   - `已交付`：文件/脚本已在仓库中，可供使用；
>   - `Windows 结果（以证据为准）`：Windows 上实际运行的内容，包括纯 Python ELFScope 的测试/CLI（[`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt)），以及 **MinGW PE 目标上的 GDB 干跑**（[`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)：`inspect_overflow`/`inspect_frame` 输出 sentinel、exit 0；`inspect_vprintf` 因 Windows x64 的 `va_list` 布局不同无 sentinel；`quit 1` 退出码由单独冒烟脚本验证）。这些都不是 Linux 目标/ABI 的验证；
>   - `待 Linux 验证`：需要 WSL/Ubuntu 上的 gcc、GDB、pwntools 与真实 ELF，**目前尚未执行**；
>   - `待学习`：学习动作尚未发生。
> - 当前环境状态（2026-12-28）：WSL2 Ubuntu 24.04 的 VM 卡死，`wsl --shutdown`、`wsl -l -v` 超时，当前会话没有管理员权限；用户选择先交付 Windows 可运行部分和手工 Linux 验证步骤。恢复步骤见 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)。
> - **禁止编造**：任何未实际运行的命令输出、GDB 寄存器值、保护矩阵、测试结果，都标记为“预期/待 Linux 验证”；真实结果产生后，用证据替换预期。
> - Windows 上 ELFScope 的测试结论一律以证据为准：**Windows 单元测试结果以 `reports/evidence/windows-tool-verification.txt` 为准**，本日志不重复抄写测试结论。

## 0. 8 周研究问题链

| 阶段 | 研究问题 | 主要方法 | 交付/证据 | 当前状态 |
|---|---|---|---|---|
| Day 01 | 项目如何初始化？本机能否作为 Linux 漏洞实验环境？ | 目录初始化、环境检查、建立研究记录 | 仓库结构、`scripts/env_check.sh`、本日志 | 仓库已建；Linux 检查待执行 |
| 第 1 周 | 一个 ELF 文件如何被加载并运行？ | 读 ELF 规范；用 `readelf`/ELFScope 观察 Header/Phdr/Shdr/符号/动态段 | 笔记、5 个目标的 ELF 观察 | 笔记与工具就绪；Linux 观察待执行 |
| 第 2 周 | 进程运行时，代码、数据、堆、栈各在哪里？ | 运行 `layout_demo`；对照 `nm`/`readelf` 与 ASLR | 地址观测记录、内存布局笔记 | 源码就绪；运行待执行 |
| 第 3 周 | 过长输入为什么会破坏栈并改写返回地址？ | 源码分析、栈帧推导、最小崩溃输入 | 漏洞版/修复版源码、偏移设计 | 源码/脚本就绪；Linux 编译/GDB 待执行；Windows PE 干跑已确认 saved-RIP 槽 |
| 第 4 周 | 如何用 GDB/反汇编证明偏移与崩溃原因？ | GDB 脚本、断点、寄存器/栈观察、`objdump` | GDB 脚本与日志 | 脚本/输入夹具就绪；Windows PE 干跑完成；Linux 执行待 |
| 第 5 周 | 如何把偏移变成可靠的控制流劫持，并验证修复？ | ret2win、`ret` 对齐、pwntools、修复版同 payload 回归 | `exploit.py`、`check_fixed.py`、证据 | 待 Linux 运行 |
| 第 6 周 | 格式化字符串为何在保护齐全时仍能泄露/写入？ | `%1$p` 泄露、`%4919c%1$hn` 写入、PIE 符号验算、对照修复版 | 第二类漏洞样本、Exploit、修复验证 | 源码/脚本已就绪；运行待 Linux |
| 第 7 周 | 如何把 ELF/保护分析自动化、可测试、可复现？ | 纯标准库实现、合成 ELF 夹具、CLI/JSON、对照 `readelf` | `tools/elfscope/`、`tests/`、`tools/README.md` | 已实现；Windows 结果见证据文件；Linux 实测待执行 |
| 第 8 周 | 各缓解措施到底挡住了什么？如何证明修复有效？ | 保护矩阵、攻击路径对照、根因 vs 纵深防御、修复验证 | 保护矩阵、修复验证、研究报告 | 分析框架就绪；Linux 证据待补 |

## 1. Day 01：项目初始化与环境检查

- **学习日期**：2026-12-28（项目启动；后续学习日期待填）
- **Research Question**：按照 ChatGPT 分享的 8 周计划，Day 01 的三项任务（建立项目目录、检查 Linux 开发环境、确认后续研究需要的工具）在当前环境下如何落地？如果 Linux 环境暂时不可用，怎样保证后续验证不被伪造？
- **方法**：
  1. 还原 ChatGPT 分享会话《二进制漏洞项目建议》中的 Day 01 要求（三任务、Step 1–3、6 项验收标准，见 [`day01-environment.md`](day01-environment.md)）。
  2. 在 Windows 工作区建立项目骨架，并按 `docs/architecture.md` 扩展 `docs/`、`scripts/`、`tests/`、`screenshots/`、`.github/`。
  3. 编写 `scripts/env_check.sh`（只检查不安装）与 `scripts/setup_linux.sh`；把环境检查与证据采集设计成可重复执行。
  4. 尝试进入 WSL 检查环境；发现 WSL VM 卡死、无管理员权限，记录故障现象。
  5. 与用户确认策略：先交付 Windows 可运行部分与手动 Linux 验证步骤；所有动态实验标注待验证。
- **产出**：
  - 目录与工程契约：`docs/architecture.md`、`Makefile`、`requirements.txt`、`.gitignore`、`.gitattributes`。
  - 环境脚本：`scripts/env_check.sh`、`scripts/setup_linux.sh`；后续由 `scripts/verify_linux.sh` 统一调用。
  - 文档：根目录 `README.md`（项目总览与验证状态）、`MANUAL_VERIFICATION.md`、[`day01-environment.md`](day01-environment.md)、本日志。
  - Windows 工具测试证据：[`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt)（已落盘；记录 35 个 unittest 与真实样本 `inventory`/`security` CLI 运行，其中含 ELF32 大端 SPARC 等真实文件；**Windows 单元测试结果以该文件为准**）。
  - Windows GDB 干跑证据：[`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)（MinGW PE 目标，非 Linux 验证）；Windows C 语法检查证据：[`reports/evidence/windows-c-syntax-check.txt`](../reports/evidence/windows-c-syntax-check.txt)（5 个源文件，非 Linux 构建）。
- **状态**：
  - `已交付`：目录结构、Day 01 文档、环境检查脚本。
  - `Windows 结果（以证据为准）`：ELFScope 单元测试与真实样本 CLI 的 Windows 运行记录，见证据文件。
  - `待 Linux 验证`：`uname -m`、gcc/python3/gdb/readelf 版本、ASLR 值、pwntools 可导入性、`reports/evidence/day01-environment.txt` 的生成。
  - `待学习`：由学习者按 Day 01 清单实际运行并把输出回填。
- **异常与决策**：
  - WSL 卡死：`wsl --status` 最初可用，启动 Ubuntu-24.04 后 `wsl -l -v`/`wsl --shutdown`/`wsl --terminate` 超时；`vmmemWSL` 存在但几乎不活动；主机内存紧张（约 15.2 GB 总量、可用约 2.4 GB；`.wslconfig` 为 `memory=8GB`、`processors=16`）；无管理员权限处理 WSL 服务。
  - 决策：**不等待 WSL**，不尝试绕过/伪造；把 Windows 可完成部分先做完，Linux 侧以脚本 + 手动步骤交付。后续如 WSL 恢复，按 `MANUAL_VERIFICATION.md` 执行。
  - 与原计划的偏差：原计划在 `~/Binary-Security-Lab` 建仓库并要求截图；实际仓库位于 `D:\develop\dsh\PROGRAM\Binary-Security-Lab`（WSL 中 `/mnt/d/...`），并以文本证据为主、截图为可选。
- **下一步**：恢复 WSL 后执行 `bash scripts/env_check.sh`、`bash scripts/setup_linux.sh`（如需）、`bash scripts/verify_linux.sh`；把真实结果替换本日志中的“待 Linux 验证”。

## 2. 第 1 周：环境搭建、ELF 基础

- **学习日期**：待填
- **Research Question**：ELF 由哪些结构组成？内核/动态链接器如何借助 Header、Program Header、`.dynamic` 和符号表把程序加载运行？
- **方法**：
  - 阅读 ELF Header、Program Header、Section Header、符号表、动态段的结构（`week01-elf-basics.md` 第 2–8 节）。
  - 用 `readelf -h/-lW/-SW/-sW/-dW/-n`、`file`、`nm` 观察 `build/` 中的目标；与 ELFScope `info/security` 输出对照。
  - 用 `objdump -d -M intel` 做静态反汇编，为第 4 周做准备。
  - 重点确认：`e_type`、`e_entry`、`PT_INTERP`、`PT_GNU_STACK`、`PT_GNU_RELRO`、`DT_NEEDED`、`BIND_NOW`、`win` 与 `g_authorized` 的符号值。
- **产出**：[`week01-elf-basics.md`](week01-elf-basics.md)；运行命令清单（笔记第 3–9 节）。
- **状态**：
  - `已交付`：笔记、Makefile 与 ELFScope 的 `info/security` 功能。
  - `待 Linux 验证`：五个目标的真实 `readelf`/ELFScope 输出、保护矩阵、`win`/`g_authorized` 符号值。
  - `Windows 结果（以证据为准）`：ELFScope 的 Windows 测试结果（35 个 unittest + 真实样本 CLI，含 ELF32 大端 SPARC），见 `reports/evidence/windows-tool-verification.txt`；本日志不抄写测试结论。
  - `待学习`：手写 ELF 观察记录与自测题。
- **预期与风险**：预期 `stack_overflow/vulnerable` 为 `ET_EXEC`、`GNU_STACK=RWE`、无 `GNU_RELRO`；`fixed` 为带解释器的 `ET_DYN`、`GNU_STACK=RW`、有 `GNU_RELRO` 与 `BIND_NOW`。这些是设计推断，待实测；若 GCC/链接器行为不同，记录差异。
- **下一步**：Linux 上 `make all` 后逐条执行笔记中的命令；把实际输出与预期不一致处记入本日志。

## 3. 第 2 周：C 程序与内存布局

- **学习日期**：待填
- **Research Question**：`main`、`g_rodata`、`g_data`、`g_bss`、`malloc` 返回的堆块、栈上局部变量分别位于哪里？ASLR 让哪些地址变化？
- **方法**：
  - 阅读 `src/memory_layout/layout_demo.c`，把源码变量与 `.text`/`.rodata`/`.data`/`.bss`/heap/stack 对应。
  - 用 `nm`、`readelf -sW/-SW`、`objdump -s -j .data` 确认静态位置；运行程序多次，记录 6 个地址。
  - 读取 `/proc/sys/kernel/randomize_va_space`；可选在 GDB 中用 `info proc mappings` 观察区间。
  - 结合 CS:APP 第 3、9 章理解栈增长、堆增长、虚拟内存与地址空间。
- **产出**：[`week02-memory-layout.md`](week02-memory-layout.md)；`experiments/memory_layout/{README.md}`、源码与输入；运行记录模板（笔记第 9 节）。
- **状态**：
  - `已交付`：`layout_demo.c`、笔记。
  - `待 Linux 验证`：程序编译/运行输出、地址相对顺序、ASLR 下堆/栈的变化、操作数小端表示。
  - `待学习`：记录并用区间而非固定值描述地址。
- **预期与风险**：非 PIE 的代码/全局变量地址稳定（常见 `0x40xxxx`），堆/栈随 ASLR 变化；`g_data=0x1122334455667788` 在 `.data` 中以 `88 77 66 55 44 33 22 11` 存放。具体以运行结果为准。
- **下一步**：把三次运行的观察写入本日志；进入第 3 周。

## 4. 第 3 周：栈溢出漏洞研究

- **学习日期**：待填
- **Research Question**：`read(STDIN_FILENO, name, 256)` 写入 64 字节的 `name` 时，为什么能改写 saved RBP 与 saved RIP？最小崩溃输入是什么？
- **方法**：
  - 阅读 `src/stack_overflow/vulnerable.c`（`handle_input`、`win`、`read`、`printf`）与 `fixed.c`（`fgets`、`strcspn`、`printf` 长度）。
  - 推导 `handle_input` 栈帧：`name` 在 `rbp-0x40`，saved RBP 在 `rbp`，saved RIP 在 `rbp+8`；设计偏移 72。
  - 准备最小崩溃输入 `A*72 + B*8`（`experiments/stack_overflow/gdb/overflow_input.bin`）。
  - 在 Linux 上编译、喂入正常输入与崩溃输入，比较 vulnerable 与 fixed；用 GDB 验证偏移（第 4 周）。
- **产出**：`src/stack_overflow/{vulnerable,fixed}.c`；[`week03-stack-overflow.md`](week03-stack-overflow.md)；GDB 输入文件。
- **状态**：
  - `已交付`：两版源码、笔记、`overflow_input.bin`（80 字节，A×72+B×8）、`safe_input.txt`（`Alice\n`）。
  - `待 Linux 验证`：编译、正常/崩溃行为、偏移确实为 72、`SIGSEGV`；崩溃时 `$rip` 预期停在 `ret`，saved-RIP 槽为 `0x4242424242424242`（Windows PE 干跑已确认后者与 `ret` 停顿，Linux 仍待实测）。
  - `待学习`：自己画栈帧图、解释“为什么是 72”。
- **预期与风险**：
  - 预期 `vulnerable` 的 80 字节输入触发 `SIGSEGV`；`fixed` 只读 63 字节并正常退出。
  - 偏移 72 依赖编译选项与编译器；若实测不同，以 GDB 为准，并用 `--offset`（第 5 周）。
  - `vulnerable` 的 `read` 不补 NUL，`%s` 可能读超缓冲区；这是观察到的行为，不应误判为另一个独立漏洞。
- **下一步**：GDB 验证偏移与崩溃；把实际 `info registers`/`x/` 输出记录进日志。

## 5. 第 4 周：GDB 与汇编逆向分析

- **学习日期**：待填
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
  - `待 Linux 验证`：Linux 目标上的脚本实际运行与三个 sentinel（完整行 `=== GDB_EVIDENCE_OK: stack_overflow ===`、`=== GDB_EVIDENCE_OK: stack_frame ===`、`=== GDB_EVIDENCE_OK: format_string ===`；`verify_linux.sh` 匹配前缀）、偏移 72、崩溃时寄存器值，以及 `inspect_vprintf.gdb` 的 SysV `va_list` 检查。
  - `待学习`：交互式 GDB 手动复现。
- **预期与风险**：
  - 预期 Linux 距离 `0x48`；崩溃时 saved-RIP 槽为 `0x4242...`，`$rip` 停在 `ret`；`bt` 可能不完整。
  - GDB 版本/插件（pwndbg/GEF）可能改变输出格式；证据脚本应依赖基础命令与 sentinel，必要时用 `gdb -nx`。
  - PIE 程序在 GDB 下可能提示无法关闭 ASLR；不影响符号断点。
- **下一步**：运行脚本并核对 sentinel；如与预期不符，交互式复现并记录原因。

## 6. 第 5 周：漏洞验证与 Exploit

- **学习日期**：待填
- **Research Question**：如何构造 ret2win payload，处理栈对齐，使控制流可靠地进入 `win()` 并拿到本地 shell？同一 payload 对修复版是否无效？
- **方法**：
  - 读 `experiments/stack_overflow/exploit.py`：用 `ELF` 取 `win`，用 `ROP` 找 `ret` gadget，构造 `b"A"*offset + p64(ret) + p64(win)`（默认 72）；支持 `--offset`（72–240）与 `--timeout`。
  - 用 `process()` 本地启动；等 `Enter your name: `；发送 payload（不加换行）；等完整 WIN 标记；向 shell 发送 `echo PWNED_BY_RET2WIN; id; cat experiments/stack_overflow/flag.txt; exit`。
  - 读 `check_fixed.py`：把同一 payload（从漏洞版取 `win`/`ret` 地址）加换行发给修复版，确认退出码 0、输出有问候语、没有 `WIN`/shell/flag，且 `(name length: N bytes)` 的 N ≤ 63。
  - 运行 `exploit.py`（默认、`--offset`）、`check_fixed.py`；必要时用 GDB 观察 `ret` 对齐。
- **产出**：[`week05-exploit-pwntools.md`](week05-exploit-pwntools.md)；`experiments/stack_overflow/{exploit.py,check_fixed.py,README.md,flag.txt}`、GDB 输入夹具。
- **状态**：
  - `已交付`：笔记、两份脚本、flag 与 README 已核对；README 的负对照边界与 Windows PE 干跑说明和当前口径一致。
  - `待 Linux 验证`：`WIN` 标记、`PWNED_BY_RET2WIN`、`id`、`FLAG{stack_overflow_lab_local_only}`、退出码；修复版无劫持。
  - `待学习`：自己解释每个 payload 字段与对齐原因。
- **预期与风险**：
  - 预期 vulnerable 成功、fixed 失败且正常退出；`verify_linux.sh` 步骤 09/10 断言 `PWNED_BY_RET2WIN` 与 flag 的出现/缺失。
  - 风险：`ret` 对齐、偏移、`read` 部分读取、pwntools 版本；失败时先 GDB 确认控制流。
  - 若 GCC 变更导致偏移不同，用 `--offset` 并记录；不要修改源码去凑 72。
- **下一步**：实跑并记录真实输出；修复版检查若失败，查看是否因 Canary abort（那说明根因修复失效，需排查）。

## 7. 第 6 周：格式化字符串漏洞

- **学习日期**：待填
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
  - `待 Linux 验证`：泄露地址与 PIE 基址、`Access granted`、flag、修复版拒绝、`%n` 未被 FORTIFY 拦截。
  - `待学习`：手动 `echo '%1$p' | ...` 与 `echo '%4919c%1$hn' | ...` 观察。
- **预期与风险**：
  - 预期 `%1$p` 打印 `&g_authorized` 的运行时地址（`0x55...`/`0x56...` 一类，随 PIE/ASLR 变化）；`%4919c%1$hn` 触发授权。
  - 风险：`%4919c%1$hn` 是“顺序参数 + 位置参数”的混合写法，POSIX 上不够严谨；若 glibc/其它 libc 行为异常，尝试 `%1$4919c%1$hn` 并记录。此处以 `docs/architecture.md` 契约为准。
  - `%hn` vs `%n`：本实验用 `%hn` 只写 2 字节；`%n` 实际写 4 字节（`int`），`%ln` 写 8 字节——报告里不要把 `%n` 说成“写 8 字节”。（该措辞差异已由 Lead 修订 `docs/architecture.md`，见 11.2。）
  - 实验边界：本实验是“通过程序传入指针的受控写”，**不是**任意地址写；报告中必须说明。
- **下一步**：运行 Exploit 与修复检查；记录真实泄露地址、PIE 基址、`g_authorized` 值。

## 8. 第 7 周：ELF 自动化分析工具

- **学习日期**：待填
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
  - `待 Linux 验证`：真实目标的 `info/security/compare/inventory` 输出与保护矩阵。
  - `待学习`：读测试、自己加一个合成 ELF 用例或新检查项。
- **预期与风险**：
  - 预期 5 个目标的保护矩阵与 `MANUAL_VERIFICATION.md` 第 4.1 节一致；FORTIFY 为符号启发式，可能因优化而显示 disabled；以实测为准。
  - 预期 `compare` 中栈目标多项不同、格式化字符串目标仅 FORTIFY 差异显著。
  - 工具的 JSON 字段、测试命令、退出码以 `tools/README.md`/源码为准；如与笔记不一致，以最终代码为准。
- **下一步**：读 Windows 证据文件并记录实际测试结果；Linux 上核对真实矩阵与差异。

## 9. 第 8 周：安全修复与总结

- **学习日期**：待填
- **Research Question**：Canary/NX/PIE/RELRO/FORTIFY 各自保护什么？修复版为什么能阻止同一 payload？怎样设计“修复有效”的验证？
- **方法**：
  - 对照 Makefile 编译矩阵理解每个选项；把 ELFScope 的保护矩阵与攻击路径对应（[`week08-mitigations.md`](week08-mitigations.md) 第 2–5 节）。
  - 根因修复 vs 纵深防御：`fgets` / 字面量格式串是根因；Canary/PIE/NX/RELRO/FORTIFY 是后备。
  - 修复验证：同一 payload 在 vulnerable 成功、在 fixed 不成功且进程正常退出；`elfscope compare`；源码/编译选项审查；`verify_linux.sh` 全流程。
  - 讨论残余风险与局限，整理到研究报告。
- **产出**：[`week08-mitigations.md`](week08-mitigations.md)；保护矩阵与修复验证结论；`reports/*.md`（由项目组维护）。
- **状态**：
  - `已交付`：分析框架、笔记、验证脚本。
  - `待 Linux 验证`：真实保护矩阵、`check_fixed.py` 结果、`summary.txt` 的 `RESULT: PASS`、完整修复验证。
  - `待学习`：用自己的话回答“为什么 format vulnerable 保护全开仍失败”、“为什么修复版无 WIN 还要检查正常退出”。
- **预期与风险**：
  - 预期 5 个目标的保护矩阵见第 8 周笔记第 4 节；`stack_overflow/fixed` 能拒绝同一 ret2win payload，`format_string/fixed` 能拒绝两个格式串 probe。
  - 风险：如果修复版因 Canary abort 而“没有 WIN”，不能算修复成功；`check_fixed.py` 需验证正常退出。
  - 有界输入修复但保留 `win()`：要说明这是教学对照，真实程序应移除此类功能。
- **下一步**：完成 Linux 证据回填与研究报告中“待 Linux 验证”的更新；可选的截图与扩展阅读。

## 10. 关键设计决策记录

| 日期 | 决策 | 理由 | 影响/待验证 |
|---|---|---|---|
| 2026-12-28 | Linux 动态实验先不执行，交付 Windows 可运行部分 + 手动 Linux 验证步骤 | WSL VM 卡死、无管理员权限；不阻塞整体交付 | 所有 Linux 内容标“待 Linux 验证”；`verify_linux.sh` 一键补证 |
| 2026-12-28 | 初始证据以终端日志为主，截图为可选 | 文本日志可复现、可 diff、不伪造；截图易被合成且不是必需 | 证据目录 `reports/evidence/`；`screenshots/README.md` 规定真实采集 |
| 2026-12-28 | 栈实验设计偏移 72，ret2win 使用 `ret` gadget | 64 字节 buffer + 8 字节 saved RBP；对齐 ABI | 待 Linux 上 GDB 确认；支持 `--offset` |
| 2026-12-28 | 栈修复版用 `fgets`，保留 `win` 仅作对照 | 根因修复输入边界；同一 payload 可对照 | 需验证修复版正常退出、无劫持 |
| 2026-12-28 | 格式化字符串实验采用 `show_banner(input, &g_authorized)` → `vprintf`，而非把目标地址放到栈上猜偏移 | 参数位置确定、教学清晰、聚焦“输入当格式串”的本质 | 限制：受控写、非任意地址写；报告必须说明 |
| 2026-12-28 | `format_string/vulnerable` 保留 PIE/Canary/NX/Full RELRO，但关闭 FORTIFY | 说明保护齐全≠安全；FORTIFY 的 `%n` 限制会掩盖漏洞 | 源码 `#error` 守卫；修复版开启 FORTIFY |
| 2026-12-28 | ELFScope 纯标准库、Windows 可测；JSON 稳定输出 | 便于当前 Windows 环境验证；离线可用；报告可引用 | 启发式检测（符号/段）不等于反汇编证明 |
| 2026-12-28 | `exploit.py` 仅本地 `process()`，不使用远程 | 安全边界：本地自建目标 | 安全审查；`check_fixed` 带超时 |
| 2026-12-28 | 修复验证同时要求“vulnerable 成功 / fixed 失败 / fixed 正常退出” | 防止把“攻击脚本坏”或“崩溃但没 shell”误判为修复有效 | `check_fixed.py` 与 `verify_linux.sh` 断言 |
| 2026-12-28 | 保留 `notes/` 待验证标记，不用推测替代结果 | 科研诚信 | WSL 恢复后逐项替换 |

## 11. 开放问题与待补清单

### 11.1 待 Linux 验证（WSL 恢复后）

- [ ] `bash scripts/env_check.sh` 成功生成 `reports/evidence/day01-environment.txt`：uname/架构、gcc/gdb/make/python3/readelf 版本、ASLR、pwntools。
- [ ] `make clean all` 成功构建 5 个目标（无警告或记录警告原因）。
- [ ] 实测 `handle_input` 的 saved RIP 偏移（预期 72）；GDB 脚本输出与 sentinel。
- [ ] 栈 Exploit 成功（`WIN`、`PWNED_BY_RET2WIN`、flag、退出码 0）；修复版无劫持且正常退出。
- [ ] 格式化字符串 Exploit 成功（`Access granted`、flag）；修复版拒绝；泄露/PIE 基址验证通过。
- [ ] `elfscope security` 对 5 个目标的实际矩阵；`compare` 差异；`inventory` 对 `build/` 的结果。
- [ ] `elfscope` Linux 单元测试（真实环境）结果。
- [ ] `bash scripts/verify_linux.sh` 输出 `RESULT: PASS`，`summary.txt` 与各 `.log` 生成。
- [ ] 以真实输出更新 `reports/` 中对应报告，移除/修订“待 Linux 验证”标记。
- [ ] （可选）真实终端截图；不伪造。

### 11.2 文档/代码对齐（审计时间：2026-12-28；最终冻结后需再复核一次）

- [x] 核对 `notes/` 中的 GDB 脚本路径、三个 sentinel、flag 文本、提示字符串与输出标记：与 `src/`、`experiments/` 当前落盘版本一致；sentinel 契约已由 Lead 统一为 `stack_overflow` / `stack_frame` / `format_string` 三个前缀。
- [x] 核对 ELFScope 的 `tools/README.md`：CLI 四子命令、`--format`、退出码、JSON 字段、测试命令与局限，第 7 周笔记已按它更新；`tests/` 包含 `test_elfscope.py` 与 `elf_fixtures.py`。
- [x] 核对两个 `exploit.py` 与两个 `check_fixed.py`：栈脚本默认偏移 72、`--offset` 72–240、`--timeout`、仅本地、失败时清晰提示；格式化字符串脚本两次启动（泄露验证 + 写入）、`--skip-leak-check`、字节位置 4920 检查；修复版检查都带超时、退出码 0、无获胜输出校验。
- [x] 核对两个 flag 文件：`experiments/stack_overflow/flag.txt` = `FLAG{stack_overflow_lab_local_only}`、`experiments/format_string/flag.txt` = `FLAG{format_string_lab_local_only}`；两份源码也各自硬编码了相同的占位符，Exploit 与修复检查会读取 flag 文件。
- [x] **`docs/architecture.md` 第 5 节的 `%n` 措辞已修订**：现为“`%1$hn` 只写 2 字节；`%n` 写 4 字节、`%ln` 写 8 字节”，并说明 `%hn` 规范要求 `short *`、本实验传 `unsigned long *` 的受控边界；与第 6 周笔记一致。
- [x] **`docs/architecture.md` 对 format fixed 的描述已修订**：现与源码一致，写明 `printf("You said: %s (length=%zu)\n", input, strlen(input))` 及保留 `__printf_chk` 的原因。
- [x] **`docs/architecture.md` 对 format check_fixed 的描述已修订**：现写明发送 `%1$p` 与 `%4919c%1$hn` 两个 probe、逐字回显、正常退出、只有 `Access denied` 且无 grant/FLAG 文本；与脚本一致（脚本另会读取 `flag.txt` 检查其中真实 flag）。
- [x] **Windows GDB 干跑口径已与 Lead 对齐**：Windows 上有 TDM-GCC 的 GDB 8.3.1；用 MinGW PE 目标实际干跑了三个脚本，实际记录见 [`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)（第 5 节有摘要）。`inspect_vprintf.gdb` 的 SysV `va_list` 检查在 PE 上因 ABI 不同而无 sentinel，仍只能由 Linux 目标验证。
- [x] 核对 `experiments/stack_overflow/README.md` 与 `experiments/format_string/README.md`：均已落盘并核对。`stack_overflow` 版含负对照边界与 Windows PE 干跑说明；`format_string` 版对 `%hn`/`%n`/`%ln` 字节数、类型不匹配与 POSIX/ISO C 边界的说明已与 architecture/notes 对齐。此前反馈的 `static` 代码摘录、`%n` 字节数与 POSIX/ISO C 措辞已由 pwn-lab-dev 修正。
- [x] 核对 `experiments/memory_layout/README.md`：已落盘；预期输出明确标为示例、待 Linux 实测，与 `layout_demo.c`/`week02` 对齐。
- [x] Windows 证据已落盘：`reports/evidence/windows-tool-verification.txt`（35 个 unittest、真实样本 `inventory`/`security`，含 ELF32 大端 SPARC）、`reports/evidence/windows-gdb-pe-dryrun.txt`（MinGW PE GDB 干跑）与 `reports/evidence/windows-c-syntax-check.txt`（5 个 C 源文件的 `-fsyntax-only` 检查，非 Linux 构建）。`notes/` 统一使用“Windows 单元测试结果以 `reports/evidence/windows-tool-verification.txt` 为准”的表述，并明确这些 Windows 运行都不是 Linux 验证；GDB 干跑与语法检查也不等于 Linux 目标验证。
- [x] 根目录 `README.md` 与 `reports/` 已落盘：`README.md`（含 Windows/Linux 验证状态）、`research-report.md`、`stack-overflow-analysis.md`、`format-string-analysis.md`、`mitigation-analysis.md`。`notes/` 中对 `README.md` 与各报告的引用/状态已核对；正式报告中的 Linux 结果仍以 `reports/evidence/linux/` 为准。

### 11.3 已知限制（不作“免责声明”，而是研究结论的一部分）

- 本轮不交付堆漏洞利用（UAF/Double Free 仅作扩展讨论）。
- ELFScope 的保护判定是启发式，不反汇编；FORTIFY 可能因优化/内联而漏检，Canary 依赖导入符号。
- 格式化字符串实验是受控写，不等于任意地址写；PIE 泄露验证不作攻击前提（写入靠程序传入的指针）。
- 修复版保留 `win()` 是教学对照，不是生产建议。
- Windows 上的 GDB 干跑使用 MinGW PE 目标与 Windows x64 ABI，只能检查脚本控制流、sentinel 与部分偏移约定；它不是 Linux ELF/SysV 的动态验证，`inspect_vprintf.gdb` 的 SysV `va_list` 检查尤其只能在 Linux 上验证。
- 当前本机未实际运行 Linux 实验，所有 Linux 动态结论仍待验证。

## 12. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-12-28 | 建立项目结构、工程契约、验证脚本与 ELFScope；WSL 不可用 → 确定“Windows 先交付 + Linux 待验证”策略 |
| 2026-12-28 | 撰写 Day 01 与第 1–8 周学习笔记、研究日志、阅读清单、截图说明；笔记中所有动态结果标注“待 Linux 验证” |
| 待填 | WSL 恢复后：回填实际环境、偏移、GDB 输出、Exploit/修复验证、保护矩阵与 `RESULT: PASS` 证据；更新报告 |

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
