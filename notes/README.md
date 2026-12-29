# 学习笔记索引

本目录是 **ELF Binary Vulnerability Analysis & Verification Lab** 的 8 周学习笔记与过程记录，对应 ChatGPT 分享会话中确定的方案：综合型项目、科研型研究、每周 10–15 小时、共 8 周。

- 正式研究报告在 [`reports/`](../reports/)。
- 工程契约（目录、编译选项、CLI、实验设计）在 [`docs/architecture.md`](../docs/architecture.md)。
- 环境恢复与验证操作手册在 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)（Linux 实测已完成；手册保留手动复现与后续回归步骤）。
- 证据与截图规则见 [`screenshots/README.md`](../screenshots/README.md) 和 [`reports/evidence/`](../reports/evidence/)。

> **阅读前必看：当前验证状态（2026-12-29 更新）**
>
> - **Linux 动态验证已实际执行**：WSL2 Ubuntu 24.04.5 LTS（内核 `6.18.58.1-microsoft-standard-WSL2`，glibc 2.39，GCC 13.3.0，GDB 15.1，pwntools 4.15.1，ASLR=2）于 2026-12-29 运行 `bash scripts/verify_linux.sh`，结果为 **`RESULT: PASS (26 checks passed, 0 failed)`**。构建、ELFScope 测试与 CLI、保护矩阵、栈溢出 Exploit、两个修复版负向检查、格式化字符串 Exploit 与三个 GDB sentinel 都产生了真实证据。总览见 [`reports/evidence/linux/summary.txt`](../reports/evidence/linux/summary.txt)，逐步日志为同目录 `00-environment.log` … `15-gdb-format.log`，Day 01 环境记录见 [`reports/evidence/day01-environment.txt`](../reports/evidence/day01-environment.txt)。
> - **Windows 工具验证（补充）**：证据文件记录了 35 个 unittest 以及真实样本（含 ELF32 大端 SPARC）的 `inventory`/`security` CLI 运行；**Windows 单元测试结果以 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt) 为准**。
> - **Windows 辅助干跑（非 Linux）**：MinGW PE 目标 + Windows GDB 8.3.1 的 GDB 干跑，以及 5 个 C 源文件的 TDM-GCC 语法检查，分别见 [`windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)、[`windows-c-syntax-check.txt`](../reports/evidence/windows-c-syntax-check.txt)。它们是补充证据，不是 Linux 目标/ABI 验证。
> - **GitHub Actions（已实际运行）**：仓库已推送到 GitHub（私有 `1nk112/Binary-Security-Lab`）；run `52470602066` 于 2026-12-29 完成，`windows-tool` 与 `linux-lab` 均 success，Linux artifact 内 `summary.txt` 记录 `passed 26 / failed 0`。这是独立 `ubuntu-latest` runner 的复核，不替代本机 WSL 证据。
> - **仍真实的边界**：`screenshots/` 仍无 PNG；`verify_linux.sh` 的 `layout_demo` 只运行一次（多次 ASLR 观察需手动另做）；Windows PE 结果仅作补充；两个 `check_fixed.py` 只证明给定 payload 在该修复版上未成功；一次 Linux 运行的结果以 `reports/evidence/linux/` 为准。
> - **以证据为准**：笔记中的命令输出凡未特别注明，均来自上述 Linux 证据日志；例子中的具体 ASLR 地址只是当次运行值，不应作为固定地址引用。

## 文件导航

| 文件 | 对应阶段 | 主题 | 你会学到 |
|---|---|---|---|
| [`day01-environment.md`](day01-environment.md) | Day 01 | 项目初始化与环境检查 | ChatGPT Day 01 的三项任务、目录语义、实际环境与 WSL 恢复记录、`env_check.sh` 用法 |
| [`week01-elf-basics.md`](week01-elf-basics.md) | 第 1 周 | 环境搭建、ELF 基础 | ELF Header、Program/Section Header、符号、动态链接、`readelf` |
| [`week02-memory-layout.md`](week02-memory-layout.md) | 第 2 周 | C 程序与内存布局 | 代码/数据/堆/栈、虚拟地址、进程内存映射、ASLR |
| [`week03-stack-overflow.md`](week03-stack-overflow.md) | 第 3 周 | 栈溢出漏洞研究 | 栈帧、调用约定、返回地址覆写、有界输入修复 |
| [`week04-gdb-reverse.md`](week04-gdb-reverse.md) | 第 4 周 | GDB 与汇编逆向 | 反汇编、断点、寄存器、栈观察、GDB 脚本 |
| [`week05-exploit-pwntools.md`](week05-exploit-pwntools.md) | 第 5 周 | 漏洞验证与 Exploit | ret2win、栈对齐、pwntools、固定版本回归验证 |
| [`week06-format-string.md`](week06-format-string.md) | 第 6 周 | 格式化字符串漏洞 | variadic 参数、`%p` 泄露、`%hn` 写入、为什么有保护也会中招 |
| [`week07-elfscope.md`](week07-elfscope.md) | 第 7 周 | ELF 自动化分析工具 | 工具架构、CLI、保护机制判定规则、测试与局限 |
| [`week08-mitigations.md`](week08-mitigations.md) | 第 8 周 | 安全修复与总结 | Canary/NX/PIE/RELRO/FORTIFY、对照实验、修复验证与残余风险 |
| [`research-log.md`](research-log.md) | 全程 | 研究日志 | 按“问题 → 方法 → 产出 → 状态 → 下一步”记录 8 周过程 |
| [`reading-list.md`](reading-list.md) | 全程 | 阅读清单 | ChatGPT 推荐资源 + 经典书籍/论文/手册 |

外部目录：[`experiments/stack_overflow/`](../experiments/stack_overflow/)、[`experiments/format_string/`](../experiments/format_string/)、[`experiments/memory_layout/`](../experiments/memory_layout/)、[`src/`](../src/)、[`tools/`](../tools/)、[`tests/`](../tests/)。

## 怎么使用这些笔记

建议每周把 10–15 小时拆成四块，顺序可按自己的节奏调整：

1. **读概念（约 2–3 小时）**：先读当周笔记，再读 `reading-list.md` 中对应的必读章节。
2. **看代码（约 2 小时）**：打开当周涉及的 `src/`、`experiments/`、`tools/` 文件，先不看结论，自己预测程序行为。
3. **动手复现（约 4–6 小时）**：在 Linux 环境（本项目的 WSL2 Ubuntu 24.04.5 已在 2026-12-29 跑通）从仓库根目录执行命令，把真实输出保存到 `reports/evidence/`。实验脚本默认从仓库根目录运行，脚本自身会定位根目录。
4. **记录与复盘（约 2–3 小时）**：把命令、实际结果、异常和修正写进 `research-log.md`；若与设计不一致，优先改报告与 README，并同步 `docs/architecture.md`。

阅读时的三条约定：

- 文中的命令除非特别说明，都从仓库根目录执行（`Binary-Security-Lab/`）。
- 代码块中引用自真实运行的输出会注明对应证据路径；带“示例/设计值”字样的地址或数值不是固定答案。Linux 实测结果以 `reports/evidence/linux/` 和 `reports/evidence/day01-environment.txt` 为准，**不要用示例反推实测**。
- 所有实验只针对本仓库自建目标，在本机隔离进程中运行。不要把这些编译选项、payload 或脚本用于真实服务、第三方程序或公网目标。

## 每周目标与完成状态

| 周次 | 研究目标 | 主要产出 | 当前状态 |
|---|---|---|---|
| Day 01 | 搭好目录、确认工具、建立研究记录 | 目录结构、README、`notes/research-log.md`、环境检查脚本 | Linux 环境检查已实际执行（`00-environment.log`、`day01-environment.txt`） |
| 第 1 周 | 理解 ELF 如何描述一个可执行文件 | 本笔记 + 用 `readelf`/`elfscope` 观察 ELF | Linux 上的 ELFScope `info`/`security`/`compare`/`inventory` 已完成（03–07 日志）；`readelf` 原始终端输出未单独留档，可手动重跑 |
| 第 2 周 | 理解进程地址空间与 C 对象位置 | `src/memory_layout/layout_demo.c`、运行记录 | `layout_demo` 已在 Linux 实际运行一次（08 日志）；多次运行比较需手动另做 |
| 第 3 周 | 解释“过长输入为何破坏返回地址” | `src/stack_overflow/{vulnerable,fixed}.c` | Linux 构建（含预期 read 溢出警告）、崩溃行为与偏移 72 已实测；Windows PE 干跑为补充 |
| 第 4 周 | 用 GDB/反汇编确认偏移与栈帧 | `experiments/stack_overflow/gdb/`、`experiments/format_string/gdb/` | Linux 三个 GDB sentinel 全部 PASS（13–15 日志）；Windows PE 干跑为补充 |
| 第 5 周 | 写出可靠的本地 ret2win 并验证修复 | `experiments/stack_overflow/exploit.py`、`check_fixed.py` | Linux exploit 成功（WIN/flag）；修复版负向检查 PASS（09/10 日志） |
| 第 6 周 | 用格式化字符串漏洞完成泄露与受控写入 | `src/format_string/`、`experiments/format_string/` | Linux 泄露与写入成功、修复版两个 probe 仅回显并拒绝（11/12 日志） |
| 第 7 周 | 用工具自动收集 ELF 信息与保护机制 | `tools/elfscope/`、`tests/test_elfscope.py`、`tests/elf_fixtures.py`、`tools/README.md` | Linux 35 个 unittest PASS + 真实目标 CLI 输出（02–07 日志）；Windows 证据另存 |
| 第 8 周 | 对比缓解措施并验证修复是否有效 | 保护矩阵、修复验证、研究报告 | 保护矩阵与设计一致，修复验证已完成；残余边界与报告已记录 |

> 这张表描述的是仓库交付与实测状态，不是“学习者已经完成 8 周学习”的证明。2026-12-29 的 Linux 运行记录、命令、输出和修正见 `research-log.md`；真实学习日期仍可由学习者按自己的节奏填写。

## 证据链条

- **主证据**：`reports/evidence/` 下的真实终端日志。2026-12-29 的 Linux 验证生成了 `reports/evidence/linux/summary.txt`（`RESULT: PASS (26 checks passed, 0 failed)`）、`00-environment.log` … `15-gdb-format.log`，以及 `reports/evidence/day01-environment.txt`。
- **Windows 证据**：`reports/evidence/windows-tool-verification.txt`（ELFScope 单元测试与真实样本 CLI）；`reports/evidence/windows-gdb-pe-dryrun.txt`（MinGW PE 目标上的 GDB 干跑，非 Linux 验证）；`reports/evidence/windows-c-syntax-check.txt`（5 个 C 源文件的 TDM-GCC 语法检查，非 Linux 构建）。
- **截图**：可选，只作展示；当前 `screenshots/` 仍无真实 PNG（Linux 文本证据已经齐全），不使用合成、拼接或伪造的截图。具体要求见 [`screenshots/README.md`](../screenshots/README.md)。
- **验证命令**：`bash scripts/verify_linux.sh`（Linux/WSL）；`py -3 -m unittest discover -s tests -v`（Windows，ELFScope 单元测试，遵循 `docs/architecture.md`；运行结果以 Windows 证据文件为准）。
