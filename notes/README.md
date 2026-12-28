# 学习笔记索引

本目录是 **ELF Binary Vulnerability Analysis & Verification Lab** 的 8 周学习笔记与过程记录，对应 ChatGPT 分享会话中确定的方案：综合型项目、科研型研究、每周 10–15 小时、共 8 周。

- 正式研究报告在 [`reports/`](../reports/)。
- 工程契约（目录、编译选项、CLI、实验设计）在 [`docs/architecture.md`](../docs/architecture.md)。
- WSL 恢复后的操作手册在 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)。
- 证据与截图规则见 [`screenshots/README.md`](../screenshots/README.md) 和 [`reports/evidence/`](../reports/evidence/)。

> **阅读前必看：当前验证状态（2026-12-28）**
>
> - **Linux 动态实验尚未执行**：本机 WSL2 Ubuntu 24.04 的 VM 卡死，`wsl --shutdown`、`wsl -l -v` 均超时，当前会话没有管理员权限。C 编译、GCC 保护机制实测、GDB 调试、栈溢出与格式化字符串 Exploit、修复版本验证都还没有在 Linux 上跑过。
> - **Windows 可运行部分**：纯 Python 的 `elfscope` 工具及单元测试可以在 Windows 上运行；证据文件记录了 35 个 unittest 以及真实样本的 `inventory`/`security` CLI 运行（样本中包含 ELF32 大端 SPARC 等非 x86-64 文件）；**Windows 单元测试结果以 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt) 为准**。本目录不重复抄写测试结论，以证据文件为准。
> - **Windows 辅助干跑（非 Linux）**：用 MinGW PE 目标与 Windows GDB 8.3.1 检查 GDB 脚本的控制流与 sentinel，记录见 [`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)。它不是 Linux 目标/ABI 验证。
> - **不编造结果**：笔记中任何尚未在 Linux 上观察到的输出、偏移、寄存器值、保护矩阵，都明确标注“预期”“设计值”或“待 Linux 验证”。
> - 待 WSL 恢复后，先跑 `bash scripts/verify_linux.sh`，再以 `reports/evidence/linux/summary.txt` 和对应 `.log` 更新本目录与报告中的待验证标记。

## 文件导航

| 文件 | 对应阶段 | 主题 | 你会学到 |
|---|---|---|---|
| [`day01-environment.md`](day01-environment.md) | Day 01 | 项目初始化与环境检查 | ChatGPT Day 01 的三项任务、目录语义、WSL 现状与恢复、`env_check.sh` 用法 |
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
3. **动手复现（约 4–6 小时）**：在 Linux 环境（WSL 恢复后）从仓库根目录执行命令，把真实输出保存下来。实验脚本默认从仓库根目录运行，脚本自身会定位根目录。
4. **记录与复盘（约 2–3 小时）**：把命令、实际结果、异常和修正写进 `research-log.md`；若与设计不一致，优先改报告与 README，并同步 `docs/architecture.md`。

阅读时的三条约定：

- 文中的命令除非特别说明，都从仓库根目录执行（`Binary-Security-Lab/`）。
- 代码块中的输出若没有实际证据支撑，会标注“预期”或“待 Linux 验证”；**实际结果出来后，用证据替换预期，而不是反过来**。
- 所有实验只针对本仓库自建目标，在本机隔离进程中运行。不要把这些编译选项、payload 或脚本用于真实服务、第三方程序或公网目标。

## 每周目标与完成状态

| 周次 | 研究目标 | 主要产出 | 当前状态 |
|---|---|---|---|
| Day 01 | 搭好目录、确认工具、建立研究记录 | 目录结构、README、`notes/research-log.md`、环境检查脚本 | 目录与文档就绪；Linux 环境检查待执行 |
| 第 1 周 | 理解 ELF 如何描述一个可执行文件 | 本笔记 + 用 `readelf`/`elfscope` 观察 ELF | 笔记就绪；Linux 实测待执行 |
| 第 2 周 | 理解进程地址空间与 C 对象位置 | `src/memory_layout/layout_demo.c`、运行记录 | 代码就绪；Linux 运行待执行 |
| 第 3 周 | 解释“过长输入为何破坏返回地址” | `src/stack_overflow/{vulnerable,fixed}.c` | 代码与脚本就绪；Linux 编译与运行待执行；Windows PE 干跑已确认 saved-RIP 槽与 `ret` 崩溃点（非 Linux 验证） |
| 第 4 周 | 用 GDB/反汇编确认偏移与栈帧 | `experiments/stack_overflow/gdb/`、`experiments/format_string/gdb/` | 脚本与输入就绪；Windows PE GDB 干跑完成（非 Linux 验证）；Linux GDB 证据待执行 |
| 第 5 周 | 写出可靠的本地 ret2win 并验证修复 | `experiments/stack_overflow/exploit.py`、`check_fixed.py` | 脚本就绪；运行待执行 |
| 第 6 周 | 用格式化字符串漏洞完成泄露与受控写入 | `src/format_string/`、`experiments/format_string/` | 代码与脚本就绪；运行待执行 |
| 第 7 周 | 用工具自动收集 ELF 信息与保护机制 | `tools/elfscope/`、`tests/test_elfscope.py`、`tests/elf_fixtures.py`、`tools/README.md` | Windows 上可运行；结果以 `reports/evidence/windows-tool-verification.txt` 为准；Linux 测试待执行 |
| 第 8 周 | 对比缓解措施并验证修复是否有效 | 保护矩阵、修复验证、研究报告 | 分析框架与脚本就绪；Linux 证据待补 |

> 这张表描述的是仓库交付状态，不是“学习者已经完成 8 周学习”的证明。待 WSL 恢复并实际跑通后，请在 `research-log.md` 中记录真实日期、命令、输出和修正。

## 证据链条

- **主证据**：`reports/evidence/` 下的真实终端日志。Linux 一键验证生成 `reports/evidence/linux/summary.txt` 和每一步的 `.log`；Day 01 环境检查生成 `reports/evidence/day01-environment.txt`。
- **Windows 证据**：`reports/evidence/windows-tool-verification.txt`（ELFScope 单元测试与真实样本 CLI）；`reports/evidence/windows-gdb-pe-dryrun.txt`（MinGW PE 目标上的 GDB 干跑，非 Linux 验证）；`reports/evidence/windows-c-syntax-check.txt`（5 个 C 源文件的 TDM-GCC 语法检查，非 Linux 构建）。
- **截图**：可选，只作展示；没有真实截图时 `screenshots/` 保持为空或不放图，不使用合成、拼接或伪造的截图。具体要求见 [`screenshots/README.md`](../screenshots/README.md)。
- **验证命令**：`bash scripts/verify_linux.sh`（Linux/WSL）；`py -3 -m unittest discover -s tests -v`（Windows，ELFScope 单元测试，遵循 `docs/architecture.md`；运行结果以 Windows 证据文件为准）。
