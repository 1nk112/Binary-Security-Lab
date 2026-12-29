# ELF 二进制漏洞分析与验证实验——研究报告

**日期**：2026-12-29（Linux 实测回填版；初稿 2026-12-28）
**项目**：Binary-Security-Lab（8 周研究型学习项目）  
**性质**：本地、自建教学目标的二进制漏洞原理研究与验证；不是对第三方系统或真实 CVE 的复现。

> **验证状态声明（必读）**
>
> - **Linux x86-64 动态验证已完成（2026-12-29）**：WSL2 Ubuntu 24.04.5 LTS 上 `bash scripts/verify_linux.sh` 得到 **`RESULT: PASS (26 checks passed, 0 failed)`**；覆盖构建、Linux 单元测试、ELFScope 保护矩阵/对比/inventory、内存布局、栈与格式化字符串 exploit、两个修复版负向检查、三个 GDB sentinel。证据：[reports/evidence/linux/summary.txt](evidence/linux/summary.txt) 与 `00`–`15` 步骤日志；环境见 [`day01-environment.txt`](evidence/day01-environment.txt)。
> - **已实际执行（Windows 11 家庭版，build 26300，Python 3.14.6）**：ELFScope 的 35 个单元测试全部通过；ELFScope CLI 对多个真实本地 ELF 样本执行 `inventory`、`security`、`info` 成功（含 ELF32 大端 SPARC、ELF64 S390/RISC-V 样本）。证据：[windows-tool-verification.txt](evidence/windows-tool-verification.txt)。
> - **补充检查（Windows，不是 Linux 构建/验证）**：5 个 C 文件用 TDM-GCC 9.2.0 做了 `-fsyntax-only`（全部 exit 0），证据：[windows-c-syntax-check.txt](evidence/windows-c-syntax-check.txt)；另把两个漏洞版 C 源码编成临时 Windows PE，用 Windows GDB 8.3.1 运行三个 GDB 脚本。两个栈脚本输出 OK sentinel；格式脚本在 MinGW `va_list` 断言处按预期失败、无 sentinel；另验证了 `quit 1` 的退出码。证据：[windows-gdb-pe-dryrun.txt](evidence/windows-gdb-pe-dryrun.txt)。
> - 在 Windows 上**没有**执行 `exploit.py` / `check_fixed.py` 的完整路径（没有 Linux 目标）；这些已由 2026-12-29 的 Linux 运行补足。
> - **GitHub Actions 已实际运行并通过（2026-12-29）**：仓库 `1nk112/Binary-Security-Lab`（公开）的 `Lab Verification` run `52470602066` 中 `windows-tool` 与 `linux-lab` 均为 success；`linux-lab` 的 artifact `linux-verification-evidence` 内的 `summary.txt` 记录 `passed 26 / failed 0`、时间 `2026-12-29T07:12:06Z`。CI 是 `ubuntu-latest` 上的独立复核，不替代本机 WSL 证据。
> - 仍保留的边界：`screenshots/` 没有 PNG；`verify_linux.sh` 只做一次内存布局运行；修复版检查只证明给定 payload 未成功。详见 [`README.md`](../README.md) 与 [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)。

---

## 1. 摘要

本项目按 ChatGPT 分享会话《二进制漏洞项目建议》的 8 周路线，交付一个自包含的 ELF 二进制漏洞分析与验证实验室。它包含五个模块：

1. **ELF 分析**：纯 Python 标准库实现的 `elfscope`，支持 ELF32/ELF64、大小端、Header/Program Header/Section Header、符号表、动态依赖与常见保护检查。
2. **漏洞研究**：栈缓冲区溢出与格式化字符串漏洞的源码、编译矩阵与原理笔记。
3. **逆向分析**：GDB 批处理脚本，对栈帧、返回地址覆盖和 `vprintf` 变参布局做可复现断言。
4. **漏洞验证**：pwntools exploit、纯标准库 `check_fixed.py` 负向对照、标记断言与一次性验证脚本。
5. **安全工具开发**：ELFScope 的 CLI、测试、合成 ELF 夹具和 Markdown/JSON/text 报告。

**当前可核实的结果**：2026-12-29 在 WSL2 Ubuntu 24.04.5 + GCC 13.3.0 + glibc 2.39 + GDB 15.1 + pwntools 4.15.1 上完成 Linux 实测。`verify_linux.sh` 的 26 项检查全部通过：栈溢出 ret2win 读到 flag、格式化字符串 `%hn` 写入成功读到 flag、两个修复版均未被同一 payload 利用、三个 GDB sentinel 全部产生、五个目标的保护矩阵与设计一致；Linux 与 Windows 各 35 个 ELFScope 单元测试通过。仓库已推送到 GitHub（公开）并实际运行 GitHub Actions：run `52470602066` 的 `windows-tool` 与 `linux-lab` 均通过，CI 的 Linux artifact 同样记录 26 / 0。仍缺截图采集；详见第 7 节与第 8.3 节。

**主要设计结论（已由 Linux 实测确认）**：

- 栈实验通过 `char name[64]` + 无界 `read(..., 256)` 覆盖 saved RIP；GCC 13.3.0 下实际偏移为 72 字节，`win()` 启动本地 `/bin/sh`，ret2win 使用额外 `ret` gadget 满足 16 字节栈对齐。
- 格式化字符串实验通过 `show_banner(input, &g_authorized)` 中可控的 `fmt` 和 `vprintf`，以 `%1$p` 泄露 PIE 基址、`%4919c%1$hn` 将 `g_authorized` 写为 `0x1337`。该漏洞在 PIE、NX、Canary、Full RELRO 全开时依然存在，说明**缓解措施不能替代根因修复**。
- 修复采用两个层次：根因修复（有界输入 / 字面量格式串）与加强编译选项；`check_fixed.py` 通过重放相同恶意输入验证修复版不进入成功分支。两个修复版分别有 63 字节截断/拒绝路径的实际输出证据。
- ELFScope 的保护检测是**只读、启发式**的；Linux 实测确认了它对五个真实目标给出的矩阵，但它不能代替反汇编或动态验证，报告和工具 README 已明确列出误判边界。

---

## 2. 研究问题与范围

### 2.1 研究问题

- **RQ1（机制）**：栈缓冲区溢出和格式化字符串漏洞在 x86-64 Linux 的 C 代码、栈帧、调用约定和 ELF 中如何具体表现？哪些字段/指令/寄存器可以作为“已控制程序行为”的证据？
- **RQ2（缓解措施）**：PIE、NX、Stack Canary、RELRO、FORTIFY_SOURCE 各自阻止了什么、为什么阻止不了另一类漏洞？它们与根因修复是什么关系？
- **RQ3（工具）**：一个纯标准库、只读的 ELF 工具能以多高的可信度推断保护机制？哪些结论是可靠的、哪些只是启发式？
- **RQ4（验证方法）**：在环境受限（WSL 临时不可用）且需要诚实记录的情况下，如何设计可复现、可追溯的自动化验证和证据体系，并在环境恢复后完成实测、回填结果？

### 2.2 范围与限制

- 目标平台：**Linux x86-64，GCC + glibc + pwntools**。GDB 证据脚本使用 x86-64 SysV ABI 的 `va_list` 布局和栈帧约定。
- 只研究**本项目自建的、故意保留漏洞的教学目标**，不连接远程主机，不测试第三方系统。
- “真实漏洞”在本项目中指**真实的 C 漏洞模式、真实的编译器/加载器/glibc 行为、真实的利用链**，而不是复刻某个具体 CVE。报告中的 CWE 映射是分类参考，不表示已复现 CVE。
- 不覆盖堆漏洞、内核漏洞、浏览器沙箱、网络服务远程利用、CFI/CET 绕过等方向；这些作为扩展阅读/后续工作。
- Windows 上的 ELFScope 测试和 PE 烟雾测试不能替代 Linux 实测；两者在本报告中分开记录。

### 2.3 工作方法

采用“设计—对照—取证—复核”的闭环：

1. **设计**：对照经典文献与编译器/glibc 文档，确定漏洞机制、修复方式、可观察标记和成功标准。
2. **对照**：每类漏洞都给出 `vulnerable` 与 `fixed` 两个目标；修复版应同时满足“根因修复”和“编译期缓解”。
3. **取证**：使用可重复的命令、GDB sentinel、脚本断言和证据文件；证据必须能回溯到具体命令与退出码。
4. **负向验证**：`check_fixed.py` 不只检查“没有成功标记”，还检查输入被当成数据处理、进程正常退出、无 flag 泄露。
5. **诚实记录**：未执行前明确标注“待执行”；2026-12-29 环境恢复后完成实测并回填，不用静态推测代替运行结果。

---

## 3. 项目产出与目录

| 路径 | 内容 | 当前状态（2026-12-29） |
|---|---|---|
| [`src/stack_overflow/`](../src/stack_overflow/) | 栈溢出漏洞版与修复版 C 源码 | Linux 编译/exploit/GDB 已实测 |
| [`src/format_string/`](../src/format_string/) | 格式化字符串漏洞版与修复版 C 源码 | Linux 编译/exploit/GDB 已实测 |
| [`src/memory_layout/`](../src/memory_layout/) | 进程内存布局演示 | Linux 已编译运行一次 |
| [`experiments/stack_overflow/`](../experiments/stack_overflow/) | ret2win exploit、固定版对照、GDB 脚本、说明、flag | exploit / check_fixed / Linux GDB 全部通过 |
| [`experiments/format_string/`](../experiments/format_string/) | 格式化字符串 exploit、固定版对照、GDB 脚本、说明、flag | exploit / check_fixed / Linux GDB 全部通过 |
| [`experiments/memory_layout/`](../experiments/memory_layout/) | 内存布局实验说明 | 已编写并对齐实测结果 |
| [`tools/elfscope/`](../tools/elfscope/) | ELF 解析、检测、渲染、CLI 实现 | Windows 与 Linux 均实测（各 35 tests） |
| [`tests/`](../tests/) | unittest 与合成 ELF 夹具 | 35 tests 通过（Windows 与 Linux） |
| [`scripts/`](../scripts/) | `env_check.sh`、`setup_linux.sh`、`verify_linux.sh` | 已在 WSL2 Ubuntu 24.04.5 实际执行通过 |
| [`reports/`](../reports/) | 本报告、专题分析、证据 | Windows 与 Linux 证据均已生成 |
| [`notes/`](../notes/) | 8 周笔记、研究日志、Day 01、阅读清单 | 已按实测结果回填 |
| [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Windows unittest + Linux verify CI | 已实际运行通过（run `52470602066`；两个 job success） |
| [`docs/architecture.md`](../docs/architecture.md) | 设计契约（目录、编译矩阵、实验设计、CLI 契约） | 已同步当前实现与实测状态 |
| [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md) | 验证手册（复现 + 2026-12-29 实测记录） | 已完成回填 |
| [`Makefile`](../Makefile) | 构建/测试/验证入口 | Linux 构建已实测通过 |

**经验判定**：仓库当前是“带完整 Windows + Linux 实测证据的可复现工作区”，并已在 GitHub（公开）上通过 CI 独立复核；剩余非核心缺口是截图，而不是 Linux 动态验证。

---

## 4. 8 周路线与交付

| 周次 | 主题 | 主要产出 | 验证状态（2026-12-29） |
|---|---|---|---|
| Day 01 / W1 | 环境与 ELF 基础 | 目录语义、`env_check.sh`、ELFScope 解析器与测试、`week01` 笔记 | Windows 与 Linux 环境/测试均已实测 |
| W2 | C 与内存布局 | `layout_demo`、`week02` 笔记 | Linux 运行一次，实际地址已记录 |
| W3 | 栈溢出研究 | `vulnerable.c`/`fixed.c`、栈帧分析、`week03` | 构建、exploit、fixed 检查、GDB 全部通过 |
| W4 | GDB 与反汇编 | 三个 GDB 脚本、GDB 语法/命令说明、`week04` | 三个 Linux GDB 运行均输出 sentinel；Windows PE 结果保留为补充 |
| W5 | 漏洞验证与 pwntools | `stack_overflow/exploit.py`、`check_fixed.py`、`week05` | ret2win 成功；fixed 未被劫持 |
| W6 | 格式化字符串 | 源码、`exploit.py`、`check_fixed.py`、GDB 脚本、`week06` | 泄露 + `%hn` 写成功；fixed 拒绝；GDB `va_list` 断言通过 |
| W7 | ELF 自动化工具 | `elfscope` CLI、测试、真实样本扫描、`week07` | Linux CLI + 测试通过；Windows 真实样本扫描保留 |
| W8 | 缓解措施与总结 | `docs/architecture.md`、`reports/`、`week08`、验收清单 | 实测保护矩阵与设计一致；26 项验证 PASS |

> 说明：课程内容与代码在一个交付周期内完成，但学习路线按 8 周主题组织；这不等同于已经实际经历了 8 周的学习。2026-12-28 WSL 故障期间先交付 Windows 可运行部分与手动验证脚本；2026-12-29 重启恢复后完成 Linux 实测与回填。

---

## 5. 技术分析摘要

### 5.1 栈缓冲区溢出与 ret2win

漏洞版 `src/stack_overflow/vulnerable.c` 在 `handle_input()` 中把 `read(STDIN_FILENO, name, 256)` 的结果打印出来，而 `name` 只有 64 字节。没有 canary、没有 PIE，并显式启用可执行栈与关闭 RELRO。设计栈帧为：

```text
name[64]       : 64 字节
saved RBP      : 8 字节
saved RIP      : 8 字节
返回地址偏移   = 64 + 8 = 72（0x48）
```

payload 为 `b"A"*72 + p64(ret) + p64(win)`：`ret` gadget 用于把 `rsp` 调整到满足 x86-64 SysV ABI 对函数入口的 16 字节栈对齐要求（callee 入口 `%rsp % 16 == 8`）；然后执行 `win()` 中的 `execl("/bin/sh", "sh", NULL)`。exploit 在本地 shell 中运行 `echo PWNED_BY_RET2WIN; id; cat experiments/stack_overflow/flag.txt; exit`，并检查 stdout 同时含 `PWNED_BY_RET2WIN` 与 flag。修复版用 `fgets(name, sizeof(name), stdin)`；`check_fixed.py` 重放同一 payload，检查退出码 0、无 marker/flag、并核对 `(name length: N bytes)` 中 `N <= 63`。

**Linux 实测（2026-12-29）**：offset 72、ret gadget `0x40101a`、`win()` `0x401216`，payload 88 字节；输出 `[+] WIN: reached win() - spawning local /bin/sh`、`PWNED_BY_RET2WIN`、`uid=1000(yzm)` 和 `FLAG{stack_overflow_lab_local_only}`，进程退出 0。修复版输出 `(name length: 63 bytes)`，无劫持、退出 0。GDB 实际确认 `$rbp - &name = 0x40`、`$rbp + 8 - &name = 0x48`，崩溃时 saved-RIP 槽为 `0x4242424242424242`、`$rip` 停在 `ret`（`0x4012b2`）、`bt` 第 1 帧为该值。Windows PE 的同组观察保留为补充证据，不替代 Linux 结果。详见 [stack-overflow-analysis.md](stack-overflow-analysis.md) 与 [`09`](evidence/linux/09-stack-exploit.log)、[`10`](evidence/linux/10-stack-fixed-check.log)、[`13`](evidence/linux/13-gdb-stack-overflow.log)、[`14`](evidence/linux/14-gdb-stack-frame.log)。

### 5.2 格式化字符串

漏洞版 `show_banner(const char *fmt, ...)` 把调用方的 `&g_authorized` 作为第一个 variadic 参数传入，再调用 `vprintf(fmt, ap)`。因此用户输入既是格式串，又能通过位置参数间接操作 `g_authorized`：

- `%1$p`：打印第一个 variadic 参数（即 `&g_authorized`），泄露 PIE 基址；脚本用 ELF 符号偏移计算 `base`，并与 `/proc/<pid>/maps` 交叉核对。
- `%4919c%1$hn`：`%4919c` 输出 4919 个字符；`%1$hn` 把已输出字符数（0x1337）的**低 16 位**写入 `g_authorized`；随后 `g_authorized == 0x1337`，程序打印 `[+] Access granted.` 与 flag。

该漏洞在 PIE、NX、Canary、Full RELRO 全开的情况下仍然存在：Canary 不会触发（没有栈破坏）；NX 不阻止数据写；RELRO 保护的是 GOT/相关重定位区域，而不是普通全局变量；PIE 只增加地址随机化，而格式串本身提供了泄露。为展示 `%n` 写入，漏洞版必须关闭 FORTIFY（否则带 `_chk` 的 `printf`/`vprintf` 在格式串位于可写内存时会拒绝 `%n` 并中止）。修复版改为固定字面量格式，把输入作为 `%s` 参数，开启 FORTIFY，并输出 `strlen(input)` 以保留真实的 `printf` 调用；Linux 实测在修复版中检测到 `__printf_chk`。

**Linux 实测（2026-12-29）**：`g_authorized` ELF 偏移 `0x4030`；`%1$p` 泄露 `0x63249763b030`、求得 PIE 基址 `0x632497637000`，与 `/proc/<pid>/maps` 一致（地址随 ASLR 变化，仅示例）；`%4919c` 实际输出 4919 字节，`[+] Access granted.` 从字节 4920 开始并读出 `FLAG{format_string_lab_local_only}`；修复版对两个 probe 分别输出 `(length=4)` / `(length=11)`，只走 `[-] Access denied.`，退出 0。GDB 在 `vprintf` 中断，确认 `fmt` 指向 `input[]`，`va_list` 首个变参等于 `&g_authorized`。详见 [`11`](evidence/linux/11-format-exploit.log)、[`12`](evidence/linux/12-format-fixed-check.log)、[`15`](evidence/linux/15-gdb-format.log)。

`%4919c` 与 `%1$hn` 混用 positional 与 non-positional 格式说明符。带 `$` 的位置参数写法本身不是 ISO C 标准的一部分，而是 POSIX 扩展；POSIX 又规定同一格式串中混用位置与非位置转换的行为未定义。本 payload 依赖 glibc 对非定位说明符的顺序参数绑定行为（在本项目的 Linux/glibc 目标上）。该依赖、`%hn` 与 `unsigned long *` 的指针类型不匹配，以及仅依赖低 16 位的适用条件，均在 [format-string-analysis.md](format-string-analysis.md) 和实验 README 中显式记录。Linux 上成功不等于可移植性保证。

### 5.3 缓解措施

| 机制 | 栈实验中的实际状态（2026-12-29） | 格式串实验中的实际状态 | 主要作用与边界 |
|---|---|---|---|
| PIE / ASLR | 关闭（`-fno-pie -no-pie`） | 开启 | 增加地址随机化；格式串可泄露基址，栈实验则通过非 PIE 简化 |
| NX | 关闭（可执行栈） | 开启 | 阻止注入代码执行；不阻止 ret2win 复用已有代码，也不阻止格式串数据写 |
| Stack Canary | 关闭 | 开启 | 检测栈上 canary 被改写；不检测格式化字符串对独立全局变量的写 |
| RELRO | 关闭 | Full RELRO | 保护 GOT 等重定位相关区域；不保护 `.bss` 中的普通变量 |
| FORTIFY_SOURCE | 关闭 | 漏洞版关闭、修复版开启 | 提供 `_chk` 运行时检查（含 `%n` 可写格式串限制）；不能替代根因修复 |
| 源码修复 | `fgets` 有界读取 | 固定字面量 + `%s` | 消除漏洞的根本条件 |

保护矩阵由 Linux 构建产物实测得到（[`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)）：栈漏洞版 disabled/disabled/disabled/none/disabled，栈修复版 enabled/enabled/enabled/full/enabled，格式漏洞版 enabled/enabled/enabled/full/disabled，格式修复版 enabled/enabled/enabled/full/enabled，布局演示 disabled/enabled/disabled/none/disabled（PIE/NX/Canary/RELRO/FORTIFY 顺序）。详细的“编译选项—检测规则—攻击效果—残余风险”见 [mitigation-analysis.md](mitigation-analysis.md)。

### 5.4 ELFScope

`tools/elfscope` 只使用 Python 标准库，提供 `info`、`security`、`compare`、`inventory` 四个子命令，以及 text/markdown/json 输出。解析器支持 ELF32/ELF64、端序、Program/Section Header、符号表、动态段、notes 等；保护检测覆盖 PIE、NX、Canary、RELRO、FORTIFY、RPATH/RUNPATH、TEXTREL、stripped、BIND_NOW、可执行栈、W+X 段。设计契约见 [docs/architecture.md](../docs/architecture.md) 第 6 节，工具使用说明见 [tools/README.md](../tools/README.md)。

**实际验证**：Windows 与 Linux 上各 35 个 unittest 通过。Windows 对真实本地样本运行 CLI 成功，并正确区分 ET_EXEC 与 ET_DYN、PIE 的 `DF_1_PIE` 与仅依赖 `PT_INTERP` 的 ET_DYN、`partial`/`full` RELRO、符号表存在/缺失等情形；Linux 上对五个实际构建目标运行 `info/security/compare/inventory`，`inventory` 找到 5 个 ELF、跳过 0、错误 0，`security` 得到第 5.3 节的实测矩阵。**限制**：这些是只读启发式（尤其 FORTIFY 和 Canary），不是动态执行结论；Windows 真实样本扫描也不代表任意 Linux 目标会自动符合预期；本次保护结论来自真实 Linux 构建，若要独立复核可加 `readelf`/`checksec`。

---

## 6. 已实际验证的结果（Windows 与 Linux）

### 6.1 ELFScope 单元测试

Windows 命令（仓库根目录）：

```powershell
py -3 -m unittest discover -s tests -v
```

结果：**35 tests, OK**，退出码 0（实际输出见 [windows-tool-verification.txt](evidence/windows-tool-verification.txt)）。Linux 上通过 `verify_linux.sh` 的 `02-elfscope-tests` 再运行一次，**35 tests, OK**（[`02-elfscope-tests.log`](evidence/linux/02-elfscope-tests.log)）。测试覆盖 ELF32/64、大小端、ET_EXEC/ET_DYN、动态段、符号表、notes、错误输入、四个 CLI 子命令与三种输出格式、compare 的 Markdown 输出、单文件 inventory 语义等。

### 6.2 真实样本扫描（Windows，只读）

以下均为本机已有样本，不在仓库内分发；`inventory` 的 JSON 输出经脚本解析汇总（未手工改数）：

| 样本 | 类型 | ELF 数 | 跳过非 ELF | 错误 | 分类 |
|---|---|---:|---:|---:|---|
| `chall` | 文件 | 1 | 0 | 0 | ELF64/ET_EXEC/x86-64 |
| `hello` | 文件 | 1 | 0 | 0 | ELF64/ET_DYN/x86-64 |
| `asyncq` 目录 | 目录 | 3 | 1 | 0 | ELF64/ET_DYN/x86-64 ×3 |
| `BadElevator` 目录 | 目录 | 3 | 0 | 0 | ELF64/ET_DYN/x86-64 ×3 |
| `rtl8139` 固件目录 | 目录 | 12 | 93 | 0 | ELF32/ET_EXEC 的 PPC、SPARC 等；ELF64 的 S390、x86-64、RISC-V 等 |

`openbios-sparc32` 被实际解析为 **ELF32、大端、ET_EXEC、EM_SPARC、entry 0xffd00000**，退出码 0（证据中保留了 `info` 输出摘录）。这验证了工具不仅能在合成夹具上处理大端 ELF32，也能读取真实固件对象。

安全矩阵（Windows 实际 CLI 输出摘录）：

| 文件 | PIE | NX | Canary | RELRO | FORTIFY | Stripped |
|---|---|---|---|---|---|---|
| `chall` | disabled | enabled | disabled | partial | disabled | no |
| `hello` | enabled | enabled | disabled | full | disabled | no |
| `asyncq` | enabled | enabled | enabled | full | enabled | yes |
| `libc.so.6` | enabled | enabled | enabled | partial | enabled | yes |
| `BadElevator/chall` | enabled | enabled | enabled | partial | disabled | no |

注意：`libc.so.6` 的 PIE 判定依据其 ET_DYN + PT_INTERP 规则（工具 README 已说明该启发式）；这类“ET_DYN 共享库是否算 PIE”的边界应结合具体规则解读，不能简单当成“可执行程序已 PIE”。

### 6.3 Windows PE GDB 烟雾测试（补充，不是 Linux 验证）

用 TDM-GCC 9.2.0 把 `stack_overflow/vulnerable.c`、`format_string/vulnerable.c` 编译为临时 Windows PE；用 GNU gdb 8.3.1 从仓库根原样运行：

| GDB 脚本 | Windows PE 结果 | 退出码 | sentinel | 解释 |
|---|---|---:|---|---|
| `inspect_overflow.gdb` | 崩溃停在 `handle_input` 的 `ret`；`bt` 第 1 帧与 saved-RIP 槽为 `0x4242424242424242` | 0 | `GDB_EVIDENCE_OK: stack_overflow` | GDB 命令/控制流与 sentinel 可用；偏移和栈帧是 MinGW PE 布局，不代表 Linux ELF |
| `inspect_frame.gdb` | `$rbp - &name = 0x40`，`$rbp + 8 - &name = 0x48` | 0 | `GDB_EVIDENCE_OK: stack_frame` | 同上；Linux 上已重新实测 |
| `inspect_vprintf.gdb` | 停在 `show_banner`，`fmt` 与 `input` 地址相同；随后在 `ap[0].gp_offset` 处因 MinGW `va_list` 为 `char *` 而失败 | 1 | 无 | 预期失败：脚本中的 SysV `va_list` 断言是 Linux 专属的 |
| 临时 `quit 1` 脚本 | GDB 退出码 1 | 1 | 无 | 只验证 sentinel 失败分支所用的退出码语义；未单独触发两个栈脚本的 FAIL 分支 |

Windows 上还做了（Lead 复核并记录）：5 个 C 文件的 TDM-GCC `-fsyntax-only` 检查（全部 exit 0），证据见 [`windows-c-syntax-check.txt`](evidence/windows-c-syntax-check.txt)；以及由实验开发过程记录的 `exploit.py`/`check_fixed.py` 的 `--help`/缺 pwntools 失败路径检查。**未在 Windows 上运行任何 Linux 目标或 exploit/check_fixed 的完整路径**；这些由 Linux 验证覆盖。

### 6.4 Linux 实际结果（2026-12-29）

`bash scripts/verify_linux.sh` 的结果为 **26 passed, 0 failed**，`RESULT: PASS (26 check(s) passed)`；`summary.txt` 的时间为 `2026-12-29T06:49:36Z`。关键证据：

| 检查 | 实际结果 | 证据 |
|---|---|---|
| 环境 | Ubuntu 24.04.5 LTS / 内核 6.18.58.1-microsoft-standard-WSL2 / glibc 2.39 / GCC 13.3.0 / GDB 15.1 / pwntools 4.15.1 / ASLR=2 | [`00-environment.log`](evidence/linux/00-environment.log)、[`day01-environment.txt`](evidence/day01-environment.txt) |
| 构建 | `make clean all` 成功；栈漏洞版出现预期的 `read` 溢出警告 | [`01-build.log`](evidence/linux/01-build.log) |
| Linux 单元测试 | 35 tests, OK | [`02-elfscope-tests.log`](evidence/linux/02-elfscope-tests.log) |
| ELFScope security | 五目标矩阵与设计一致；`07` inventory 5 ELF / 0 跳过 / 0 错误 | [`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)、[`07-elfscope-inventory.log`](evidence/linux/07-elfscope-inventory.log) |
| 栈 exploit | offset 72 / ret `0x40101a` / win `0x401216`；输出 marker、`PWNED_BY_RET2WIN`、uid、flag；exit 0 | [`09-stack-exploit.log`](evidence/linux/09-stack-exploit.log) |
| 栈修复版 | `name length: 63 bytes`，无劫持，exit 0 | [`10-stack-fixed-check.log`](evidence/linux/10-stack-fixed-check.log) |
| 格式串 exploit | 泄露 `0x63249763b030` → 基址 `0x632497637000`（与 maps 一致）；`Access granted` 从字节 4920 起；flag；exit 0 | [`11-format-exploit.log`](evidence/linux/11-format-exploit.log) |
| 格式串修复版 | 两个 probe 逐字回显（length=4 / 11）、Access denied、exit 0 | [`12-format-fixed-check.log`](evidence/linux/12-format-fixed-check.log) |
| GDB | 三个 sentinel 全部出现；`$rbp - &name=0x40`、`+8=0x48`；saved-RIP 槽 `0x4242...`、`$rip` 停在 `ret` `0x4012b2`；va_list 首变参 `&g_authorized=0x555555558030` | [`13`](evidence/linux/13-gdb-stack-overflow.log)、[`14`](evidence/linux/14-gdb-stack-frame.log)、[`15`](evidence/linux/15-gdb-format.log) |
| 内存布局 | 一次运行：`code 0x401216`、`rodata 0x402008`、`data 0x403550`、`bss 0x403568`、`heap 0x2c7192a0`、`stack 0x7ffda1e14484` | [`08-memory-layout.log`](evidence/linux/08-memory-layout.log) |

**实测过程中发现并修复的脚本问题**：`scripts/env_check.sh`/`scripts/setup_linux.sh` 原先用 `pwn.__version__`；pwntools 4.15.1 的版本属性是 `pwnlib.__version__`，导致 `env_check` 误报 “pwntools: NOT IMPORTABLE”，`setup_linux.sh` 的最终检查也会失败。修复为 `pwnlib.__version__` 后重跑；最终 `00-environment.log` 显示 `pwntools: 4.15.1`，`setup_linux.sh` 退出 0。`notes/week05` 的示例命令也同步修改。

### 6.5 GitHub Actions CI（2026-12-29）

仓库已推送到 GitHub（公开）：<https://github.com/1nk112/Binary-Security-Lab>，首次推送的是 `main` 上的 `efdb2bd`。GitHub Actions 首次运行结果：

| 项目 | 实际结果 |
|---|---|
| Workflow / run | `Lab Verification`，run [52470602066](https://github.com/1nk112/Binary-Security-Lab/actions/runs/52470602066) |
| `Windows / ELFScope tests` | completed / conclusion=success（`windows-latest`，35 tests） |
| `Ubuntu / build + exploits + GDB` | completed / conclusion=success（`ubuntu-latest`，运行 `bash scripts/verify_linux.sh`） |
| Artifact | `linux-verification-evidence`（24,867 bytes，未过期） |
| Artifact 内 `summary.txt` | `passed : 26`、`failed : 0`、`timestamp_utc: 2026-12-29T07:12:06Z` |
| 与本地 WSL 的关系 | 独立 runner 上的复核；不是本机 WSL 证据的替代品 |

CI 的 Linux 日志由 `ubuntu-latest` runner 生成，保存在 GitHub artifact 中；仓库内的 `reports/evidence/linux/` 仍是本机 WSL2 的证据。后续向 `main` 推送会自动触发 CI。

---

## 7. Linux 实测与判定（结果回填）

> 2026-12-29 的 `verify_linux.sh` 已经执行；下表是**实际结果**，不再仅是预期。

| 检查 | 实际结果 |
|---|---|
| 构建 | `make clean all` exit 0，五个目标生成；漏洞版有预期的溢出警告 |
| ELFScope 测试 | Linux 35 tests OK；Windows 35 tests OK |
| 栈 exploit | WIN marker + `PWNED_BY_RET2WIN` + flag；exit 0 |
| 栈修复版 | `(name length: 63 bytes)`，无 marker/PWNED/flag；exit 0 |
| 格式串 exploit | `[+] Access granted.` + flag；写入计数与字节位置符合设计；exit 0 |
| 格式串修复版 | 两个 probe 逐字回显，仅 Access denied；exit 0 |
| GDB sentinel | `GDB_EVIDENCE_OK: stack_overflow`、`GDB_EVIDENCE_OK: stack_frame`、`GDB_EVIDENCE_OK: format_string` |
| 总结 | `passed 26 / failed 0`，`RESULT: PASS`，退出码 0 |

实际保护矩阵（Linux 产物）：

| 目标 | PIE | NX | Canary | RELRO | FORTIFY | Stripped |
|---|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | no |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled | no |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled | no |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled | no |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | no |

与设计矩阵一致。FORTIFY 是 ELFScope 基于 `__*_chk` 符号的启发式；在本次真实目标上，`stack_overflow/fixed` 与 `format_string/fixed` 均检测到 `__printf_chk`。`readelf`/反汇编不是本次自动断言，但可作为可选复核。

**仍未做（非核心）**：`screenshots/` 无 PNG；内存布局只做一次运行，未做多轮 ASLR 统计；未进行堆利用、Canary 泄露、远程服务等扩展。GitHub Actions 已运行通过（6.5）。

---

## 8. 讨论

### 8.1 缓解措施与根因修复

本项目的对照实验旨在说明：**编译期缓解和运行时检查是纵深防御，不是漏洞的修复方式**。格式化字符串目标在 PIE、NX、Canary、Full RELRO 全开时仍可被利用；它依赖的是可控格式串和 `%n` 写入，这些机制都不针对该根因。栈目标则展示了 ret2win 如何绕过“注入代码”路线（不需要可执行栈），从而说明 NX 的适用范围有限；开启可执行栈只是为了提供另一种经典教学路径，并不是真实系统的推荐配置。

FORTIFY_SOURCE 是特别值得讨论的缓解：它能在格式串位于可写内存时阻止 `%n`，但这是“阻止利用技巧”，不是“消除格式串漏洞”；而且它依赖优化级别、对象大小和 glibc 实现，不能替代把用户输入从格式串中移除。项目在漏洞版中关闭 FORTIFY 以展示 `%n` 写入，在修复版中启用 FORTIFY 并通过多转换 `printf` 保留可观察的 `_chk` 调用，这一设计本身也提醒读者：**工具中的“FORTIFY enabled”是编译产物特征，不等于源码绝对安全**。

### 8.2 工具可信度

ELFScope 的价值在于把 ELF 结构检查自动化、可测试化；它不做反汇编/控制流分析，`PIE`、`RELRO`、`CANARY`、`FORTIFY` 均为基于字段/符号的启发式。实际样本矩阵显示了这种启发式的边界：ET_DYN 共享库（`libc.so.6`）因带 `PT_INTERP` 被判为 PIE，这符合工具定义，但不能等同于“它是 PIE 可执行程序”。因此本项目的验证流程要求用 `readelf`/`checksec` 和真实运行结果交叉验证，而不是把工具输出当唯一真相。

### 8.3 效度与限制

- **内部效度**：目标、编译选项、exploit 和检查脚本都在仓库内，命令可重复；Linux 与 Windows 各自有实测。Linux 结果来自 WSL2 + GCC 13.3.0 + glibc 2.39 的具体环境；Windows PE 烟雾测试的偏移/ABI 不能外推。
- **外部效度**：只面向 Linux x86-64 + glibc；其他架构、glibc 版本、编译器优化级别可能改变偏移、符号、`va_list` 行为与 FORTIFY 结果。
- **构念效度**：ELFScope 的“保护启用”是启发式推断，不等于运行时不可绕过；`check_fixed` 的“未成功”只针对给定 payload，不等于不存在其他漏洞。
- **可复现性**：Windows 工具证据、Linux 的 00–15 步骤日志和 `summary.txt` 都有命令、退出码和明确的时间戳。Linux 证据包含 GDB 的完整输出；自动验证中 `readelf`/`nm` 不是断言，若需要可另外采集。2026-12-29 的 GitHub Actions run `52470602066` 在 `ubuntu-latest` 上独立复跑并上传了 artifact。
- **未覆盖**：ASLR 暴力/部分覆盖、Canary 泄露、堆利用、任意地址格式化写入（本实验只写一个已知全局变量）、ROP 链构建、远程交互、CVE 复现、CFI/CET 等。
- **环境事件**：2026-12-28 WSL VM 卡死，Linux 验证延后到 2026-12-29；重启 Windows 后恢复，随后完成实测。期间没有用静态推测或 PE 结果冒充 Linux 结果。Linux 实测中发现并修复了 `pwn.__version__` 的环境检查 bug，并重跑生成最终证据。
- **未完成**：截图/PNG 采集（可选）；它不影响本地 Linux 动态验证的结论。GitHub Actions 已于 2026-12-29 实际运行通过（6.5）。

### 8.4 安全与伦理

全部目标为本仓库内的教学程序，只在本地隔离进程运行；flag 是本地占位符；不连接远程主机、不针对未授权系统。漏洞版故意弱化防护，不能复制到真实项目。详细边界见 README、`MANUAL_VERIFICATION.md` 第 6 节与各实验 README。

---

## 9. 交付、复现与交接

### 9.1 复现（Linux，已验证）

```bash
# 在 Ubuntu/WSL 的仓库根目录
bash scripts/setup_linux.sh
bash scripts/verify_linux.sh
cat reports/evidence/linux/summary.txt
```

2026-12-29 实际结果为 `RESULT: PASS (26 check(s) passed)`。单独运行实验与 GDB 的命令见 `MANUAL_VERIFICATION.md` 第 4 节。

### 9.2 Windows 上可做的部分

```powershell
cd D:\develop\dsh\PROGRAM\Binary-Security-Lab
py -3 -m unittest discover -s tests -v
py -3 tools\run_elfscope.py --help
```

Windows 上没有 `build/` 下的 Linux 目标；ELFScope 的 Windows 测试与真实样本扫描是独立证据（`reports/evidence/windows-tool-verification.txt`）。Linux 目标/exploit/GDB 的结论以 `reports/evidence/linux/` 为准。

### 9.3 证据文件

- **Linux 实测**：[`reports/evidence/linux/summary.txt`](evidence/linux/summary.txt)、`00`–`15` `.log`、[`day01-environment.txt`](evidence/day01-environment.txt)；
- [windows-tool-verification.txt](evidence/windows-tool-verification.txt)：Windows ELFScope 测试 + 真实样本实际输出；
- [windows-c-syntax-check.txt](evidence/windows-c-syntax-check.txt)：5 个 C 文件的 TDM-GCC `-fsyntax-only` 检查（不是 Linux 构建）；
- [windows-gdb-pe-dryrun.txt](evidence/windows-gdb-pe-dryrun.txt)：Windows PE GDB 烟雾测试，明确标注非 Linux；
- 专题分析：[stack-overflow-analysis.md](stack-overflow-analysis.md)、[format-string-analysis.md](format-string-analysis.md)、[mitigation-analysis.md](mitigation-analysis.md)。

### 9.4 可选后续

1. 在真实终端补截图到 `screenshots/`（不得合成）；2. 重复内存布局/ASLR 多轮统计；3. 扩展堆利用、Canary 泄露、任意地址写等；4. 保留每次重跑的新证据与差异说明。GitHub Actions 已运行通过（6.5）；后续推送会自动触发。

---

## 10. 结论

本项目交付了完整的 8 周主题课程材料、两对漏洞/修复源码、两个 exploit 与负向验证脚本、三个 GDB 断言脚本、纯标准库 ELFScope 工具与 35 个单元测试，以及可追溯的 Windows 证据。2026-12-29 WSL 恢复后，在真实 Ubuntu 24.04.5 WSL2 环境完成 Linux 构建、保护矩阵、exploit、修复版对照与 GDB sentinel 验证：**26 项检查全部通过，0 失败**，并已回填文档。

在科研训练意义上，项目展示了三件事：

1. 漏洞机制必须落到栈帧、调用约定、`va_list`/`%n` 语义等具体层面，而不是停留在“缓冲区溢出很危险”的口号；
2. 保护机制与根因修复是不同层次的东西，格式化字符串实验尤其能说明“全保护仍可被数据写利用”；
3. 验证记录本身也是研究产出的一部分：必须区分“设计预期”“Windows 工具实测”“Windows PE 烟雾测试”和“Linux 实测”，并为未完成的部分留下可执行的手动/CI 路径；环境恢复后应以真实证据回填，而不是停留在预期。

当前仍可补充的是截图（PNG）；GitHub Actions 已实际运行通过（run `52470602066`），不改变 Linux 本地动态验证已通过的结论。

---

## 11. 参考

1. Aleph One. *Smashing The Stack For Fun And Profit*. Phrack 49, 1996. <http://phrack.org/issues/49/14.html>
2. scut / Team TESO. *Exploiting Format String Vulnerabilities*, 2001.
3. Hovav Shacham. *The Geometry of Innocent Flesh on the Bone: Return-into-libc without Function Calls (on the x86)*. CCS 2007.
4. Crispan Cowan et al. *StackGuard: Automatic Adaptive Detection and Prevention of Buffer-Overflow Attacks*. USENIX Security 1998.
5. glibc 源码：`stdio-common/printf-parsemb.c` 与 `stdio-common/vfprintf-internal.c`（本报告关于非定位说明符绑定、`%n` 可写格式串检查的实现依据）：
   - <https://sourceware.org/git/?p=glibc.git;a=blob;f=stdio-common/printf-parsemb.c;hb=HEAD>
   - <https://sourceware.org/git/?p=glibc.git;a=blob;f=stdio-common/vfprintf-internal.c;hb=HEAD>
6. Linux man-pages：`printf(3)`（`$` 位置参数与混合 positional/non-positional 使用的说明）：<https://man7.org/linux/man-pages/man3/printf.3.html>
7. 项目内：[`notes/reading-list.md`](../notes/reading-list.md)、[`docs/architecture.md`](../docs/architecture.md)、[`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)、[`experiments/`](../experiments/)。
