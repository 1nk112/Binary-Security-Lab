# 项目设计与协作契约

> 本文件是 ELF Binary Vulnerability Analysis & Verification Lab 的内部工程契约，用于保证实验、工具、报告彼此一致。它不是最终研究报告；研究内容见 `reports/`，学习记录见 `notes/`。

## 1. 项目范围

本项目对应 ChatGPT 分享会话中确定的方案：

- 方向：综合型项目（二进制漏洞研究 + 逆向工程 + 安全工具开发）
- 方式：科研型研究
- 时间投入：10–15 小时/周，共 8 周
- 项目名：**ELF Binary Vulnerability Analysis & Verification Lab**
- 核心目标：研究 Linux ELF 程序中的常见内存安全漏洞，建立“程序分析 → 漏洞发现 → 漏洞复现 → 安全修复”的完整实验流程。

8 周主线（堆漏洞不在本轮核心交付内）：

| 周次 | 主题 | 交付 |
|---|---|---|
| 1 | 环境与 ELF 基础 | 环境检查、ELF 结构笔记 |
| 2 | C 程序与内存布局 | 栈/堆/全局/代码区演示程序 |
| 3 | 栈溢出漏洞研究 | 漏洞样本与修复版本 |
| 4 | GDB 与汇编逆向 | GDB 脚本、反汇编分析 |
| 5 | 漏洞验证与 Exploit | pwntools 本地利用脚本 |
| 6 | 格式化字符串漏洞 | 第二类漏洞样本、利用与修复 |
| 7 | ELF 自动化分析工具 | `elfscope` |
| 8 | 安全修复与总结 | 缓解措施对比、研究报告 |

**范围边界**：所有漏洞程序均在本仓库内自行编写，只在本地隔离进程 / 授权测试环境中使用；不针对真实服务或第三方系统。堆漏洞（UAF/Double Free）只作为扩展路线在报告中讨论，不交付利用代码。

## 2. 目录约定

```text
Binary-Security-Lab/
├── README.md
├── MANUAL_VERIFICATION.md
├── Makefile
├── requirements.txt
├── docs/
│   ├── architecture.md
│   └── diagrams/README.md
├── src/
│   ├── stack_overflow/{vulnerable.c,fixed.c}
│   ├── format_string/{vulnerable.c,fixed.c}
│   └── memory_layout/layout_demo.c
├── experiments/
│   ├── stack_overflow/{exploit.py,check_fixed.py,README.md,flag.txt,gdb/}
│   ├── format_string/{exploit.py,check_fixed.py,README.md,flag.txt,gdb/}
│   └── memory_layout/README.md
├── tools/
│   ├── elfscope/                 # 纯标准库 Python 包
│   ├── run_elfscope.py           # 便捷入口
│   └── README.md
├── tests/                        # elfscope 单元测试 + 合成 ELF 夹具
├── scripts/
│   ├── env_check.sh
│   ├── setup_linux.sh
│   └── verify_linux.sh
├── reports/
│   ├── research-report.md
│   ├── stack-overflow-analysis.md
│   ├── format-string-analysis.md
│   ├── mitigation-analysis.md
│   └── evidence/
│       ├── windows-tool-verification.txt
│       ├── windows-c-syntax-check.txt      # Windows TDM-GCC -fsyntax-only，非 Linux 构建
│       ├── windows-gdb-pe-dryrun.txt      # 补充性 Windows PE GDB 烟雾测试，非 Linux 验证
│       ├── day01-environment.txt          # Linux 实测环境（2026-12-29）
│       └── linux/                          # 已生成：00–15 步骤日志与 summary.txt
├── notes/
├── screenshots/
└── .github/workflows/ci.yml
```

`src/` 放 C 源码；`experiments/` 放漏洞实验的利用/验证脚本、GDB 脚本和实验说明；`tools/` 放自研工具；`reports/` 放研究报告与证据；`notes/` 放每周学习笔记。这与 ChatGPT Day 01 给出的目录语义一致。

## 3. 编译矩阵

所有目标由根目录 `Makefile` 生成到 `build/` 下。构建不得因普通警告失败；漏洞版本中的故意不安全调用（例如 `read` 写入 `name[64]`）会产生预期的溢出警告，因此不应使用会阻断编译的 `-Werror`；修复版应无警告通过。示例：2026-12-29 Linux 构建中只有 `stack_overflow/vulnerable` 出现 `-Wstringop-overflow` 警告，其余目标无警告。

| 目标 | 源文件 | 关键编译选项（意图） |
|---|---|---|
| `build/stack_overflow/vulnerable` | `src/stack_overflow/vulnerable.c` | `-O0 -g -fno-stack-protector -fno-pie -no-pie -z execstack -Wl,-z,norelro -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` |
| `build/stack_overflow/fixed` | `src/stack_overflow/fixed.c` | `-O2 -g -fstack-protector-strong -fPIE -pie -fstack-clash-protection -Wl,-z,relro,-z,now -Wl,-z,noexecstack -D_FORTIFY_SOURCE=2 -Wformat=2 -Werror=format-security` |
| `build/format_string/vulnerable` | `src/format_string/vulnerable.c` | `-O0 -g -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` |
| `build/format_string/fixed` | `src/format_string/fixed.c` | 与 stack fixed 相同 |
| `build/memory_layout/layout_demo` | `src/memory_layout/layout_demo.c` | `-O0 -g -fno-stack-protector -fno-pie -no-pie -Wl,-z,norelro -Wl,-z,noexecstack` |

设计意图：

- **stack vulnerable**：关闭栈保护、关闭 PIE、允许可执行栈、无 RELRO；用于入门级 ret2win 和后续 shellcode 扩展。NX 关闭是教学内容的一部分，不代表实际部署建议。
- **stack fixed**：使用有界输入（`fgets`/长度检查），并启用 PIE、Canary、NX、Full RELRO、FORTIFY_SOURCE；用 `checksec` 类工具可见“全绿”对照。
- **format vulnerable**：启用 PIE、Canary、NX、Full RELRO，但关闭 FORTIFY。用来证明 Stack Canary / NX / RELRO 不能修复“把用户输入当 format string”的设计缺陷。
- **format fixed**：不再把输入作为格式串，输入只作为固定字面量格式中的 `%s` 参数（`printf("You said: %s (length=%zu)\n", input, strlen(input))`）；并启用 FORTIFY。额外打印 `strlen()` 长度是为了让 GCC 在 `-O2` 下仍保留 `printf` 调用，从而能在二进制中观察到 `__printf_chk`（否则 `printf("%s\n", input)` 可能被折叠为 `puts`，导致 FORTIFY 启发式不可见）。`%n` 文本只被当作数据打印。
- **memory layout demo**：无 PIE、无栈保护，便于地址区间对比；不承担漏洞利用。

> 编译 flag 以根 `Makefile` 为唯一最终来源；如实现需要微调（例如 `-Wno-...`），修改 `Makefile` 并在报告记录原因。不得为了让脚本通过而移除安全修复版本的保护。

## 4. 栈溢出实验设计

`src/stack_overflow/vulnerable.c`：

- `handle_input()` 中声明 `char name[64]`。
- 使用 `read(STDIN_FILENO, name, 256)` 造成无界写入（故意漏洞）。
- 存在 `__attribute__((noinline)) void win(void)`，输出标记后 `execl("/bin/sh", "sh", (char *)NULL)`；该函数是本地实验的“获胜函数”。
- 用 `printf("Hello, %s!\n", name)` 输出用户数据；`stdout` 设为无缓冲。
- 其他函数避免增加不必要的局部变量，保证 `name` 与返回地址之间的偏移稳定。设计约定：saved RIP 偏移为 **72 字节（`0x48`）**（64 字节 buffer + 8 字节 saved RBP），利用脚本默认使用该值，并允许 `--offset` 覆盖。

`src/stack_overflow/fixed.c`：

- 保留同等交互界面，改用 `fgets(name, sizeof(name), stdin)` 并正确去除换行。
- 保留 `win()` 仅作功能对照（不应能通过溢出到达），或者把成功条件改成不可由输入触发的普通提示；不要引入新的漏洞。
- 编译为 PIE + Canary + Full RELRO + FORTIFY。

`experiments/stack_overflow/exploit.py`：

- 仅使用 pwntools 在本地启动目标进程；默认目标 `build/stack_overflow/vulnerable`。
- 通过 `ELF` 读取 `win` 地址，通过 `ROP` 取一个 `ret` gadget 做栈对齐；payload 为 `b"A"*offset + p64(ret) + p64(win)`。
- 读取到 `win()` 标记后，向 shell 发送 `echo PWNED_BY_RET2WIN; id; cat experiments/stack_overflow/flag.txt; exit`，并验证 `PWNED_BY_RET2WIN` 与 flag；成功返回 0。
- 如果 `pwntools` 未安装，给出清晰的安装提示并以非 0 退出。
- 支持 `--offset`，方便在不同 GCC 版本下用 GDB 重新确认偏移。
- 不连接任何远程目标。

`experiments/stack_overflow/check_fixed.py`：

- 向 `build/stack_overflow/fixed` 发送同一 overflow payload，确认没有 `win` 标记/没有 shell，进程正常退出；成功返回 0。
- 必须处理“等待输出/进程退出”的超时，避免脚本挂起。

GDB 证据（`experiments/stack_overflow/gdb/`）：

- `overflow_input.bin`：`A*72 + B*8` 的最小型崩溃输入（如实现偏移改变，需同步更新）。
- `inspect_overflow.gdb`：使用该输入运行，展示 `handle_input` 反汇编、崩溃时寄存器与栈。
- `inspect_frame.gdb`：用正常输入（如 `Alice`）在 `printf` 处中断，展示 `name`、`rbp`、两者距离以及栈内容；不依赖硬编码源码行号。
- 相关命令/脚本从仓库根目录执行；README 说明如何把输出重定向到 `reports/evidence/linux/`。

## 5. 格式化字符串实验设计

为避免“把目标指针放到栈上再猜偏移”的不稳定性，本实验采用**受控的 variadic 日志 API**，但保留真实的格式化字符串漏洞本质：

`src/format_string/vulnerable.c`：

```c
volatile unsigned long g_authorized = 0;

__attribute__((noinline))
static void show_banner(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);   /* 漏洞：fmt 完全由用户控制 */
    va_end(ap);
    putchar('\n');
}

int main(void) {
    char input[256];
    ...
    show_banner(input, &g_authorized);
    if (g_authorized == 0x1337) {
        puts("[+] Access granted.");
        puts("FLAG{format_string_lab_local_only}");
    } else {
        puts("[-] Access denied.");
    }
}
```

- 第 1 个 variadic 参数是 `&g_authorized`，因此 `%1$p` 泄露该全局变量地址（PIE 下可推算 PIE 基址），`%1$hn` 可向该地址写入已输出字符数（低 16 位）。
- 利用：先发送 `%1$p` 泄露地址、计算 PIE 基址；再用 `%4919c%1$hn` 把 `g_authorized` 从 0 写为 `0x1337`，触发 `[+] Access granted.`。`4919 == 0x1337`。该 payload 混合了非 positional 的 `%4919c` 与 positional 的 `%1$hn`；`$` 位置参数是 POSIX 扩展（ISO C 不定义），POSIX 规定这种混用行为未定义；本实验依赖 glibc x86-64 的实现（把非 positional 的 `%c` 绑定到第一个 variadic 参数），其他 libc/ABI 必须重新验证。
- 使用 `%1$hn` 只写 2 字节（低 16 位）；`%n` 写 4 字节、`%ln` 写 8 字节。`g_authorized` 初值为 0，写低 16 位即可。注意 `%hn` 按 C 标准要求 `short *`，本实验传入的是 `unsigned long *`；这里依赖 glibc/x86-64 对同一地址写入低 2 字节，属于本地实验限定，不应外推到其他 ABI/实现。
- 这是“通过程序传入的指针进行受控写入”，研究报告必须如实说明它不等价于完全任意地址写入，并讨论在攻击者能把目标地址放入栈参数时的通用 `fmtstr_payload` 扩展。

`src/format_string/fixed.c`：

- 不再把用户输入作为 format string；使用固定的字面量格式并把输入作为 `%s` 参数（实现为 `printf("You said: %s (length=%zu)\n", input, strlen(input))`）。打印 `strlen()` 长度是为了在 `-O2` 下保留可观察的 `__printf_chk` 符号；语义上仍只是把输入当数据输出。
- 移除 `show_banner` 的变参能力及 `&g_authorized` 的暴露；保留 `[-] Access denied.` 输出，使利用测试可以判定失败。
- 启用 FORTIFY_SOURCE。

`experiments/format_string/exploit.py`：

- 两次本地启动：第一次泄露 `%1$p` 并用 ELF 的 `g_authorized` 符号偏移验证 PIE 基址；第二次发送 `%4919c%1$hn`，确认 `[+] Access granted.` 与 flag。
- 用 pwntools；支持 `--skip-leak-check`（可选）以便调试；默认必须执行泄露验证。
- 成功返回 0。

`experiments/format_string/check_fixed.py`：发送 `%1$p`（leak probe）和 `%4919c%1$hn`（write probe）两个 payload，确认每个都逐字回显、进程正常退出、只输出 `[-] Access denied.`，且输出中没有 `Access granted` / FLAG 文本。

要求：`%n` 在 glibc + FORTIFY 下可能因 writable format string 被拒绝，因此 **format vulnerable 必须不启用 FORTIFY**。这是刻意设计，需在报告/README 中解释。

## 6. ELFScope CLI 契约

工具位置：`tools/elfscope/`；入口：`python3 tools/run_elfscope.py`（同时支持 `PYTHONPATH=tools python3 -m elfscope`）。

子命令：

```bash
python3 tools/run_elfscope.py info FILE [--format text|markdown|json]
python3 tools/run_elfscope.py security FILE [FILE ...] [--format text|markdown|json]
python3 tools/run_elfscope.py compare FILE_A FILE_B [--format text|markdown|json]
python3 tools/run_elfscope.py inventory DIR [--format text|markdown|json]
```

要求：

- 纯 Python 标准库；支持 Python 3.9+；可在 Windows 与 Linux 运行。
- 正确解析 ELF32/ELF64、小端/大端；解析 ELF Header、Program Header、Section Header、节名、符号表（`.symtab`/`.dynsym`）、动态段（`.dynamic`/`PT_DYNAMIC`）、依赖库、`PT_INTERP`、Build ID、`.comment`（如存在）。
- `info`：人类可读的报告，至少包含文件元信息（size、SHA-256）、架构/类型/入口、依赖库、程序头、节头、关键符号、保护机制摘要；`markdown` 输出适合写入报告；`json` 输出应可被机器读取且稳定。
- `security`：checksec 风格的保护矩阵。必须覆盖：PIE、NX、Stack Canary、RELRO（Full/Partial/None）、FORTIFY（启发式）、RPATH/RUNPATH、TEXTREL、stripped；并在详情中给出判定依据/符号证据。多处文件时输出表格。
- `compare`：并排比较两个 ELF 的摘要、依赖与保护机制，适合 vulnerable/fixed 对照；输出至少包含一张保护矩阵表和关键差异说明。
- `inventory`：递归查找目录下所有 ELF（按 magic，不依赖扩展名），输出汇总；非 ELF 文件静默跳过或统计跳过数量；遇到损坏 ELF 应报告并继续，不崩溃（除非显式指定单文件且无法解析）。
- 错误处理：文件不存在、非 ELF、截断/恶意字段等给出清晰错误信息，非 0 退出；不能让 traceback 成为普通用户看到的唯一输出。
- 测试：`tests/test_elfscope.py` 使用 `unittest`（不依赖 pytest），夹具在测试运行时用 Python 构造，覆盖：
  - 64 位小端 ET_EXEC 无保护 / 典型保护；
  - 64 位小端 ET_DYN PIE，全保护（含 PT_INTERP、PT_GNU_STACK、PT_GNU_RELRO、DT_NEEDED、`__stack_chk_fail`、`__printf_chk` 等）；
  - 32 位小端与大端（用于字节序/32 位解析）；
  - 动态依赖、RPATH/RUNPATH、stripped、符号表；
  - 非 ELF、截断输入、畸形表计数等错误路径；
  - 四个子命令的 text/markdown/json 输出以及退出码。
- 测试必须可以在当前 Windows 环境执行：
  `py -3 -m unittest discover -s tests -v`。
- `tools/README.md` 记录用法、输出字段/JSON schema、判定规则、局限（例如 Canary/FORTIFY 是基于符号的启发式判断，不反汇编验证）。

## 7. 文档与证据要求

- 所有 Linux 执行结果在未实际运行前不得编造。**当前状态（2026-12-29）：WSL 已恢复，Linux 验证已实际执行并通过（26 checks passed, 0 failed）**；Windows 上可完成的工具测试仍单独记录。
- 报告中的表格/结论若来自“设计/编译选项推断”，必须标注 `设计` 或 `待实测`；实际执行后由 `scripts/verify_linux.sh` 生成证据，再回填为实际结果。当前 Linux 结果均已回填，证据见 `reports/evidence/linux/`。
- 任何程序输出、GDB 输出、ELFScope 输出都应可复现；证据文件放入 `reports/evidence/`。
- 所有脚本默认从仓库根目录运行，并支持通过自身路径定位根目录；不能依赖调用者的当前目录（脚本内部应 `cd` 到根）。

## 8. 安全与伦理

- 只针对仓库自建目标、本机隔离进程。禁止对真实网络服务、生产系统或第三方软件发起攻击。
- 漏洞版本的文件名、注释和 README 必须醒目提示“仅限本地教学实验”。
- 不在利用脚本中加入远程连接、持久化、逃避检测、数据外传等能力。
- 本地 flag 是教学占位符，不是真实秘密。

## 9. 当前验证状态（重要）

- 已验证（Windows 11，Python 3.14.6）：`elfscope` 的 35 个单元测试与 CLI（真实 ELF32/ELF64、大小端本地样本的 inventory/security/info 输出），以实际运行结果为准，见 `reports/evidence/windows-tool-verification.txt`。
- 补充验证（Windows，非 Linux）：5 个 C 文件经 TDM-GCC 9.2.0 `-fsyntax-only` 检查，全部 exit 0（见 `reports/evidence/windows-c-syntax-check.txt`）；用 TDM-GCC 9.2.0 把相同 C 源码编成临时 Windows PE 烟雾目标，并在 Windows GDB 8.3.1 上原样运行三个 GDB 脚本。`inspect_overflow.gdb` 与 `inspect_frame.gdb` 输出 OK sentinel；`inspect_vprintf.gdb` 在 MinGW `va_list` 断言处失败且无 sentinel（平台 ABI 差异，预期）。另有 `quit 1` 退出码烟雾测试。详见 `reports/evidence/windows-gdb-pe-dryrun.txt`。这不能替代 Linux 目标/ABI 验证。
- **Linux 已验证（2026-12-29，Ubuntu 24.04.5 WSL2，GCC 13.3.0 / glibc 2.39 / GDB 15.1 / pwntools 4.15.1）**：`make clean all`、五个目标保护矩阵、栈溢出与格式化字符串 exploit、两个修复版检查、Linux 单元测试、三个 Linux GDB sentinel 全部通过；`bash scripts/verify_linux.sh` 结果为 **26 checks passed, 0 failed**、退出码 0。证据：`reports/evidence/linux/summary.txt` 与 `00`–`15` 日志、`reports/evidence/day01-environment.txt`。
- 环境事件：2026-12-28 WSL VM 卡死（`wsl --shutdown`/`wsl -l -v` 超时）；2026-12-29 重启 Windows 后恢复，随后完成上述实测。恢复与验证步骤见根目录 `MANUAL_VERIFICATION.md`。
- **GitHub Actions 已验证（2026-12-29）**：仓库已推送到 GitHub（公开 `1nk112/Binary-Security-Lab`）；`Lab Verification` run `52470602066` 中 `windows-tool` 与 `linux-lab` 均 success；`linux-lab` 的 `linux-verification-evidence` artifact 内 `summary.txt` 记录 `passed 26 / failed 0`。CI 是 `ubuntu-latest` 上的独立复核，不替代本机 WSL 证据。
- 尚未完成/非核心：`screenshots/` 无 PNG；内存布局只做一次运行；`check_fixed` 仅对给定 payload 做负向检查。
