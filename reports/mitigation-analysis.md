# 缓解措施与修复验证分析

**日期**：2026-12-29（Linux 实测回填版）
**关联文件**：[`Makefile`](../Makefile)、[`src/`](../src/)、[`tools/elfscope/`](../tools/elfscope/)、[`experiments/`](../experiments/)、[`docs/architecture.md`](../docs/architecture.md)

> **验证状态（必读）**
>
> - **Linux 保护矩阵已实测（2026-12-29）**：在 WSL2 Ubuntu 24.04.5 / GCC 13.3.0 / glibc 2.39 上真实构建五个目标，并用 ELFScope 得到保护矩阵；结果与 Makefile 的设计预期**完全一致**。证据：[`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log) 与 [`summary.txt`](evidence/linux/summary.txt)（26 checks passed, 0 failed）。
> - Linux 实际检测到的关键符号：`stack_overflow/fixed` 与 `format_string/fixed` 均有 `__printf_chk` 与 `__stack_chk_fail`；`format_string/vulnerable` 与 `format_string/fixed` 均有 canary；格式漏洞版无 `__*_chk` 符号（FORTIFY disabled）。
> - 补充性的 Windows 检查（5 个 C 文件 `-fsyntax-only`、TDM-GCC 临时 PE 的 GDB 烟雾测试、Windows ELFScope 测试与真实样本扫描）仍保留，但**不是 Linux 构建/保护/运行结果**；证据见 [`windows-tool-verification.txt`](evidence/windows-tool-verification.txt)、[`windows-c-syntax-check.txt`](evidence/windows-c-syntax-check.txt)、[`windows-gdb-pe-dryrun.txt`](evidence/windows-gdb-pe-dryrun.txt)。

---

## 1. 两个层次：根因修复与缓解措施

本项目的修复设计坚持区分：

| 层次 | 栈溢出实验 | 格式化字符串实验 |
|---|---|---|
| **根因修复** | `fgets(name, sizeof(name), stdin)`，限制读入长度并保证 NUL 终止 | 用户输入只作为固定字面量格式的 `%s` 参数，绝不再作为格式串 |
| **缓解/纵深防御** | PIE、Canary、NX、Full RELRO、FORTIFY_SOURCE、编译警告 | PIE、Canary、NX、Full RELRO、FORTIFY_SOURCE、`-Wformat=2 -Werror=format-security` |
| **验证** | 同一恶意 payload 发送给 fixed，检查未被劫持、进程正常退出 | 两个恶意 probe（泄露/写入）发送给 fixed，检查被逐字回显、只走拒绝路径 |

**核心结论（已由 2026-12-29 Linux 实测确认）**：缓解措施不能替代根因修复。格式化字符串目标在 PIE、NX、Canary、Full RELRO 全开时依然利用成功（[`11-format-exploit.log`](evidence/linux/11-format-exploit.log)）；而只修根因而关闭保护，则失去了对未知漏洞的防御。正确做法是两者同时具备。

## 2. 构建矩阵

以下内容来自根 [`Makefile`](../Makefile)；Linux 上已实际编译，实际检测结果见第 4 节。

| 目标 | 编译选项（关键部分） | 链接选项（关键部分） | 设计保护 |
|---|---|---|---|
| `stack_overflow/vulnerable` | `-O0 -g -fno-omit-frame-pointer -fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` | `-no-pie -Wl,-z,execstack -Wl,-z,norelro` | PIE 关、NX 关（可执行栈）、Canary 关、RELRO none、FORTIFY 关 |
| `stack_overflow/fixed` | `-O2 -g -fstack-protector-strong -fPIE -fstack-clash-protection -D_FORTIFY_SOURCE=2 -Wformat=2 -Werror=format-security` | `-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack` | PIE、NX、Canary、Full RELRO、FORTIFY |
| `format_string/vulnerable` | `-O0 -g -fno-omit-frame-pointer -fstack-protector-strong -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` | `-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack` | PIE、NX、Canary、Full RELRO；**FORTIFY 关**（否则 `%n` 被 glibc 阻止） |
| `format_string/fixed` | 同 `stack_overflow/fixed` | 同 `stack_overflow/fixed` | PIE、NX、Canary、Full RELRO、FORTIFY |
| `memory_layout/layout_demo` | `-O0 -g -fno-omit-frame-pointer -fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` | `-no-pie -Wl,-z,norelro -Wl,-z,noexecstack` | PIE 关、NX 开、Canary 关、RELRO none、FORTIFY 关 |

说明：

- `COMMON_WARNINGS = -Wall -Wextra` 对所有目标生效；
- `-fPIE`/`-no-pie` 等编译选项与 `-pie`/`-no-pie` 等链接选项需要成对理解；
- `-Wl,-z,relro,-z,now` 同时提供 PT_GNU_RELRO 与 BIND_NOW，ELFScope 预期判为 Full RELRO；
- `-Wl,-z,norelro` 使 ELF 不含 PT_GNU_RELRO；`-Wl,-z,execstack` 使 PT_GNU_STACK 带 PF_X；
- `-fstack-clash-protection` 是 GCC 的栈冲突保护，ELFScope 不检测它；它属于“额外加固”，不在本报告的保护矩阵列中；
- `-Wformat=2 -Werror=format-security` 是编译期检查，不是 ELF 中的保护标志；它不能仅靠 ELFScope 推断，必须对照构建日志/源码；
- `-D_FORTIFY_SOURCE=2` 需要优化（如 `-O2`）才较可靠地生效；`-fstack-protector-strong` 对带局部数组的函数生效。

## 3. 机制逐项分析

### 3.1 PIE 与 ASLR

**作用**：让可执行代码/全局数据的基址在每次启动时随机化；使攻击者难以写死 `win()`、GOT 或 `g_authorized` 的绝对地址。ELFScope 的判定规则是 ET_DYN 结合 `DF_1_PIE` 或 `PT_INTERP`（见 [`tools/README.md`](../tools/README.md)）。

**边界**：

- 信息泄露可以还原基址。格式串实验的 `%1$p` 直接泄露 `&g_authorized`，脚本据此求出 PIE 基址——这是本实验有意展示的“PIE 不是万能的”。
- 栈漏洞版关闭 PIE 是为了简化 ret2win；`win()` 的绝对地址固定，不需要泄露。
- ASLR 的熵/实现因系统而异；本实验不涉及暴力猜测，也不提供 ASLR 关闭建议。
- `libc.so.6` 这类 ET_DYN 共享库被工具判为 PIE 时，应理解其规则含义，而不是当成“可执行程序已加固”。

### 3.2 NX（No-eXecute）

**作用**：标记栈/堆/数据页为不可执行，阻止把 shellcode 注入栈后直接跳转执行；通常通过 `PT_GNU_STACK` 缺少 PF_X 表示（另有 `-Wl,-z,noexecstack`）。

**边界**：

- **不阻止 ret2win/ROP**：攻击者复用已有的可执行代码（`win()`、`ret` gadget）。栈漏洞实验正是用 ret2win，因此即使 NX 开，仍然可能被利用；可执行栈只是该项目提供的另一种教学路径。
- **不阻止格式化字符串写**：格式串实验根本不需要执行注入代码，只是向全局变量写数据。
- ELFScope 对缺少 `PT_GNU_STACK` 的情况报告 `unknown`，此时应人工检查；不能假定默认安全。

### 3.3 Stack Canary

**作用**：在函数栈帧中放置随机 canary；函数返回前检查，如果被溢出覆盖就 abort。GLIBC 的实现通常涉及 `__stack_chk_fail`/`__stack_chk_guard` 符号。

**边界**：

- 只检测**栈上的 canary 被改写**。本项目的格式串实验写的是 `.bss` 中的 `g_authorized`，不会经过栈 canary 检查；Canary 开启并不会阻止它。
- 栈漏洞版刻意编译 `-fno-stack-protector`，因此 canary 关闭。
- 固定版开启 `-fstack-protector-strong`；有局部数组的 `handle_input` 受保护；Linux 实测在 `stack_overflow/fixed` 中检测到 `__stack_chk_fail`，在 `format_string/fixed` 中也检测到 canary（[`04`](evidence/linux/04-elfscope-security.log)）。
- ELFScope 通过符号名检测 canary，是启发式；静态链接、符号被裁剪、不同实现可能漏检/误判。
- Canary 不能替代边界检查：它是对“被覆盖”的检测，不是防止越界写。

### 3.4 RELRO

**作用**：`PT_GNU_RELRO` 让相关重定位区域（典型是 GOT）在启动后只读；配合 BIND_NOW（`-z now`）实现 Full RELRO，使 GOT 覆盖类利用更难。Partial RELRO 则没有立即绑定。

**边界**：

- **不保护普通全局变量**：`g_authorized` 位于 `.bss`，不在 RELRO 保护范围内；格式串实验在 Full RELRO 下仍然成功（Linux 实测，[`11`](evidence/linux/11-format-exploit.log)）。
- 栈漏洞实验不使用 GOT 写；关闭 RELRO 只是为了让“低保护目标”更典型。
- 实际 RELRO 判定（ELFScope）：`PT_GNU_RELRO` + `BIND_NOW` → full；仅有 `PT_GNU_RELRO` → partial；没有 → none。需要人工用 `readelf -lW`/`-dW` 交叉核对。

### 3.5 FORTIFY_SOURCE

**作用**：在 `-O2` 等下，glibc 的 `_FORTIFY_SOURCE` 将部分字符串/内存/格式化函数替换为带 `_chk` 的版本，在运行时检查缓冲区大小等；若能确定对象大小，也可在编译期优化掉明显不安全调用。

**边界**：

- **格式化字符串漏洞版必须关闭**：`__vprintf_chk`/`__printf_chk` 可能检测到“格式串在可写内存且包含 `%n`”并终止程序；那样就无法展示 `%n` 写入。源码有 `#error` 守卫，Makefile 显式 `-D_FORTIFY_SOURCE=0`。
- 修复版开启 FORTIFY；为了让真实 `printf` 调用不被优化器折叠为 `puts`，源码额外打印 `strlen(input)`，以保留多转换格式串；Linux 实测 `stack_overflow/fixed` 与 `format_string/fixed` 均检测到 `__printf_chk`（[`04`](evidence/linux/04-elfscope-security.log)）。
- ELFScope 通过是否存在 `__*_chk` 导入符号判断“FORTIFY enabled”，是启发式；如果优化器折叠了调用，可能看不到 `_chk` 符号。此时应结合编译选项和反汇编，而不是只看工具。
- FORTIFY 是“加固运行时库调用”，不是修复根因；它也无法阻止所有未检查的操作或非 `_chk` 路径。

### 3.6 其他编译期检查

- `-Wformat=2 -Werror=format-security`：对格式串使用进行编译期检查；修复版合并了固定格式，因此可接受。漏洞版没有使用这些警告来伪装安全；它的 `vprintf(fmt, ap)` 是动态格式串，即使开启警告也可能无法完整阻止。
- `-Werror=format-security` 会把“格式串不是字面量且没有参数”等风险升级为错误；它有助于防止代码回归，但不构成运行时防护。
- `-fstack-clash-protection`：保护大栈分配跳跃（guard page），本项目目标没有大栈分配；它是对栈冲突攻击的加固，不改变本项目漏洞的教学结论。

## 4. 实测保护矩阵与验证结果

### 4.1 Linux 实测保护矩阵（2026-12-29）

| 目标 | PIE | NX | Canary | RELRO | FORTIFY | Stripped |
|---|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | no |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled | no |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled | no |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled | no |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | no |

> 来源：[`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)，由真实 Linux 构建产物运行 ELFScope 得到。矩阵与第 2 节的设计**完全一致**；FORTIFY 的 “enabled” 仍按工具定义为基于 `__*_chk` 符号的启发式，但本次实际符号为 `__printf_chk`（见 3.5）。

### 4.2 验证命令（Linux，已执行）

```bash
make clean all
.venv/bin/python tools/run_elfscope.py security \
  build/stack_overflow/vulnerable build/stack_overflow/fixed \
  build/format_string/vulnerable build/format_string/fixed \
  build/memory_layout/layout_demo --format markdown
```

手动交叉核对（可选；本次自动验证未将 `readelf` 作为断言）：

```bash
readelf -hW build/stack_overflow/vulnerable | grep -E 'Type:|Machine:'
readelf -lW build/stack_overflow/vulnerable | grep -E 'GNU_STACK|GNU_RELRO|INTERP'
readelf -dW build/stack_overflow/vulnerable | grep -E 'BIND_NOW|FLAGS|NEEDED'
readelf -sW build/format_string/fixed | grep -E '__printf_chk|__stack_chk_fail'
```

`scripts/verify_linux.sh` 的步骤 `04-elfscope-security` 实际生成了本报告 4.1 的矩阵，`02-elfscope-tests` 在 Linux 上通过 35 个 unittest，`06-elfscope-compare-format` 等步骤做漏洞/修复对照；总结果以 [`reports/evidence/linux/summary.txt`](evidence/linux/summary.txt) 为准。

### 4.3 实际输出与判定（2026-12-29）

- 保护矩阵与设计一致（见 4.1）；
- `stack_overflow/fixed` 与 `format_string/fixed` 的修复版检查（`10`、`12`）退出 0，无成功 marker/flag；
- 漏洞版 exploit（`09`、`11`）输出成功标记并读到 flag；
- GDB 步骤 `13`–`15` 均输出对应 sentinel；
- `RESULT: PASS (26 check(s) passed)`，`summary.txt` 中 passed 26 / failed 0。

> 以上均为实际结果；完整日志见 [`reports/evidence/linux/`](evidence/linux/)。修复版负向检查只证明给定 payload 未成功。

## 5. 已验证的工具行为（Windows 真实样本与 Linux 目标）

以下是对 ELFScope 的真实运行结果，用于说明工具如何观察“保护”，也展示其局限：

- 35 个 unittest 通过，包含合成 ELF 夹具对 PIE/NX/Canary/RELRO/FORTIFY、RPATH/RUNPATH/TEXTREL、stripped 等的检测；Linux 上同样的 35 个测试也通过。
- 真实样本 `asyncq`：PIE/NX/Canary/Full RELRO/FORTIFY enabled、stripped；`chall`：非 PIE、NX、无 Canary、Partial RELRO；`BadElevator/chall`：PIE、NX、Canary、Partial RELRO、无 FORTIFY；`libc.so.6`：ET_DYN + PT_INTERP（工具规则判为 PIE）、Canary、Partial RELRO、FORTIFY、stripped；
- `openbios-sparc32` 被实际解析为 ELF32 大端 SPARC。
- **Linux 五个真实目标**：保护矩阵见 4.1；`07-elfscope-inventory` 找到 5 个 ELF、跳过 0、错误 0。真实目标上的符号观察包括 `__printf_chk`、`__stack_chk_fail`、`PT_GNU_STACK` 的 PF_X、`PT_GNU_RELRO + BIND_NOW` 等。

Windows 真实样本扫描说明“符号/字段检测可以在真实样本上工作”；Linux 五个目标的矩阵另由真实构建产物验证（[`04`](evidence/linux/04-elfscope-security.log)）。Windows 证据详见 [`windows-tool-verification.txt`](evidence/windows-tool-verification.txt)。

另外，Windows 上使用 TDM-GCC 9.2.0 对 5 个 C 文件做了 `-fsyntax-only`（全部 exit 0），并用临时 PE 运行了 GDB 烟雾测试。前者只验证语法/警告（[`windows-c-syntax-check.txt`](evidence/windows-c-syntax-check.txt)），后者只验证 GDB 脚本控制流（[`windows-gdb-pe-dryrun.txt`](evidence/windows-gdb-pe-dryrun.txt)）；都不是 Linux 构建/保护验证。

## 6. 攻击 × 保护矩阵（机制层面的对应关系）

| 攻击/机制 | PIE 开启时 | NX 开启时 | Canary 开启时 | Full RELRO 时 | FORTIFY 开启时 | 根因修复的作用 |
|---|---|---|---|---|---|---|
| 栈溢出 + 覆盖返回地址 | 需知道代码地址；可用泄露/非 PIE 绕过 | 不影响 ret2win（复用代码） | 覆盖 canary 时触发 abort | 通常不相关 | 不直接阻止溢出 | 边界检查使覆盖不可能 |
| 栈溢出 + 注入 shellcode | 需泄露/知道栈地址 | **阻止**栈/堆执行 | 如覆盖 canary 则触发 | 不相关 | 不直接阻止 | 边界检查 |
| 格式化字符串泄露 | 泄露可还原基址 | 不相关 | 不触发（无栈破坏） | 不相关 | 可能改变/限制格式串函数行为 | 不再有可控 `fmt` |
| 格式化字符串 `%n` 写 | 泄露后定位目标 | 不相关 | 不触发（写非栈对象） | 不保护 `.bss` | 可阻止可写格式串中的 `%n`（若启用） | 不再有可控 `fmt` |

这张表强调“每个保护只覆盖一部分攻击面”；验证一个修复是否有效，不能只看某个保护是否 enabled。

## 7. 如何验证“修复有效”以及它的局限

1. **先验证根因**：修复版是否限制了输入/移除了可控格式串？这是代码级问题，必须读源码；
2. **再验证负向路径**：用与原 exploit 相同的 payload 发送给修复版，检查没有成功 marker/flag、输出是数据、进程正常退出；
3. **再验证静态加固**：用 ELFScope/readelf 检查 fixed 的保护配置，理解每条保护；
4. **检查是否覆盖全部输入路径**：本项目只覆盖单条 banner/name 路径；其他输入、环境变量、命令行参数、文件读取等不在范围内；
5. **不要把负向测试当成证明**：`check_fixed.py` 只证明“在给定 payload/目标/环境下没有成功”，不证明不存在其他漏洞；修复仍需要代码审计、测试与其他防御。

## 8. 残余风险与部署建议（针对真实系统）

- 使用边界安全的 API（`fgets`/`snprintf` 等）并正确传递缓冲区大小；不要用 `read` 读入未知长度到定长栈缓冲区；
- 永远不要把不可信输入直接作为 `printf` 家族格式串；使用固定字面量 + `%s`；
- 在构建中启用：`-fstack-protector-strong`（或更强）、`-fPIE -pie`、`-Wl,-z,relro,-z,now`、`-Wl,-z,noexecstack`、`-D_FORTIFY_SOURCE=2`（配合优化）、`-Wformat=2 -Werror=format-security`；在适合的平台考虑 `-fstack-clash-protection`、CET/CFI 等额外机制；
- 不要依赖单一保护：PIE 依赖信息隐藏，FORTIFY 依赖优化/对象大小，Canary 不检测数据写，RELRO 不保护普通 `.bss`，NX 不阻止 ROP；
- 对真实系统保持最小权限、输入校验、及时打补丁、对敏感操作做防御性检查；
- 本项目的“漏洞版”弱化选项只用于教学，禁止复制到生产构建/公网服务。

## 9. 已完成项与仍可补充的内容

- 已完成：Linux `make clean all` 成功；实际保护矩阵已取得并与设计核对（4.1）；FORTIFY、Canary、RELRO、PIE、NX 的实际符号/字段见 `04` 日志；实际 GDB 断言与 exploit 结果已记录。
- 已完成：`scripts/verify_linux.sh` 在 WSL2 Ubuntu 24.04.5 上运行，取得 `reports/evidence/linux/` 证据（26 checks passed，0 failed）。
- 仍可补充（非核心）：截图采集；不同 GCC/glibc 版本的对照；用 `readelf`/`checksec` 对 ELFScope 结果独立复核；GOT 覆盖/`%n` 任意写、Canary 泄露 bypass 等扩展。
- GitHub Actions 已于 2026-12-29 实际运行通过（私有仓库 `1nk112/Binary-Security-Lab` 的 run `52470602066`，两个 job success；CI artifact 内 summary 记录 26/0）。
- 若未来环境变化导致实际矩阵与设计不一致，优先记录实际情况/原因，并更新本报告与 `MANUAL_VERIFICATION.md`；不要反向修改证据。

## 10. 参考

- [Makefile](../Makefile)、[docs/architecture.md](../docs/architecture.md)、[tools/README.md](../tools/README.md)
- Linux 实测证据：[reports/evidence/linux/summary.txt](evidence/linux/summary.txt)、[`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)、[`09`](evidence/linux/09-stack-exploit.log)、[`10`](evidence/linux/10-stack-fixed-check.log)、[`11`](evidence/linux/11-format-exploit.log)、[`12`](evidence/linux/12-format-fixed-check.log)、[`13`](evidence/linux/13-gdb-stack-overflow.log)–[`15`](evidence/linux/15-gdb-format.log)
- [reports/evidence/windows-tool-verification.txt](evidence/windows-tool-verification.txt)、[windows-c-syntax-check.txt](evidence/windows-c-syntax-check.txt)、[windows-gdb-pe-dryrun.txt](evidence/windows-gdb-pe-dryrun.txt)
- [MANUAL_VERIFICATION.md](../MANUAL_VERIFICATION.md)、[notes/week08-mitigations.md](../notes/week08-mitigations.md)
- Cowan et al., *StackGuard: Automatic Adaptive Detection and Prevention of Buffer-Overflow Attacks* (USENIX Security 1998)
- Shacham, *The Geometry of Innocent Flesh on the Bone* (CCS 2007)
- glibc `_FORTIFY_SOURCE`/`printf` 实现（见 `format-string-analysis.md` 参考链接）
