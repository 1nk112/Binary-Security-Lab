# 栈缓冲区溢出与 ret2win 实验分析

**日期**：2026-12-29（Linux 实测回填版）
**关联文件**：[`src/stack_overflow/vulnerable.c`](../src/stack_overflow/vulnerable.c)、[`src/stack_overflow/fixed.c`](../src/stack_overflow/fixed.c)、[`experiments/stack_overflow/`](../experiments/stack_overflow/)

> **验证状态（必读）**
>
> - **Linux 目标已实测（2026-12-29，WSL2 Ubuntu 24.04.5 / GCC 13.3.0 / glibc 2.39 / GDB 15.1），全部通过**：构建、栈 exploit（offset 72）、`check_fixed.py`、两个 Linux GDB sentinel。证据：[`09-stack-exploit.log`](evidence/linux/09-stack-exploit.log)、[`10-stack-fixed-check.log`](evidence/linux/10-stack-fixed-check.log)、[`13-gdb-stack-overflow.log`](evidence/linux/13-gdb-stack-overflow.log)、[`14-gdb-stack-frame.log`](evidence/linux/14-gdb-stack-frame.log)。一键验证总结果：**26 checks passed, 0 failed**（[`summary.txt`](evidence/linux/summary.txt)）。
> - 补充性的 **Windows PE** 结果（TDM-GCC 9.2.0 / GDB 8.3.1；两个栈脚本输出 sentinel、帧偏移 `0x40`、saved-RIP 槽 `0x4242424242424242`）仍保留在 [`windows-gdb-pe-dryrun.txt`](evidence/windows-gdb-pe-dryrun.txt)，但**不是 Linux 验证**，也不作为本报告结论的依据。
> - Windows 上仍未运行 `exploit.py` / `check_fixed.py` 的完整路径（没有 Linux 目标）；这些由 Linux 实测覆盖。

---

## 1. 漏洞概述

`vulnerable.c` 中的 `handle_input()` 声明 `char name[64]`，却调用 `read(STDIN_FILENO, name, 256)`，允许最多 256 字节写入 64 字节的栈缓冲区。由于编译时关闭了 stack canary、PIE，且没有对读入长度做边界检查，攻击者可以覆盖 saved RBP 和 saved RIP，把控制流转向从未被正常流程调用的 `win()`。这属于 **CWE-121: Stack-based Buffer Overflow**。

`win()` 不接收参数，直接执行：

```c
puts("[+] WIN: reached win() - spawning local /bin/sh");
execl("/bin/sh", "sh", (char *)NULL);
```

因此，这是一个受控的 **ret2win** 教学实验：不需要注入 shellcode，也不需要先泄露地址（漏洞版关闭 PIE），而是复用程序中已有的 `win()`。

## 2. 相关源码与构建配置

漏洞版关键片段：

```c
#define NAME_SIZE 64
#define READ_SIZE 256
...
char name[NAME_SIZE];
...
if (read(STDIN_FILENO, name, READ_SIZE) <= 0) { return; }
printf("Hello, %s!\n", name);
```

漏洞版的关键编译/链接选项（根 `Makefile`）：

```text
CFLAGS  = -Wall -Wextra -O0 -g -fno-omit-frame-pointer
          -fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
LDFLAGS = -no-pie -Wl,-z,execstack -Wl,-z,norelro
```

- `-O0 -fno-omit-frame-pointer` 保持可预测的 `rbp` 栈帧；
- `-fno-pie -no-pie` 让 `win()` 的地址固定为可预测的 ELF 符号地址；
- `-fno-stack-protector` 关闭 canary；
- `-Wl,-z,execstack` 把栈标成可执行，保留另一种“注入 shellcode”的经典路线；本项目实际走 ret2win；
- `-Wl,-z,norelro` 关闭 RELRO（本实验不涉及 GOT 写，但用于形成完整的“低保护”对照）。

修复版使用有界输入：

```c
if (fgets(name, sizeof(name), stdin) == NULL) { return; }
name[strcspn(name, "\n")] = '\0';
printf("Hello, %s! (name length: %zu bytes)\n", name, strlen(name));
```

并采用 PIE、canary、NX、Full RELRO、FORTIFY_SOURCE 和 `-Wformat=2 -Werror=format-security` 的加固配置。`win()` 仍保留在修复版中（`used` 属性），作为功能对照；正常路径永远不会调用它，有界输入也使覆盖返回地址不可能。

## 3. 栈帧与偏移

在 x86-64 SysV ABI 下，函数入口处 `rsp` 指向返回地址；典型序言为 `push rbp; mov rbp, rsp; sub rsp, 0x40`。本实验的设计布局为：

```text
高地址
+----------------------------+
| caller 的栈帧              |
+----------------------------+
| saved RIP（返回地址）       |  <- rbp + 0x08, name + 72 (0x48)
+----------------------------+
| saved RBP                   |  <- rbp + 0x00, name + 64 (0x40)
+----------------------------+
| name[64]                    |  <- rbp - 0x40 = &name
+----------------------------+
| 其他栈空间 / 局部变量       |  <- 本函数应避免额外局部变量
+----------------------------+
低地址
```

- `name[64]` 占 64 字节；
- saved RBP 占 8 字节；
- 因此 saved RIP 位于 `name + 64 + 8 = 72`，即 `0x48`。
- 在函数入口（`break *handle_input`）处，`rsp` 指向返回地址；`name` 比该槽低 72 字节。`inspect_overflow.gdb` 正是以 `$rsp` 记录 saved-RIP 槽、以 `$rsp - 72` 定位 `name`。
- `inspect_frame.gdb` 在 `printf` 调用处验证 `rbp - &name == 0x40`；只有该断言成立才输出 sentinel。

**实际证据（Linux，2026-12-29）**：`inspect_frame.gdb` 实测 `rbp - &name = 0x40`、`rbp + 8 - &name = 0x48`（即 72）；`inspect_overflow.gdb` 的 saved-RIP 槽为 `0x4242424242424242`、saved RBP 为 `0x4141414141414141`，与设计一致。两个 sentinel 均已输出（[`13`](evidence/linux/13-gdb-stack-overflow.log)、[`14`](evidence/linux/14-gdb-stack-frame.log)）。若编译器/标志变化导致偏移改变，可用 `--offset` 调整，并用两个 GDB 脚本复核。

为什么 `printf("Hello, %s!\n", name)` 不会读到 `name` 后面的覆盖字节作为字符串？`read` 不会自动添加 NUL；payload 中 `name` 的 64 字节没有 NUL，`printf` 会继续读到 saved RBP/RIP 的字节，但由于 `read` 之后没有触发 `ret`，`printf` 的栈帧在 `handle_input` 上方（更低地址），不会因本次越界写而被破坏。发送 payload 后目标打印 `Hello, ...`，随后 `handle_input` 返回，使用被覆盖的 saved RIP。该“缺少 NUL”的细节在第 3 周笔记中有专门分析。

## 4. ret2win 利用链

### 4.1 Payload 形状

```python
payload = b"A" * offset + p64(ret_gadget) + p64(win_addr)
```

默认 `offset = 72`，`ret_gadget` 来自 pwntools `ROP(elf).find_gadget(["ret"])`，`win_addr` 来自 `ELF.symbols["win"]`。`--offset` 的允许范围由脚本检查：最小 72（`name` + saved RBP），最大 240（`offset + 16 <= 256`）。

### 4.2 为什么要在 `win` 前加一个 `ret`？

x86-64 SysV ABI 要求函数入口处 `%rsp % 16 == 8`（等价地，在 `call` 执行前栈 16 字节对齐）。`handle_input` 返回时直接跳到 `win` 的布局会让 `win` 入口的 `rsp` 对齐不满足要求；在 `win` 内调用 `execl` 或 glibc 的某些 SSE 指令可能因栈未对齐而崩溃。插入一个额外的 `ret` gadget 会多弹一次栈，把入口 `rsp` 调整到符合 ABI 的位置。这个“多一个 ret 对齐”是 ret2win/ROP 里非常常见的细节；本项目把它显式实现并写入文档，而不是依赖碰巧能跑。

### 4.3 本地 shell 与 flag

`win()` 的 `execl("/bin/sh", "sh", NULL)` 在当前进程内启动一个本地 shell。exploit 在收到 `WIN_MARKER` 后发送：

```text
echo PWNED_BY_RET2WIN; id; cat experiments/stack_overflow/flag.txt; exit
```

成功条件（脚本内实际检查）：

1. 从 `win()` 输出中收到 `[+] WIN: reached win() - spawning local /bin/sh`；
2. shell 输出包含 `PWNED_BY_RET2WIN`；
3. shell 输出包含从 `experiments/stack_overflow/flag.txt` 读取的 flag 字符串（`FLAG{stack_overflow_lab_local_only}`）；
4. 目标正常走到 shell 命令执行并退出。

该 flag 是本地教学占位符，不是真实秘密；脚本只启动本仓库构建的漏洞目标，不连接远程主机。

## 5. exploit.py 的行为与安全设计

- 默认目标：`build/stack_overflow/vulnerable`；必须先在 Linux 上 `make all`。
- 读取 `flag.txt` 并检查非空；缺失时给出错误而不是伪造结果。
- 用 pwntools `ELF` 解析 `win` 符号、用 `ROP` 查找 `ret`；不写死地址，便于验证符号解析。
- 用 `process` 启动目标；等待 `Enter your name: ` 后 `send(payload)`（不带换行，原因见源码注释：`read` 在数据可用时返回；换行会成为 `win()` 后 shell 的多余输入）。
- `--timeout` 默认 5 秒；超时会产生诊断信息。
- 失败时打印有限长度输出并退出非 0；成功时打印 `[+] SUCCESS` 和 `[+] FLAG`。
- 脚本不依赖被攻击目标的网络服务；所有操作在本地子进程中。

**实际输出（Linux，2026-12-29，[`09`](evidence/linux/09-stack-exploit.log)）**：`offset 72`、ret gadget `0x40101a`、`win()` `0x401216`、payload 88 字节；出现 `[+] WIN: reached win() - spawning local /bin/sh`、`PWNED_BY_RET2WIN`、`uid=1000(yzm)`、`FLAG{stack_overflow_lab_local_only}` 和 `[+] SUCCESS`，进程退出码 0。

## 6. 修复版与负向验证

修复版的核心修复是**边界**：`fgets(name, sizeof(name), stdin)` 最多读取 63 个字符并保证 NUL 终止，随后移除换行。因此即使用户发送相同的 88 字节 payload，只有前 63 字节进入 `name`，saved RBP/RIP 不会被覆盖。

修复版还通过以下方式提供纵深防御：

- PIE + ASLR：代码地址随机化；
- Stack Canary：若栈上 canary 被改写，函数返回前会 abort；
- NX：栈不可执行；
- Full RELRO：GOT 相关区域只读；
- FORTIFY_SOURCE 与格式串警告：减少格式化/字符串操作错误；
- `strlen` 输出保留真实 `printf` 调用，使加固符号可被 ELFScope 启发式观察到（Linux 实测检测到 `__printf_chk`，见 [`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)）。

`experiments/stack_overflow/check_fixed.py`：

- 读取与 exploit 相同的 `flag.txt`；
- 用漏洞 ELF 构造**同一份 payload**（包含 `ret` 与 `win` 地址），但发送给 `build/stack_overflow/fixed`；
- 检查固定版退出码 0、未超时、输出中无 `WIN_MARKER`、无 `PWNED_BY_RET2WIN`、无 lab flag；
- 检查输出包含 `Hello,`；如果解析到 `(name length: N bytes)`，要求 `N <= 63` 并打印该长度（用于证明 `fgets` 截断了 payload）；
- 成功时打印 `[+] PASS: the fixed target exited normally and did not execute the overflow or spawn a shell.`，退出 0。

**实际结果（Linux，[`10`](evidence/linux/10-stack-fixed-check.log)）**：`check_fixed.py` 报告 `(name length: 63 bytes)`，输出 `[+] PASS`，未出现 WIN marker、`PWNED_BY_RET2WIN` 或 flag，退出码 0。注意这个检查只证明“对给定 payload 防护有效”，不是对所有可能漏洞的证明。

## 7. GDB 脚本与证据

### 7.1 `inspect_overflow.gdb`

1. 打印 `handle_input` 反汇编；
2. 在 `handle_input` 原始入口停止，记录 `$rsp`（saved-RIP 槽）和 `$rsp - 72`（`name` 槽）；
3. 继续运行含 `A*72 + B*8` 的 `overflow_input.bin`；
4. 崩溃后打印寄存器、`bt`、栈内容；检查 saved-RIP 槽是否恰好为 `0x4242424242424242`。

实际/预期行为：GDB 停在 `handle_input` 的 `ret` 指令（触发非规范地址 `#GP`），`bt` 的调用者帧和 saved-RIP 槽显示 `0x4242424242424242`，saved-RIP 槽 `[&ret_slot] = 0x4242424242424242`；只有该槽精确匹配才输出：

```text
=== GDB_EVIDENCE_OK: stack_overflow ===
```

否则输出 `GDB_EVIDENCE_FAIL` 并 `quit 1`。**关键点**：不能只检查崩溃时的 `$rip`——它通常指向 `ret` 本身，而不是被加载的目标地址；脚本检查 saved-RIP 槽和 `bt`，因此更可靠。**2026-12-29 Linux 实测**：`$rip` 停在 `ret`（`0x4012b2`，`handle_input+93`），saved-RIP 槽与 `bt #1` 为 `0x4242424242424242`，sentinel 出现（[`13-gdb-stack-overflow.log`](evidence/linux/13-gdb-stack-overflow.log)）。Windows PE 上也观察到同一“rip 停在 ret”语义。

### 7.2 `inspect_frame.gdb`

1. 在 `handle_input` 入口停止，用普通输入 `Alice`；
2. 在 `printf` 调用处停止，回到 `handle_input` 帧；
3. 打印 `$rbp`、`&name`、两者距离，以及从 `name` 到 saved RIP 的栈内容；
4. 只有 `rbp - &name == 0x40` 才输出：

```text
=== GDB_EVIDENCE_OK: stack_frame ===
```

否则 `quit 1`。**2026-12-29 Linux 实测**：`rbp - &name = 0x40`、`rbp + 8 - &name = 0x48`，sentinel 出现（[`14-gdb-stack-frame.log`](evidence/linux/14-gdb-stack-frame.log)）；Windows PE 烟雾测试也观察到 `0x40` 和 `0x48`。

### 7.3 运行方式

在仓库根目录（Linux，目标已 `make all`）：

```bash
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
    --args build/stack_overflow/vulnerable
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
    --args build/stack_overflow/vulnerable
```

`scripts/verify_linux.sh` 的步骤 `13-gdb-stack-overflow` 与 `14-gdb-stack-frame` 会执行上述命令并检查 sentinel；对应日志写入 `reports/evidence/linux/`。

### 7.4 Windows PE 烟雾测试的实际结果与边界

- **实际结果**：两个栈脚本在临时 Windows PE 上 exit 0，分别输出 OK sentinel；`inspect_overflow` 看到 saved-RIP 槽为 `0x4242424242424242`，`inspect_frame` 看到 `rbp - &name = 0x40`。详细输出见 [`windows-gdb-pe-dryrun.txt`](evidence/windows-gdb-pe-dryrun.txt)。
- **不是 Linux 结果**：PE 的 ABI/地址布局与 Linux ELF 不同；不能据此声称 Linux 目标已通过。Windows 上只验证了 GDB 脚本的命令、断点、控制流和 sentinel 逻辑；`quit 1` 的退出码做了单独烟雾测试，但没有触发两个栈脚本的真实 FAIL 分支。
- **Linux 已另行实测（2026-12-29）**：两个脚本在 Linux ELF 上 exit 0、输出对应 sentinel；`$rip` 停在 `ret`（`0x4012b2`），saved-RIP 槽/`bt #1` 为 `0x4242424242424242`；`rbp-&name=0x40`、`rbp+8-&name=0x48`。见 [`13`](evidence/linux/13-gdb-stack-overflow.log) 与 [`14`](evidence/linux/14-gdb-stack-frame.log)。

## 8. 运行与判定清单

| 步骤 | 命令（仓库根目录，Linux） | 实际结果（2026-12-29） |
|---|---|---|
| 构建 | `make clean all` | 退出 0；`build/stack_overflow/vulnerable` 存在且可执行；漏洞版有预期的 `read` 溢出警告（[`01`](evidence/linux/01-build.log)） |
| exploit | `.venv/bin/python experiments/stack_overflow/exploit.py` | offset 72、ret `0x40101a`、win `0x401216`；输出 marker、`PWNED_BY_RET2WIN`、flag、`[+] SUCCESS`；退出 0（[`09`](evidence/linux/09-stack-exploit.log)） |
| 修复版检查 | `.venv/bin/python experiments/stack_overflow/check_fixed.py` | name length=63；输出 `[+] PASS`；无 `PWNED_BY_RET2WIN`/flag；退出 0（[`10`](evidence/linux/10-stack-fixed-check.log)） |
| GDB overflow | 见 7.3 | sentinel `GDB_EVIDENCE_OK: stack_overflow`（[`13`](evidence/linux/13-gdb-stack-overflow.log)） |
| GDB frame | 见 7.3 | sentinel `GDB_EVIDENCE_OK: stack_frame`（[`14`](evidence/linux/14-gdb-stack-frame.log)） |
| 一键验证 | `bash scripts/verify_linux.sh` | `RESULT: PASS (26 check(s) passed)`，退出 0（[`summary.txt`](evidence/linux/summary.txt)） |

> 以上均为 2026-12-29 Linux 实测结果，不是预期值；运行环境见 [`00-environment.log`](evidence/linux/00-environment.log)。

## 9. 常见问题、边界与伦理

- **偏移不是 72**：不同 GCC 版本/优化级别/额外局部变量可能改变栈帧。用 `inspect_frame.gdb` 确认 `rbp - &name`；`--offset` 接受 72–240，并会校验 payload 不超过 256 字节。
- **到达 `win()` 但无 flag**：检查 `/bin/sh` 是否存在、当前工作目录是否为仓库根（shell 中的 `cat experiments/stack_overflow/flag.txt` 使用相对路径）。
- **`read` 提前返回**：本地管道通常一次拿到完整 payload；若出现短读，可检查目标调度/pipe 行为并在 GDB 中观察。exploit 的实现按常规假设发送一次性 payload。
- **栈对齐**：如果省略 `ret` gadget，`win` 入口可能不满足 ABI 对齐，导致在 glibc 内部崩溃；保留额外 `ret`。
- **可执行栈不是必需**：ret2win 不需要执行栈；`-z execstack` 是教学上提供的替代路线，不应在真实系统中使用。
- **安全边界**：只运行本仓库构建的漏洞程序，flag 是本地占位符；不要在公网暴露、不要把 payload 用于未授权目标。该实验使用了旧式弱保护配置，不能复制到生产构建。

## 10. 结论与后续

- **已完成（Linux，2026-12-29）**：源码、pwntools exploit、纯标准库 `check_fixed.py`、两个栈 GDB 脚本、说明文档，以及构建/保护/exploit/负向检查/GDB sentinel 的实际验证。结果为：offset 72、ret `0x40101a`、win `0x401216`；exploit 输出 marker/PWNED/uid/flag、exit 0；修复版 name length=63、无劫持、exit 0；两个 GDB sentinel 通过。
- **Windows PE 补充**：两个栈脚本在 PE 上也输出 sentinel，但 ABI/偏移语境不同；仅作补充。
- **仍可补充（非核心）**：截图采集、不同 GCC/glibc 版本的对照。`check_fixed` 只证明给定 payload 无效，不构成对“无其他漏洞”的证明。GitHub Actions 已于 2026-12-29 实际运行通过（run `52470602066`）。
- 本报告与 `notes/week03`–`week05`、`notes/research-log.md` 已完成结果回填；证据以 [`reports/evidence/linux/`](evidence/linux/) 为准。

## 11. 参考

- [src/stack_overflow/vulnerable.c](../src/stack_overflow/vulnerable.c)、[fixed.c](../src/stack_overflow/fixed.c)
- [experiments/stack_overflow/README.md](../experiments/stack_overflow/README.md)
- [experiments/stack_overflow/gdb/](../experiments/stack_overflow/gdb/)
- [docs/architecture.md](../docs/architecture.md)、[MANUAL_VERIFICATION.md](../MANUAL_VERIFICATION.md)
- Aleph One, *Smashing The Stack For Fun And Profit*, Phrack 49 (1996)
- x86-64 SysV ABI（栈对齐/调用约定）
