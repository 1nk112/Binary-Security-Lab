# 第 4 周：GDB 与汇编逆向分析

> **本周研究问题**：如何用反汇编和 GDB 证明“返回地址偏移为 72”、观察调用过程，并解释 saved-RIP 被写成 `0x4242424242424242` 后 `ret` 为什么会崩溃？
>
> **验证状态（2026-12-29 更新）**：三个 GDB 脚本已在 WSL2 Ubuntu 24.04.5 的 Linux 目标上实际运行，全部输出 `GDB_EVIDENCE_OK` sentinel：`13-gdb-stack-overflow.log`（saved-RIP 槽 `0x4242...`，`$rip = 0x4012b2` 停在 `ret`，`bt #1 = 0x4242...`）、`14-gdb-stack-frame.log`（`rbp-&name = 0x40`、`rbp+8-&name = 0x48`）、`15-gdb-format.log`（`vprintf` 处 SysV `va_list` 首个变参 = `&g_authorized`）。文中的寄存器值、偏移与脚本输出以这些日志为准；Windows PE 干跑仅作补充。

## 1. 静态分析与动态分析

研究二进制漏洞时，两类手段配合使用：

| 手段 | 工具 | 回答的问题 |
|---|---|---|
| 静态分析 | `readelf`、`nm`、`objdump` | 文件里有什么段/节/符号？函数编译成了哪些指令？`win` 在哪？ |
| 动态分析 | GDB、`strace`、`ltrace` | 运行时寄存器/栈/内存是什么？执行流实际走了哪条路径？哪里崩溃？ |

第 1 周已经用过 `readelf`/`nm`；本周先用 `objdump` 找到函数和调用点，再用 GDB 验证运行时的栈布局。

## 2. AT&T 与 Intel 语法

同一段指令有两种常见展示风格：

```asm
# AT&T（GNU 默认）：源在前、目的在后，寄存器带 % 前缀
mov    %rsp, %rbp
sub    $0x40, %rsp

# Intel：目的在前、源在后，寄存器不带 % 前缀
mov    rbp, rsp
sub    rsp, 0x40
```

本笔记与实验脚本统一使用 **Intel 语法**：

```bash
objdump -d -M intel build/stack_overflow/vulnerable
```

```gdb
(gdb) set disassembly-flavor intel
```

两种语法表达的是同一条指令；读反汇编前先确认当前是哪种风格，否则很容易把源/目的看反。

## 3. 一个 x86-64 函数的典型骨架

以 `handle_input` 为例，`-O0 -fno-omit-frame-pointer` 下，`13-gdb-stack-overflow.log` 中的真实反汇编（省略部分指令）是：

```asm
0x0000000000401255 <+0>:  endbr64
0x0000000000401259 <+4>:  push   rbp                  ; 保存调用者的 rbp
0x000000000040125a <+5>:  mov    rbp,rsp             ; 建立当前栈帧
0x000000000040125d <+8>:  sub    rsp,0x40            ; 为 name[64] 留空间
...
0x000000000040127a <+37>: lea    rax,[rbp-0x40]      ; name 的地址：rbp-0x40
0x000000000040127e <+41>: mov    edx,0x100           ; read 的第三个参数：256
0x0000000000401283 <+46>: mov    rsi,rax             ; read 的第二个参数：name
0x0000000000401286 <+49>: mov    edi,0x0             ; read 的第一个参数：STDIN_FILENO
0x000000000040128b <+54>: call   0x401100 <read@plt>
...
0x0000000000401295 <+64>: lea    rax,[rbp-0x40]
0x0000000000401299 <+68>: mov    rsi,rax             ; printf 的第二个参数：name
0x000000000040129c <+71>: mov    edi,0x40205b        ; printf 的第一个参数：格式串
0x00000000004012a1 <+76>: mov    eax,0x0
0x00000000004012a6 <+81>: call   0x4010f0 <printf@plt>
...
0x00000000004012b1 <+92>: leave                      ; mov rsp, rbp; pop rbp
0x00000000004012b2 <+93>: ret                        ; 弹出返回地址到 rip
```

> 上面是 `13` 日志中的**真实反汇编摘录**（省略了 write/错误分支等指令），不是泛化的结构示意。完整指令见日志第 4–34 行。编译器插入了 `endbr64`，链接为固定地址的 `read@plt`/`printf@plt`，`sub rsp` 为 `0x40`。关键点是 `lea ..., [rbp-0x40]`、`call read`、`call printf`、`leave; ret`。

从这份真实反汇编可以读出：

- `name` 的地址是 `rbp-0x40`，即 `rbp` 下方 64 字节；
- `saved rbp` 在 `[rbp]`，`saved rip` 在 `[rbp+8]`；
- 所以 `name` 到 `saved rip` 的距离是 `0x40 + 8 = 0x48 = 72`。

这正是第 3 周“偏移 72”的来源，并由 `14` 日志的 `rbp-&name=0x40`、`rbp+8-&name=0x48` 实测确认。

## 4. GDB 常用命令速查

启动与批处理：

```bash
gdb -q ./build/stack_overflow/vulnerable
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
  --args build/stack_overflow/vulnerable
```

- `-q`：不打印开场版权信息；
- `-batch`：按脚本执行后退出，适合作证据采集；
- `-x FILE`：执行 GDB 命令脚本；
- `--args 程序 [参数...]`：指定被调试程序。本项目目标从命令行参数读取输入，所以通常只给程序路径，输入用重定向。

交互式常用命令：

| 命令 | 作用 |
|---|---|
| `set pagination off` | 输出不进入分页器，方便日志采集 |
| `set confirm off` | 不询问 quit 确认 |
| `set disassembly-flavor intel` | Intel 反汇编 |
| `disassemble handle_input` | 反汇编函数（带源码混合用 `/m`） |
| `break handle_input` / `b *handle_input` | 按符号/地址下断点 |
| `break printf` | 在 `printf` 入口（或 PLT）下断点 |
| `run` / `run < file` | 启动程序，可重定向输入 |
| `continue` / `c` | 继续执行 |
| `nexti` / `stepi` | 汇编级单步（跳过/进入调用） |
| `finish` | 运行到当前函数返回 |
| `info registers` / `info registers rip rbp rsp` | 查看寄存器 |
| `info frame` | 查看当前栈帧信息 |
| `bt` | 回溯调用栈 |
| `frame N` / `up` / `down` | 切换栈帧 |
| `x/16gx $rsp` / `x/80bx &name` | 以 8 字节十六进制/单字节查看内存 |
| `x/s $rdi` / `x/s &name` | 以字符串查看内存 |
| `p &name` / `p/x $rbp` / `p/x $rsp` | 打印地址/寄存器 |
| `p/x (char *)$rbp + 8 - (char *)&name` | 计算 name 到返回地址的距离 |
| `info functions win` / `p &win` | 查看函数符号与地址 |
| `info proc mappings` | 查看进程地址空间映射（需程序已运行） |
| `set $g_authorized = 0x1337` 或 `set var g_authorized = 0x1337` | 在第 6 周验证授权分支（用于观察，不是利用） |

> 若本机安装了 pwndbg/GEF 等插件，`info registers`、`bt` 的排版可能不同；证据脚本应尽量只依赖基础命令和明确的 sentinel，不要依赖插件特有的输出。若需干净环境，可先试 `gdb -nx -q` 不使用初始化文件。

## 5. 本周的三个 GDB 脚本

仓库约定（与 `scripts/verify_linux.sh` 的步骤 13–15 对应）：

| 脚本 | 目标程序 | 输入 | 观察重点 | 期望 sentinel（完整行） |
|---|---|---|---|---|
| `experiments/stack_overflow/gdb/inspect_overflow.gdb` | `build/stack_overflow/vulnerable` | `experiments/stack_overflow/gdb/overflow_input.bin`（`A*72 + B*8`） | `handle_input` 反汇编；崩溃时寄存器和栈；返回地址被覆盖 | `=== GDB_EVIDENCE_OK: stack_overflow ===` |
| `experiments/stack_overflow/gdb/inspect_frame.gdb` | `build/stack_overflow/vulnerable` | `experiments/stack_overflow/gdb/safe_input.txt`（正常输入） | 在 `printf` 调用附近停住；`name`、`rbp`、`rbp+8` 与 `name` 的距离；栈内容 | `=== GDB_EVIDENCE_OK: stack_frame ===` |
| `experiments/format_string/gdb/inspect_vprintf.gdb` | `build/format_string/vulnerable` | `experiments/format_string/gdb/safe_input.txt` | 在 `vprintf` 停住；格式串内容；`&g_authorized` 的地址与参数关系 | `=== GDB_EVIDENCE_OK: format_string ===` |

> **sentinel 契约**：三个 sentinel 的最终前缀字符串是 `GDB_EVIDENCE_OK: stack_overflow`、`GDB_EVIDENCE_OK: stack_frame`、`GDB_EVIDENCE_OK: format_string`。脚本的完整输出行带 `===` 装饰（如上表）；`scripts/verify_linux.sh` 的 `run_gdb_step` 用 `grep -E` 匹配的是**前缀**。每个脚本都只在对应断言检查通过时才打印 OK sentinel；检查失败时打印 `GDB_EVIDENCE_FAIL: ...` 并以 `quit 1` 退出，因此 verify 会同时因退出码和 sentinel 缺失而判定失败。

运行方式（**均从仓库根目录执行**）：

```bash
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
  --args build/stack_overflow/vulnerable

gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb \
  --args build/format_string/vulnerable
```

脚本内部会自行 `run < ...`，不需要在命令行再给输入。`scripts/verify_linux.sh` 会捕获这些命令的输出，并分别按前缀 `GDB_EVIDENCE_OK: stack_overflow`、`GDB_EVIDENCE_OK: stack_frame`、`GDB_EVIDENCE_OK: format_string` 检查 sentinel。**Linux 目标上已实际执行（2026-12-29），三个脚本均输出 sentinel 并通过**，日志为 `reports/evidence/linux/13-gdb-stack-overflow.log`、`14-gdb-stack-frame.log`、`15-gdb-format.log`。

> **Windows GDB 8.3.1 干跑（MinGW PE 目标，非 Linux 验证）**：开发过程中用 TDM-GCC 编译了 MinGW PE 测试目标（`bsl_stack_vuln_win.exe`、`bsl_fmt_vuln_win.exe`），并在 Windows 的 GDB 8.3.1 上实际复跑了三个脚本。结果（详见 [`reports/evidence/windows-gdb-pe-dryrun.txt`](../reports/evidence/windows-gdb-pe-dryrun.txt)）：
>
> - `inspect_overflow.gdb`：sentinel 通过；saved-RIP 槽 = `0x4242424242424242`；`$rip` 停在 `handle_input+92` 的 `retq`（正常——崩溃点是 `ret`，不是 `0x4242`）。
> - `inspect_frame.gdb`：sentinel 通过；`rbp - &name = 0x40`，`rbp + 8 - &name = 0x48`。
> - `inspect_vprintf.gdb`：能断在 `show_banner` 和 `vprintf`；但 Windows x64 的 `va_list` 是按指针传递的布局，不是 SysV 的 `gp_offset` 结构，脚本在 `ap[0].gp_offset` 处报错退出、没有 sentinel。这是预期的平台 ABI 差异；SysV `va_list` 检查只能在 Linux 目标上验证。
> - `inspect_overflow.gdb` 的 `bt` 在 Windows PE 上给出 `#0 ... handle_input`、`#1 0x4242424242424242 in ?? ()`，并提示栈已损坏；这与“saved-RIP 槽已被改写”一致。
> - `quit 1` 的退出码 1 由单独的 GDB 冒烟脚本验证；两个栈脚本的 FAIL sentinel 分支没有在 Windows 上单独触发。
>
> 这些结果帮助确认脚本的控制流、sentinel 契约和偏移约定，**但不能替代 Linux x86-64 SysV 目标/ABI 的验证**；后者仍以 `reports/evidence/linux/13-*`、`14-*`、`15-*` 为准。

### 5.1 `inspect_overflow.gdb` 实测看到什么

Linux 实测（`13` 日志，2026-12-29）：

- 脚本先打印 `handle_input` 的反汇编：`sub rsp,0x40`、`lea rax,[rbp-0x40]`、`call read@plt`、`call printf@plt`、`leave`、`ret`（见第 3 节摘录）；
- 脚本在 `handle_input` 的**原始入口**（`break *handle_input`，尚未执行序言）停住，此时 `[$rsp]` 就是 saved RIP 槽；脚本据此算出 `name` 槽（`$rsp - 72`）并打印两者。该次运行 `saved-RIP slot = 0x7fffffffe558`、`name slot = 0x7fffffffe510`（差 72）；
- `continue` 后程序执行到 `handle_input` 的 `ret`（`0x4012b2`）：`ret` 试图把 saved-RIP 槽里的 `0x4242424242424242` 装入 `rip`，该地址是非规范地址，触发 `SIGSEGV`；GDB 停在 `ret` 指令本身（`$rip = 0x4012b2`），而不是停在 `0x4242...`；
- 崩溃时的关键证据是 **saved-RIP 槽等于 `0x4242424242424242`**，而不是 `$rip` 等于该值。此时 `$rbp` 已被 `leave` 恢复为 `0x4141414141414141`，`$rsp = 0x7fffffffe558`，指向 saved-RIP 槽；
- 崩溃后脚本打印从 `name` 开始的栈内容：`name` 的 8 个 qword 为 `A`，saved RBP 为 `A*8`，saved-RIP 槽为 `0x4242424242424242`；
- 脚本只有在 saved RIP 槽确实等于 `0x4242424242424242` 时才打印 sentinel；Linux 日志末尾为 `=== GDB_EVIDENCE_OK: stack_overflow ===`（`verify_linux.sh` 匹配前缀 `GDB_EVIDENCE_OK: stack_overflow`）。否则打印 `GDB_EVIDENCE_FAIL: ...` 并 `quit 1`。

崩溃时 `bt` 输出不完整：`13` 日志显示 `#0 0x4012b2 in handle_input`、`#1 0x4242424242424242 in ?? ()`，随后提示无法访问 `0x4141414141414149` 而停止。因为 saved RBP/RIP 已被破坏，不要只靠 `bt` 判断成功；关键证据是 saved-RIP 槽与 `$rip` 的位置。Windows PE 干跑也观察到 `#1 0x4242424242424242 in ?? ()`，但它是补充性非 Linux 证据。

### 5.2 `inspect_frame.gdb` 实测看到什么

Linux 实测（`14` 日志，2026-12-29）：

- 程序用正常输入运行：先在 `handle_input`（`0x401261`）停住，随后在 `printf` 断点停住；
- 通过 `bt`/`up` 切回 `handle_input` 后，脚本打印 `$rbp`、`&name`、两者之差，以及 `(long)$rbp + 8 - (long)&name`；
- 实测结果为 `$1 = 0x7fffffffe550`（rbp）、`$2 = 0x7fffffffe510`（&name）、`$3 = 0x40`、`$4 = 0x48`（72）；脚本检查 `rbp - name == 0x40` 并通过；
- 脚本还打印从 `name` 开始的栈、`x/16bx &name`、`x/s &name`：输入为 `Alice\n`，`name` 前 6 字节为 `41 6c 69 63 65 0a`；`[rbp]` 指向调用者栈帧，`[rbp+8]` 为 `0x4012d4`（`main` 中调用后的返回地址）；
- Linux 日志末尾为 `=== GDB_EVIDENCE_OK: stack_frame ===`（`verify_linux.sh` 匹配前缀 `GDB_EVIDENCE_OK: stack_frame`）。

该次运行的栈地址仅是示例，随 ASLR 变化；偏移 `0x40`/`0x48` 才是本周要确认的结构。如果 GDB 无法在 `printf` 处停住，可能是符号解析到了 PLT、被优化成别的调用或输入未正确重定向；可按第 6 节手动复现并记录。

### 5.3 `inspect_vprintf.gdb` 实测看到什么

Linux 实测（`15` 日志，2026-12-29）：

- 脚本先在 `show_banner` 入口停住，`up` 到 `main` 记录 `&input`，再回到 `show_banner`；随后在 `vprintf` 入口停住。该次运行 `main` 的缓冲区 `input` 地址为 `0x7fffffffe450`，`vprintf` 的 `format` 也是 `0x7fffffffe450`，`x/s` 显示 `Hello from the format-string lab!`；
- 脚本检查 `fmt == &input`，并打印 `&g_authorized`；该次运行 `&g_authorized = 0x555555558030`，结合 `11` 日志的 ELF 偏移 `0x4030` 可推得 PIE 基址为 `0x555555554000`（`15` 日志本身只打印运行时地址，基址为推导值）；
- 脚本按 x86-64 SysV 的 `va_list` 布局读取：`gp_offset = 0x8`、`fp_offset = 0x30`、`overflow_arg_area = 0x7fffffffe450`、`reg_save_area = 0x7fffffffe390`，首个 variadic 参数为 `0x555555558030`，等于 `&g_authorized`——与第 6 周 `%1$p`/`%1$hn` 的编号对应；
- 脚本**不修改** `g_authorized`，只做上述检查；授权分支由 `experiments/format_string/exploit.py` 实际触发；
- Linux 日志末尾为 `=== GDB_EVIDENCE_OK: format_string ===`（`verify_linux.sh` 匹配前缀 `GDB_EVIDENCE_OK: format_string`）。

Windows GDB 8.3.1 的 MinGW PE 干跑能断在 `show_banner`/`vprintf`，但在 `ap[0].gp_offset` 处因 Windows x64 的 `va_list` 布局不是 SysV 结构而报错退出、无 sentinel；这是平台 ABI 差异，SysV `va_list` 检查已由 Linux 的 `15` 日志完成。

`g_authorized` 是全局符号，在 GDB 中有调试信息时可直接 `p &g_authorized`；若符号不可见，检查是否用了 `-g`、是否在 `show_banner`/`main` 的符号上下文。

## 6. 手动走一遍

如果批处理脚本失败，按下面方式交互式复现。**以下为交互式复现步骤；三个脚本已在 Linux 上实际执行并留档（`13`–`15` 日志），手工操作得到的栈地址可能因 ASLR 而不同。**

### 6.1 先看反汇编（静态）

```bash
objdump -d -M intel build/stack_overflow/vulnerable | sed -n '/<handle_input>:/,/^$/p'
objdump -d -M intel build/stack_overflow/vulnerable | sed -n '/<win>:/,/^$/p'
nm -n build/stack_overflow/vulnerable | grep -E ' (handle_input|win|main)$'
```

核对依据：`03` 日志记录 `win` 的符号值为 `0x401216`（非 PIE 固定地址）；`13` 日志的 `handle_input` 反汇编中有 `call read@plt` 与 `call printf@plt`；`14` 日志的 `handle_input` 栈帧 `#1` 返回地址 `0x4012d4` 位于 `main`，说明 `main` 调用了 `handle_input`。`win` 正常流程不被调用，这是 ret2win 的前提。`objdump`/`nm` 输出未单独留档，可重跑对照。

### 6.2 用正常输入确认栈帧

```bash
gdb -q ./build/stack_overflow/vulnerable
```

```gdb
(gdb) set pagination off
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

如果 `break printf` 停在 `printf@plt` 或 libc 中的 `__printf`，`bt` 应能看到 `handle_input` 的帧；用 `up` 或 `frame 1` 切过去。若 `&name` 不可用（没有调试信息/符号），检查 Makefile 编译选项中的 `-g` 和是否编译了正确目标。

实测依据（`14` 日志）：最后一行距离为 `0x48`；`&name` 与 `$rbp` 的差为 `0x40`；`[rbp]` 为 `0x7fffffffe560`（更上层栈帧的 rbp），`[rbp+8]` 为 `0x4012d4`（`main` 中 `call handle_input` 的下一条指令）。手工运行时栈地址会变，结构关系不变。

### 6.3 用崩溃输入确认控制流

```bash
gdb -q ./build/stack_overflow/vulnerable
```

```gdb
(gdb) set pagination off
(gdb) set disassembly-flavor intel
(gdb) run < experiments/stack_overflow/gdb/overflow_input.bin
(gdb) info registers rip rbp rsp
(gdb) x/16gx $rsp-16
(gdb) bt
```

实测依据（`13` 日志）：程序收到 `SIGSEGV`，停在 `handle_input` 的 `ret` 指令（`0x4012b2`）；此时 `$rip` 指向 `ret`（不是 `0x4242...`），而 saved-RIP 槽（`[0x7fffffffe558]`）为 `0x4242424242424242`；随后 `ret` 加载非规范地址触发异常。`bt` 显示 `#1 0x4242424242424242 in ?? ()` 后无法继续回溯。若 saved-RIP 槽不是 `0x4242...`，检查输入文件的字节数（72 个 `A` + 8 个 `B`，不要多/少换行）以及 `read` 是否读到了全部字节。

### 6.4 查看 `win` 与 PIE 差异

```gdb
(gdb) info functions win
(gdb) disassemble win
(gdb) p/x &win
```

对 `build/stack_overflow/fixed` 做同样操作时，`win` 的地址是 PIE 基址 + 符号偏移，每次运行可能不同；`b win` 这类符号断点仍然有效，因为 GDB/加载器会把断点重定位。对非 PIE 的 `vulnerable`，`&win` 是固定地址，可以直接写进 payload（第 5 周）。

## 7. 批处理脚本的写法与证据采集

一个可用于证据的 GDB 批处理脚本，结构通常是：

```gdb
set pagination off
set confirm off
set disassembly-flavor intel
# ... 断点 / run / 观察命令 / 把关键值存入变量 ...
# 仅当自检通过后才输出 sentinel（三个脚本各自的完整行）：
printf "=== GDB_EVIDENCE_OK: stack_overflow ===\n"
# 失败分支：echo GDB_EVIDENCE_FAIL...; quit 1
quit
```

`verify_linux.sh` 只按前缀 `GDB_EVIDENCE_OK: stack_overflow` 等匹配；完整行中的 `===` 是给人看的装饰。`quit` 在 `-batch` 下不是必须，但显式结束更清楚。对于崩溃程序，脚本在 `run` 之后仍可继续执行 `info registers` 等命令；GDB 停住后，脚本会顺序执行到结尾。三个脚本的实际完整 sentinel 行见第 3 节表格。

手工采集日志时（当前 `13`–`15` 已由 `verify_linux.sh` 生成；以下用于复现/额外实验）：

```bash
# 在仓库根目录；GDB 的提示可能写到 stderr，记得 2>&1
{ gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
    --args build/stack_overflow/vulnerable; } 2>&1 | tee /tmp/gdb-stack.log
```

一键验证已生成 `reports/evidence/linux/13-gdb-stack-overflow.log`、`14-gdb-stack-frame.log`、`15-gdb-format.log`（步骤 13–15；见 `scripts/verify_linux.sh`）。手工采集的 `/tmp` 日志可用于调试，但不能冒充 `reports/evidence/linux/` 中的正式证据。

## 8. 常见问题

| 现象 | 可能原因 | 处理 |
|---|---|---|
| `No symbol table is loaded` / `No symbol "name" in current context` | 未使用 `-g`、调错目标、切错了栈帧 | 检查 `make all` 的编译选项；`bt` 后选择 `handle_input` 帧 |
| `break printf` 停在奇怪位置 | 解析到 PLT 或 libc 内部 | `bt` 查看；必要时 `b *handle_input+偏移` 或先在 `handle_input` 停再单步 |
| `warning: Error disabling address space randomization` | 容器/WSL/权限限制 | 不影响调试；PIE 地址会变化，用符号断点；非 PIE 的 `win` 地址仍固定 |
| saved-RIP 槽不是 `0x4242...` | 输入长度不对、输入未被 `read` 完整读到、偏移不符 | `x/80bx &name` 看 72/80 字节位置；核对文件大小；用 `--offset` 调整（第 5 周） |
| GDB 插件导致输出格式差异 | pwndbg/GEF 修改了提示符/寄存器显示 | 用 `gdb -nx` 试干净环境；证据脚本依赖基础命令 |
| 批处理脚本提前退出 | `run` 后发生信号/异常、脚本某命令失败 | 检查脚本是否在 `run` 后继续；必要时交互式复现并记录 |

## 9. 自测题

<details>
<summary>1. 为什么 `set disassembly-flavor intel` 要和 `objdump -M intel` 配套看？</summary>

两者语法一致，便于对照“静态反汇编得到的指令”和“GDB 运行时看到的指令”。默认 AT&T 语法是“源在前、目的在后”，与本笔记和 Intel 文档相反，容易把 `mov` 的方向读反。
</details>

<details>
<summary>2. `p/x (char *)$rbp + 8 - (char *)&name` 为什么能验证偏移 72？</summary>

`saved rip` 的位置是 `rbp+8`；`name` 是局部数组的起始地址。两者指针相减得到字节距离（按 `char *` 做），若输出 `0x48` 即 72，说明从 `name` 起写 72 字节后就是返回地址。这个验证不依赖硬编码的行号，适合不同 GCC 版本。
</details>

<details>
<summary>3. 为什么崩溃后 `bt` 往往没有有用的回溯？</summary>

`bt` 依赖栈上的返回地址链和帧指针。`handle_input` 的 saved RBP 与 saved RIP 都已改写，调用链断开甚至自相矛盾；GDB 的回溯可能不完整。真正的证据是：saved-RIP 槽被写成了 `0x4242424242424242`，而 `ret` 正试图把这个值装入 `rip`；`$rip` 通常仍指向 `ret` 指令，而不是 `0x4242...`。
</details>

<details>
<summary>4. GDB 对 PIE 程序的 `&win` 是怎样处理的？</summary>

GDB 通过符号表知道 `win` 是 PIE 内的相对地址，运行时加上加载基址；`break win` 也会重定位。因此 `p &win` 得到的是一次运行时的具体地址，不应写死进依赖地址的 payload；非 PIE 的 `vulnerable` 则可以在同一构建下把 `&win` 视为固定值。
</details>

<details>
<summary>5. 为什么 `inspect_frame.gdb` 用正常输入而不是溢出输入来观察栈帧？</summary>

正常输入下函数能正常执行到 `printf`，栈帧完整、没有被覆盖，便于读出 `name`、`rbp` 和返回地址的真实布局。用溢出输入时，saved RBP/RIP 已被改写，读到的布局虽然仍在，但上下文已经被破坏，不适合作为“正常帧布局”的证据。
</details>

<details>
<summary>6. GDB 与 `objdump` 的反汇编应该完全一致吗？</summary>

对同一次构建、同一段代码通常一致；但 GDB 显示的是加载到内存后的指令（可能受已解析的函数、插件、显示语法影响），`objdump` 直接解析文件。二者用于互相印证：`objdump` 看静态布局，GDB 看运行时实际执行的路径。若不一致，先检查是否用了正确的构建产物和反汇编语法。
</details>

## 10. 本周产出与状态

| 产出 | 位置 | 状态 |
|---|---|---|
| 栈溢出 GDB 脚本 | `experiments/stack_overflow/gdb/inspect_overflow.gdb` | Linux sentinel PASS（`13`）：saved-RIP 槽 = `0x4242...`，`$rip = 0x4012b2` 停在 `ret`；Windows PE 干跑为补充 |
| 栈帧 GDB 脚本 | `experiments/stack_overflow/gdb/inspect_frame.gdb` | Linux sentinel PASS（`14`）：`rbp - &name = 0x40`、`rbp + 8 - &name = 0x48`；Windows PE 干跑为补充 |
| 格式化字符串 GDB 脚本 | `experiments/format_string/gdb/inspect_vprintf.gdb` | Linux sentinel PASS（`15`）：`fmt == &input`，SysV `va_list` 首个变参 = `&g_authorized`；Windows PE 干跑因 ABI 差异无 sentinel，属预期 |
| GDB 输入夹具 | `experiments/stack_overflow/gdb/{overflow_input.bin,safe_input.txt}`、`experiments/format_string/gdb/safe_input.txt` | 已就绪并核对：`overflow_input.bin` 为 80 字节（`A*72 + B*8`），栈 `safe_input.txt` 为 `Alice\n`，格式化字符串 `safe_input.txt` 为 34 字节正常文本 |
| GDB 证据日志 | `reports/evidence/linux/13-gdb-stack-overflow.log`、`14-gdb-stack-frame.log`、`15-gdb-format.log` | 已生成（2026-12-29） |

## 11. 下一步

1. 三个 GDB 脚本已在 WSL/Linux 上运行，sentinel 全部 PASS（`13`–`15` 日志）；关键行已核对：saved-RIP 槽 = `0x4242...` 且 `$rip` 停在 `ret`、距离 `0x48`、`vprintf` 处 `fmt == &input` 且首个变参为 `&g_authorized`。
2. 正式报告 [`reports/stack-overflow-analysis.md`](../reports/stack-overflow-analysis.md) 与 [`reports/format-string-analysis.md`](../reports/format-string-analysis.md) 已使用这些证据。
3. 进入第 5 周：[`week05-exploit-pwntools.md`](week05-exploit-pwntools.md)，把“能崩溃”变成“能可靠地跳到 `win`”。
