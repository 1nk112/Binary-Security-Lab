# 第 3 周：栈溢出漏洞研究

> **本周研究问题**：为什么一个看似正常的 C 程序，会因为输入数据过长而破坏自己的栈内存，并最终改变函数的返回地址？
>
> **验证状态（2026-12-29 更新）**：编译、崩溃观察、偏移与栈帧确认已在 Linux 上实际完成。`01-build.log` 记录构建成功及预期的 `read` 溢出编译警告；`13-gdb-stack-overflow.log` 记录 `overflow_input.bin` 触发的 `SIGSEGV`、saved-RIP 槽 `0x4242424242424242` 与 `$rip` 停在 `ret`（`0x4012b2`）；`14-gdb-stack-frame.log` 记录 `rbp-&name=0x40`、`rbp+8-&name=0x48`。下文中的偏移 72、崩溃语义与栈布局均以这些日志为准；Windows PE GDB 干跑仅作补充。

## 1. 从 C 代码到栈帧

`src/stack_overflow/vulnerable.c` 的关键逻辑（节选，保留原意）：

```c
void win(void) {                    /* 正常流程从不调用 */
    puts("[+] WIN: reached win() - spawning local /bin/sh");
    execl("/bin/sh", "sh", (char *)NULL);
    ...
}

void handle_input(void) {
    char name[64];
    write(STDOUT_FILENO, "Enter your name: ", ...);
    read(STDIN_FILENO, name, 256);  /* 漏洞：64 字节缓冲区读 256 字节 */
    printf("Hello, %s!\n", name);
}

int main(void) {
    setbuf(stdout, NULL);
    handle_input();
    return 0;
}
```

调用 `handle_input()` 时，发生时序如下（x86-64，编译选项 `-O0 -fno-omit-frame-pointer`）：

1. `main` 调用 `call handle_input`，CPU 把返回地址（`main` 中下一条指令的地址）压入栈，`rsp` 减 8。
2. `handle_input` 的序言（prologue）在本目标中实际是 `push rbp; mov rbp, rsp; sub rsp, 0x40`（`13` 日志反汇编；`0x401259`–`0x40125d`）：保存调用者的 `rbp`，建立自己的栈帧，为 `name[64]` 留出空间。
3. 执行 `read`，把用户输入写入 `name` 起始的位置。
4. 函数结束时的尾声（epilogue）通常为 `leave; ret`：`leave` 等价于 `mov rsp, rbp; pop rbp`，恢复栈和调用者的 `rbp`；`ret` 从栈顶弹出返回地址到 `rip`。

**关键**：返回地址就在栈上，紧挨着局部变量所在区域。只要写入能超过缓冲区边界，就可能改到它。

## 2. `handle_input` 的栈帧布局

源码中的约定（见 `vulnerable.c` 注释）：

```text
name[64]  -> rbp-0x40
saved rbp -> rbp+0x00   （name + 64）
saved rip -> rbp+0x08   （name + 72 = 0x48）
```

用图表示（高地址在上，向下增长）：

```text
高地址
  ┌────────────────────────────────────────┐
  │ main 的栈帧 / 调用者数据                  │
  ├────────────────────────────────────────┤
  │ handle_input 的返回地址（saved RIP）     │  rbp+8   ← 第 73–80 字节写到这里
  ├────────────────────────────────────────┤
  │ 调用者的 rbp（saved RBP）                │  rbp+0   ← 第 65–72 字节写到这里
  ├────────────────────────────────────────┤
  │ name[63]                                │
  │ name[62]                                │
  │                 ...                     │
  │ name[1]                                 │
  │ name[0]                                 │  rbp-0x40 ← 第 1 个字节写在这里
  └────────────────────────────────────────┘
低地址
```

从 `name` 的起始地址开始数：

| 写入的字节范围（从 `name[0]` 起） | 覆盖的位置 | 后果 |
|---|---|---|
| 1–64 | `name[0..63]` | 正常，填满缓冲区 |
| 65–72 | saved RBP | 返回时恢复的 `rbp` 被改；单独发生时不直接控制 `rip`，但会破坏调用者的栈帧 |
| 73–80 | saved RIP | `handle_input` 返回时 `rip` 变成攻击者写入的值 |
| 81 及以后 | 更上层的调用者栈帧 | 进一步覆盖；本项目不需要 |

所以在 0-based 偏移下，**saved RIP 的偏移是 72 字节**（第 73 个字节是 saved RIP 的第一个字节）。`experiments/stack_overflow/exploit.py` 默认使用这个值，并允许用 `--offset` 覆盖，以应对编译器差异。

> “72”（`0x48`）已由 Linux 实测确认：`14-gdb-stack-frame.log` 给出 `$3 = 0x40`（`rbp - &name`）、`$4 = 0x48`（`rbp + 8 - &name`）；`13` 日志也记录 name slot 到 saved-RIP slot 的距离为 72。若 GCC 版本或编译选项不同，偏移可能变化，届时用 `--offset` 和 GDB 重新确认。

## 3. 缓冲区为什么会溢出

`read(STDIN_FILENO, name, 256)` 的第三个参数是**最多读取的字节数**，它告诉内核“最多往 `name` 里写 256 字节”，但 `name` 只有 64 字节。`read` 本身不知道目标缓冲区实际多大；它只按地址和长度写。

- `read` 不会自动追加字符串结束符 `'\0'`，返回值是实际读到的字节数。
- 输入长度小于 64：正常。
- 输入长度在 64–71：覆盖 saved RBP，可能暂时不崩溃，但破坏栈帧。
- 输入长度 ≥ 72：开始改写 saved RIP；执行到 `ret` 时，`ret` 试图把被改写的值装入 `rip`，若地址非法（如 `0x4242...` 是非规范地址）会触发异常，在 Linux 上通常表现为 `SIGSEGV`；GDB 一般停在 `ret` 指令本身。

导致漏洞的**根因**是“向固定大小的栈缓冲区写入时没有做长度限制”，不是 `read` 函数的 bug，也不是 printf 的问题。修复必须从输入边界和缓冲区大小入手。

## 4. 用最小崩溃输入观察控制流被劫持

设计的最小崩溃输入是 `A` × 72 + `B` × 8（共 80 字节），它对应文件 `experiments/stack_overflow/gdb/overflow_input.bin`：

```text
AAAA...A（72 个）BBBBBBBB（8 个）
```

实测结果（[`13-gdb-stack-overflow.log`](../reports/evidence/linux/13-gdb-stack-overflow.log)，2026-12-29）：

1. `name[0..63]` 被 `A` 填满；
2. saved RBP 被 `A` 覆盖为 `0x4141414141414141`（崩溃时 `$rbp = 0x4141414141414141`）；
3. saved RIP 槽（该次运行 `0x7fffffffe558`）被 `B` 覆盖为 `0x4242424242424242`；
4. 进程收到 `SIGSEGV`，GDB 停在 `handle_input` 的 `ret` 指令（`$rip = 0x4012b2`，源码行 61），而不是让 `$rip` 等于 `0x4242...`。backtrace 的 `#1` 为 `0x4242424242424242 in ?? ()`，随后回溯因无法访问 `0x4141414141414149` 而停止；这与“ret 试图加载非规范地址”的预期一致。

以上地址是当次运行示例；栈地址随 ASLR 变化，不应写死。

要在 GDB 中确认，至少观察：

```gdb
(gdb) info registers rip rbp rsp
(gdb) x/16gx $rsp
(gdb) bt
```

Linux 实测正是如此：`13` 日志中 `$rip = 0x4012b2 <handle_input+93>`（`ret` 指令），saved-RIP 槽 `[0x7fffffffe558] = 0x4242424242424242`，backtrace 的 `#1` 为 `0x4242424242424242`，更上层回溯不完整。GDB 脚本 `experiments/stack_overflow/gdb/inspect_overflow.gdb` 自动化了这一过程：在 `handle_input` 原始入口记下 `[$rsp]` 为 saved-RIP 槽，崩溃后检查该槽的值；Linux 日志末尾为 `=== GDB_EVIDENCE_OK: stack_overflow ===`，`scripts/verify_linux.sh` 按前缀 grep 匹配。Windows PE 干跑（`windows-gdb-pe-dryrun.txt`）也观察到 `$rip` 停在 `retq`、saved-RIP 槽为 `0x4242...`，但它是补充性非 Linux 证据。

### 一个容易忽略的细节：没有 NUL 终止

`printf("Hello, %s!\n", name)` 依赖 `name` 中有 `'\0'` 才会停止。正常短输入经 `read` 后**不一定**有 `'\0'`；当输入超过 64 字节且没有零字节时，`%s` 会继续读取栈上的后续字节，输出里可能看到超出预期的字符，甚至读到 saved RBP 之后的内容。这不是另一个独立漏洞，而是“未强制 NUL 终止 + 越界写入”的自然结果。

从漏洞利用的角度看，`printf` 发生在 `ret` 之前；只要它没有在 `ret` 之前崩溃，控制流就仍会走到被覆盖的返回地址。实际调试时若看到“Hello”输出很长或包含非预期字节，不必惊慌，先把注意力放回栈布局。第 5 周的 payload 中地址字节通常含零，`%s` 的输出会在地址里的第一个零字节处截断。

## 5. 调用约定与寄存器（读懂反汇编的前提）

x86-64 System V ABI 中与本周相关的约定：

| 约定 | 内容 |
|---|---|
| 整数/指针参数 | 依次使用 `rdi`、`rsi`、`rdx`、`rcx`、`r8`、`r9`；更多参数从栈上传 |
| 返回值 | `rax` |
| callee-saved（被调用者必须保存） | `rbx`、`rbp`、`r12`–`r15`、`rsp` |
| caller-saved（调用者可被破坏） | `rax`、`rcx`、`rdx`、`rsi`、`rdi`、`r8`–`r11`、`r10` 等 |
| 栈对齐 | 在 `call` 指令执行前，`rsp` 应是 16 的倍数；因此进入被调函数时 `rsp % 16 == 8` |
| 栈方向 | 向低地址增长；返回地址在栈上 |

对照源码里的调用：

- `read(STDIN_FILENO, name, 256)` 编译后大致是 `edi = 0`、`rsi = &name`、`rdx = 256`，然后 `call read@plt`。
- `execl("/bin/sh", "sh", NULL)` 在 `win` 中，参数分别放在 `rdi`、`rsi`、`rdx`。
- `printf("Hello, %s!\n", name)` 的格式串在 `rdi`，`name` 的地址在 `rsi`。

你在 GDB 里单步时，会看到 `read` 调用前的寄存器设置；第 4 周会系统地练这些。

> 栈对齐会在第 5 周变得重要：直接把 `rip` 改成 `win` 时，`win` 入口的 `rsp` 对齐可能不符合 ABI，调用 libc 函数时可能触发 `movaps` 相关崩溃。届时会用 `ret` gadget 补一次“弹栈”，把对齐修正回来。本周只需要知道 ABI 有这个要求。

## 6. 修复版本：`src/stack_overflow/fixed.c`

修复思路分两层：

**第一层：消除根因（有界输入）**

```c
if (fgets(name, sizeof(name), stdin) == NULL) {
    return;
}
name[strcspn(name, "\n")] = '\0';
```

- `fgets(name, sizeof(name), stdin)` 最多读取 `sizeof(name) - 1 = 63` 个字符，并**总是**在末尾写入 `'\0'`；
- `strcspn(name, "\n")` 找到换行并替换为 `'\0'`；没有换行时返回字符串长度，替换末尾的 `'\0'`（无副作用）；
- 多出来的输入留在输入流中，不会进入 `name`，更不会写入栈的其他位置。

**第二层：缓解措施（纵深防御）**

修复版本同时启用 PIE、Canary、NX、Full RELRO、FORTIFY_SOURCE，且用 `-Wformat=2 -Werror=format-security` 编译；这些选项的作用与局限在第 8 周详细分析。修复版还通过 `printf("Hello, %s! (name length: %zu bytes)\n", name, strlen(name))` 输出输入长度——这不是漏洞，而是为了让编译器生成一个真实的 `printf` 调用（从而能观察到 FORTIFY 的 `__printf_chk`），见第 7 周与第 8 周。

`win()` 在修复版中**仍被保留**（注释说明仅作功能对照，正常流程不会调用）。因此“修复版是否安全”不能只看“有没有 `win` 函数”，而要看：攻击者能否通过输入到达它。`check_fixed.py` 会发送同一个溢出 payload，确认没有出现 `WIN` 标记、没有拿到 shell，进程正常退出。

> 注意两个版本的行为差异：`vulnerable` 的 `read` 不删除换行，所以用 `echo Alice |` 喂入时输出会变成 `Hello, Alice` 后面换行再 `!`；`fixed` 会删除换行，并多输出长度。比较时不要把这当作漏洞行为差异，它只是输入处理方式不同。

## 7. 动手实验（Linux 已实测；以下为复现命令）

编译已由 `verify_linux.sh` 实际执行（`01-build.log`）；如需手动重建：

```bash
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab
make clean all
```

正常输入对照（本轮 `verify_linux.sh` 没有保存 `Alice` 的普通输入运行记录；下面是手动复现命令和按代码推导的预期，需以你重跑的输出为准）：

```bash
printf 'Alice' | ./build/stack_overflow/vulnerable
printf 'Alice' | ./build/stack_overflow/fixed
```

手动核对：`fixed` 应输出 `Enter your name: Hello, Alice! (name length: 5 bytes)`（`strlen("Alice") == 5`）；`vulnerable` 用 `read` 且不追加 NUL，`Hello, %s!` 的输出来自栈上 `name` 后续字节，可能不干净，不能只凭设计断言其准确文本。本轮证据日志实际保存的是溢出 payload 的运行结果（见下），普通 `Alice` 运行的原始输出未留档。

最小崩溃输入（仅本地；GDB 步骤实际使用了同一个 80 字节输入 `overflow_input.bin`）：

```bash
python3 -c 'import sys; sys.stdout.buffer.write(b"A"*72 + b"B"*8)' | ./build/stack_overflow/vulnerable
```

实测（`13` 日志）：进程收到 `SIGSEGV`，`$rip` 停在 `ret`（`0x4012b2`），saved-RIP 槽为 `0x4242...`；GDB 在溢出后仍打印了 `Hello, A...B...!`（因为 `printf` 发生在 `ret` 之前）。注意：这只是一次本地崩溃，不是 shell；真正的控制流劫持要到第 5 周把 `B` 换成有效地址。直接 shell 管道运行的原始输出未单独留档，但 GDB 运行的输入字节相同。

第 5 周的 Exploit payload（88 字节）发给修复版（`10` 日志由 `check_fixed.py` 实际执行）：

```bash
# 手动复现；check_fixed.py 会额外检查退出码与输出中无 WIN/flag
python3 -c 'import sys, struct; sys.stdout.buffer.write(b"A"*72 + struct.pack("<Q",0x40101a) + struct.pack("<Q",0x401216) + b"\n")' | ./build/stack_overflow/fixed
```

实测（`10` 日志）：`check_fixed.py` 发送 88 字节 exploit payload（`A*72 + ret 0x40101a + win 0x401216`）再加换行，修复版输出 `Hello, A...! (name length: 63 bytes)`，exit code 0，无 WIN/flag；说明 `fgets` 截断了 72 字节 filler，多出的字节不会覆盖栈。用上面的 80 字节最小崩溃输入手动测试也会得到 `name length: 63`，但证据日志中的那次运行使用的是 88 字节 payload。

GDB 确认偏移（`14` 日志已实际执行并记录）：

```bash
gdb -q ./build/stack_overflow/vulnerable
```

```gdb
(gdb) set disassembly-flavor intel
(gdb) disassemble handle_input
(gdb) break handle_input
(gdb) run < experiments/stack_overflow/gdb/safe_input.txt
(gdb) p/x $rbp
(gdb) p/x &name
(gdb) p/x (char *)$rbp + 8 - (char *)&name    # 实测 0x48 = 72
```

`14` 日志的实际值：`handle_input rbp = 0x7fffffffe550`、`&name = 0x7fffffffe510`、`rbp-&name = 0x40`、`rbp+8-&name = 0x48`；末尾为 `=== GDB_EVIDENCE_OK: stack_frame ===`。这些栈地址是当次运行示例。

如果真实偏移不是 72，把结果记录到研究日志，并用 `--offset` 运行第 5 周的 Exploit；不要为了“凑出 72”去改源码布局。偏移变化本身就值得分析（编译器版本、栈对齐、额外的局部变量等）。

## 8. 安全边界

- 只在本地、隔离的进程里运行这些故意存在漏洞的程序；不要把 `build/stack_overflow/vulnerable` 暴露成网络服务，也不要把 payload 用在别人的程序上。
- 崩溃输入可能生成 core 文件（`.gitignore` 已忽略 `core`/`core.*`）；若不想生成，可在当前 shell 执行 `ulimit -c 0`（只影响该 shell，不会改变系统配置）。
- 本实验的 `win()` 只启动本机 `/bin/sh`，flag 是仓库内的教学占位符；`experiments/stack_overflow/exploit.py` 只使用本地进程，不连接远程目标。
- 不要将关闭 PIE/Canary/NX 的编译选项复制到真实项目；它们仅用于教学隔离变量。

## 9. 自测题

<details>
<summary>1. 为什么 saved RIP 偏移是 72 而不是 64？</summary>

`name` 占 64 字节；紧接在它上面（高地址方向）的是 saved RBP 占 8 字节；再往上才是 saved RIP。因此从 `name` 起始地址到 saved RIP 的距离是 64 + 8 = 72。填满 64 字节只到缓冲区边界；再写 8 字节改 saved RBP；第 73 个字节才进入 saved RIP。
</details>

<details>
<summary>2. 为什么 `printf("Hello, %s!\n", name)` 不是漏洞的根因？</summary>

`printf` 只是按 `name` 的内容输出；真正的漏洞是 `read(STDIN_FILENO, name, 256)` 允许把 256 字节写进 64 字节的栈缓冲区，导致返回地址被改写。即使把 `printf` 换成 `puts`，溢出依然存在。修复需限制输入长度（如 `fgets`），而不是只改输出函数。
</details>

<details>
<summary>3. 为什么 `read` 读取 80 字节后，栈上的 saved RBP 和 saved RIP 会变成 A 和 B？</summary>

`read` 把字节从 `name[0]` 起按地址递增依次写入，不会在 64 字节处停止。偏移 64–71 对应 saved RBP，写入的是 8 个 `A`；偏移 72–79 对应 saved RIP，写入的是 8 个 `B`。小端并不影响“每个字节按顺序写入”，只是把 8 个 `B` 解释成地址时得到 `0x4242424242424242`。
</details>

<details>
<summary>4. 修复版把 `fgets` 的 size 设为 `sizeof(name)`，为什么不会越界？</summary>

`fgets(buf, n, stream)` 最多读取 `n - 1` 个字符，并在末尾写入 `'\0'`。`sizeof(name)` 是 64，所以最多写 63 个输入字节 + 1 个终止符，正好不越界。
</details>

<details>
<summary>5. 如果输入只有 40 字节，会溢出吗？</summary>

不会。`read` 最多写入 40 字节，全部落在 `name[0..39]` 内。但要注意第 4 节提到的 NUL 终止问题：40 字节输入后栈上可能没有 `'\0'`，`printf("%s")` 可能继续读到栈上的其他内容；这是未终止字符串导致的信息泄露/输出异常，与覆盖返回地址是两回事。
</details>

<details>
<summary>6. 为什么修复版还保留 `win()`？</summary>

为了做“功能对照”：两版有相同的交互和符号，唯一差别是输入处理与保护选项。这样 `check_fixed.py` 可以用同一个溢出 payload 验证“修复版没有被劫持”，而不是因为 `win` 被删掉才“看起来安全”。当然，真实项目里应删除不需要的危险功能；本实验保留了它并注明正常流程不会调用。
</details>

## 10. 本周产出与状态

| 产出 | 位置 | 状态 |
|---|---|---|
| 漏洞版本源码 | `src/stack_overflow/vulnerable.c` | 已就绪 |
| 修复版本源码 | `src/stack_overflow/fixed.c` | 已就绪 |
| 编译目标 | `build/stack_overflow/{vulnerable,fixed}` | Linux 构建已成功（`01-build.log`；vulnerable 有预期的 read 溢出警告） |
| 最小崩溃输入 | `experiments/stack_overflow/gdb/overflow_input.bin` | 已就绪（80 字节：`A*72 + B*8`）；已在 `13` GDB 日志中使用 |
| 偏移与栈帧 GDB 证据 | `experiments/stack_overflow/gdb/{inspect_overflow,inspect_frame}.gdb` | Linux sentinel 均 PASS（`13`/`14` 日志；偏移 `0x48`、saved-RIP 槽 `0x4242...`）；Windows PE 干跑为补充 |
| 利用与修复验证 | `experiments/stack_overflow/{exploit.py,check_fixed.py}`、`flag.txt` | Linux 实测：Exploit 成功（`09`），修复版负向检查 PASS（`10`） |

记录建议：把实际偏移、崩溃时 saved-RIP 槽的值、`$rip`/`$rbp`/`$rsp`、`name` 和 `rbp+8` 的距离、`read` 的返回值、修复版同输入下的行为，全部记入 `research-log.md`；若偏移与 72 不同，以实测为准并在 `reports/` 里说明原因。

## 11. 下一步

1. GDB 偏移与崩溃点已在 Linux 确认（`13`/`14` 日志）；第 4 周可进一步对照 [`week04-gdb-reverse.md`](week04-gdb-reverse.md) 的脚本与手工观察。
2. ret2win 与修复版回归已完成（`09`/`10` 日志）；见第 5 周 [`week05-exploit-pwntools.md`](week05-exploit-pwntools.md)。
3. 如果要进一步观察 NUL 终止/`printf` 输出差异，可在 WSL 中手动运行 `Alice` 或其他短输入，把结果与 `fixed` 的 `name length` 对照并记入研究日志。
