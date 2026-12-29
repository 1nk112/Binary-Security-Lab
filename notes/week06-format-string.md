# 第 6 周：格式化字符串漏洞

> **本周研究问题**：当用户输入被当作 `printf` 的 format string 时，为什么可以泄露地址、甚至改写内存？为什么这个漏洞在 PIE、Canary、NX、Full RELRO 全部开启时依然能成功？
>
> **验证状态（2026-12-29 更新）**：漏洞版、修复版、Exploit、修复检查与 GDB 脚本均已在 WSL2 Ubuntu 24.04.5 上实际运行。`11-format-exploit.log` 记录 `g_authorized` 偏移 `0x4030`、`%1$p` 泄露 `0x63249763b030`（PIE base `0x632497637000`，与 `/proc/<pid>/maps` 一致）、`%4919c%1$hn` 写入后 `[+] Access granted.` 从第 4920 字节开始并打印 flag；`12-format-fixed-check.log` 记录修复版两个 probe 逐字回显、只有 `Access denied`、exit 0；`15-gdb-format.log` 记录 SysV `va_list` 首个变参等于 `&g_authorized`。地址均为当次运行示例（ASLR）。

## 1. 漏洞来自哪里

`src/format_string/vulnerable.c` 的核心如下：

```c
volatile unsigned long g_authorized = 0;

__attribute__((noinline))
static void show_banner(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);        /* 漏洞：fmt 来自用户输入 */
    va_end(ap);
    putchar('\n');
}

int main(void)
{
    char input[256];
    ...
    if (fgets(input, sizeof(input), stdin) == NULL) return 0;
    input[strcspn(input, "\n")] = '\0';

    show_banner(input, &g_authorized);   /* 第 1 个 variadic 参数是 &g_authorized */

    if (g_authorized == 0x1337) {
        puts("[+] Access granted.");
        puts("FLAG{format_string_lab_local_only}");
    } else {
        puts("[-] Access denied.");
    }
    return 0;
}
```

与栈溢出不同，这里**没有越界写入**：`fgets` 最多读 255 字节，输入缓冲区 `input[256]` 足够。问题在于程序把 `input` 当成了格式串：

```c
printf(user_input);      // 危险：用户控制格式串
printf("%s", user_input); // 正确：用户输入只是数据
```

`printf` 家族函数会根据格式串里的 `%` 指令去读取变参、按类型解释、甚至写内存。也就是说，**格式串同时是“数据”和“指令”**；用户控制了它，就控制了参数的解析方式。

## 2. 变参函数与 `%1$p`：为什么会泄露 `&g_authorized`

`show_banner(const char *fmt, ...)` 是变参函数：

- 第一个参数 `fmt` 是固定参数，在 x86-64 下通过 `rdi` 传递；
- 后面的可变参数从 `rsi`、`rdx`、`rcx`、`r8`、`r9` 开始，再往后走栈；
- `va_start(ap, fmt)` 初始化 `va_list`；`vprintf(fmt, ap)` 按格式串从 `ap` 中取参数。

本程序的调用是：

```c
show_banner(input, &g_authorized);
```

所以：

- `fmt` = `input` 的地址（`rdi`）；
- **第 1 个 variadic 参数** = `&g_authorized`（`rsi`）。

glibc 支持“位置参数”写法 `%n$...`（POSIX 也有定义）：

- `%1$p`：把第 1 个 variadic 参数当成指针打印出来 → 输出 `&g_authorized` 的地址；
- `%2$p`：第 2 个 variadic 参数（本程序没有显式传入；会从寄存器保存区/栈上取到别的值，不要依赖）；
- `%1$s`：把第 1 个参数当字符串地址解引用（本项目不需要）。

因此发送 `%1$p` 时，程序会向 stdout 打印 `&g_authorized` 的十六进制地址；因为 `g_authorized` 仍为 0，随后应走 `[-] Access denied.` 分支。`11` 日志记录了脚本解析出的泄露值 `0x63249763b030`（当次运行示例；减去 ELF 偏移 `0x4030` 得到 PIE base `0x632497637000`），但 run 1 的完整 stdout 未逐字保存；`[-] Access denied.` 是该分支的代码行为。

### 用 PIE 符号偏移验证泄露

`format_string/vulnerable` 用 `-fPIE -pie` 编译，因此 `g_authorized` 符号的 `st_value` 是相对 PIE 基址的偏移。加载后：

```text
运行时地址 = PIE 加载基址 + g_authorized 的符号偏移（st_value）
```

PIE 加载基址按页对齐（低 12 位为 0）。因此：

```text
PIE base ≈ leaked_address - ELF.symbols["g_authorized"]
```

检查 `(leak - symbol) & 0xfff == 0`（以及数值合理）即可确认泄露值与符号对应。`experiments/format_string/exploit.py` 的第一次启动就是做这个验证；`--skip-leak-check` 可跳过，但**默认必须执行**。

> 注意：本次写入并不需要知道 PIE 基址。因为程序自己把 `&g_authorized` 作为 variadic 参数传给了 `show_banner`，攻击者用 `%1$hn` 就能直接写它。泄露实验的意义是：验证参数位置的理解、展示“信息泄露”这一原语，以及解释如果换成一般程序（指针不在参数里）时，泄露会如何帮助绕过 PIE/ASLR。**不要把本实验描述成“完全任意地址写”。** 详见第 8 节。

## 3. `%n` 家族：把“已输出字符数”写入内存

`%n` 是格式化字符串里最危险的转换：

| 写法 | 写入宽度 | 参数类型 |
|---|---|---|
| `%n` | 4 字节（`int`） | `int *` |
| `%hn` | 2 字节（`short`） | `short *` / `unsigned short *` |
| `%hhn` | 1 字节 | `char *` |
| `%ln` | 8 字节（`long`） | `long *` |

它的语义是：**把“到目前为止已经输出的字符数”写到对应参数指向的地址**。例如：

```c
int n;
printf("ABCDE%n", &n);   // 输出 ABCDE，然后 n = 5
```

结合宽度控制，就可以精确控制写入的数值：

```c
printf("%10c%hn", 'X', &n);   // 输出 10 个字符，n = 10
```

本实验的 payload 是：

```text
%4919c%1$hn
```

- `%4919c`：以宽度 4919 输出一个字符（用空格补齐），使“目前已输出字符数”变成 **4919**；
- `%1$hn`：把 4919（即 `0x1337`）写入第 1 个 variadic 参数指向的地址，即 `&g_authorized` 的低 2 字节；
- `g_authorized` 的初值是 0；低 16 位被写成 `0x1337` 后，整个 8 字节值就是 `0x1337`（高 6 字节保持 0）；
- `main` 的 `if (g_authorized == 0x1337)` 成立，输出 `[+] Access granted.` 与 flag。

数值关系：`0x1337 = 1×4096 + 3×256 + 3×16 + 7 = 4096 + 768 + 48 + 7 = 4919`。

`%c` 会消耗一个 variadic 参数（这里第 1 个参数 `&g_authorized` 的整数值被当作字符输出），`%1$hn` 再按位置 1 取同一个参数作为指针。`printf` 的输出在 `%4919c` 时先输出 4919 个字符，`%hn` 写入 4919，`va_end` 之后 `putchar('\n')` 再输出换行。`11` 日志实际确认 `%4919c` 输出了 4919 字节，`[+] Access granted.` 从第 4920 字节开始。

> **关于混用位置参数**：按 POSIX，同一格式串中混用位置（`%n$...`）与非位置转换属未定义行为（`$` 位置写法本身也不是 ISO C 标准的一部分，而是 POSIX/glibc 扩展）；`%4919c%1$hn` 正是“顺序 `%c` + 位置 `%hn`”的混合写法。glibc 的实现接受这种组合，并通常把非位置的 `%c` 映射到第 1 个 variadic 参数，因此这里依赖的是 glibc/x86-64 的具体行为；脚本也通过“`[+] Access granted.` 必须从第 4920 字节开始”的检查来验证真实字符数，而不是只相信格式串语义。本实验按 `docs/architecture.md` 契约使用 `%4919c%1$hn`；**2026-12-29 的 Linux（glibc 2.39）实测已确认该组合按预期工作**（`11` 日志）。若在其它 libc 上出现异常，可尝试完全位置化的 `%1$4919c%1$hn`，并把结果记录到研究日志。

### 为什么用 `%hn` 而不是 `%n` / `%ln`

`g_authorized` 是 8 字节的 `unsigned long`，初值为 0。用 `%hn` 只写低 2 字节（`0x1337`），高 6 字节保持 0，正好得到 `0x1337`。用 `%n` 会写 4 字节、`%ln` 会写 8 字节；虽然在本例这个初值为 0 的独立变量上数值结果也可能正确，但写入更宽、风险更大（如果相邻数据或目标变量初值不是 0，后果不同）。用最窄的 `%hn` 精确控制 2 字节，更能体现“按需选择写宽度”的原则。

> **类型说明（严格按 C 标准）**：`%hn` 的规范参数类型是 `short *`，而本程序传入的是 `unsigned long *`（`&g_authorized`）；二者宽度并不一致。本实验依赖 x86-64/glibc 下 `%hn` 向该地址写入低 2 字节的行为，属于受控的教学用法；不要把它当成可移植、类型安全的通用写法。若把目标换成普通 `unsigned short` 变量，或按标准类型传参，会更严谨；本仓库保留 `g_authorized` 为 8 字节，是为了与“只写低 2 字节、高 6 字节保持 0”的演示一致。

## 4. 为什么所有常见保护都没挡住

`format_string/vulnerable` 的编译选项（见 `Makefile`）是：

```text
-O0 -g -fno-omit-frame-pointer -fstack-protector-strong -fPIE
-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
```

即：PIE、Canary、NX、Full RELRO 都开启了，只有 FORTIFY 被刻意关闭。为什么仍能被攻击？

| 保护 | 本实验中的情况 | 为什么没有阻止 |
|---|---|---|
| PIE | 开启，`g_authorized` 在随机基址上 | 程序把 `&g_authorized` 直接作为参数传进来，`%1$hn` 不需要知道基址；`%1$p` 还能泄露基址 |
| Stack Canary | 开启 | 攻击没有覆盖返回地址；Canary 不检查 `.bss` 中的数据 |
| NX | 开启 | 攻击只做数据写入（把 0 变成 `0x1337`），没有在栈上执行代码 |
| Full RELRO | 开启 | RELRO 保护的是 GOT 等重定位区域；`g_authorized` 是普通的可写全局变量，不在受保护范围 |
| FORTIFY | **刻意关闭** | glibc 的 `__printf_chk` 等 FORTIFY 版本在格式串位于可写内存时会拒绝 `%n`，会掩盖本实验要展示的漏洞；源码中还有 `#error` 防止误开 |
| 编译器警告 | 无法直接发现 | `input` 先进入 `show_banner` 再传入 `vprintf`，不是直接 `printf(input)`；`-Wformat-security` 很难跨函数发现这个设计缺陷 |

这张表说明一个核心结论：**缓解措施保护的是“某些攻击路径/某些数据”，而不是程序的“正确性”。** 把用户输入当格式串是设计缺陷，必须从 API 使用方式上修复。PIE 可以被泄露绕过，Canary 无法保护非栈数据，NX 不阻止数据改写，RELRO 只保护特定区域。

### 关于 FORTIFY 与 `%n`

glibc 在启用 `_FORTIFY_SOURCE` 时，可能把 `printf`/`vprintf` 替换为 `__printf_chk`/`__vprintf_chk`；当格式串位于可写内存时，带 `%n` 的格式串会被拒绝（常见报错为 `*** %n in writable segment detected ***`，并 abort）。本实验的 `input[256]` 是可写的栈数组，因此必须把漏洞版编成 **不启用 FORTIFY**；`make` 的 `FMT_VULN` 配置与源码中的 `#error` 检查都是为此服务。

注意：FORTIFY 对 `%n` 的限制不等于“修好了格式化字符串漏洞”。即使不支持 `%n`，`%p`/`%s` 等信息泄露仍可能发生（具体取决于 glibc 版本与调用方式）；真正的修复是不要用用户输入做格式串。

## 5. 修复版本：`src/format_string/fixed.c`

修复版本的做法：

```c
int main(void)
{
    char input[256];
    ...
    if (fgets(input, sizeof(input), stdin) == NULL) return 0;
    input[strcspn(input, "\n")] = '\0';

    printf("You said: %s (length=%zu)\n", input, strlen(input));
    puts("[-] Access denied.");
    return 0;
}
```

要点：

1. **输入永远不是格式串**：格式串是字面量，用户输入只能作为 `%s` 的参数被打印；`%1$p`、`%4919c%1$hn` 都只会被当作普通字符输出。
2. **移除了变参 helper 和授权指针**：没有 `show_banner(input, &g_authorized)`，也没有 `g_authorized` 全局变量作为写入目标。
3. **保留 `[-] Access denied.`**：便于修复版检查脚本判定“攻击未成功”。
4. **启用 FORTIFY 与 `-Wformat=2 -Werror=format-security`**；编译成功本身也说明代码里没有 `printf(user_input)` 这种写法（`-Wformat-security` 会对非常量格式串报警）。
5. 额外输出长度 `strlen(input)` 的目的与栈修复版一样：让 `printf` 保持真实的变参调用，便于在 `-O2` 下观察 FORTIFY 生成的 `__printf_chk`，而不是被优化成 `puts`。

修复版使用 `printf("You said: %s (length=%zu)\n", input, strlen(input))`，输出会包含输入文本字面量；因此发送 `%4919c%1$hn` 时会看到它被原样打印，随后是 `[-] Access denied.`。

## 6. Exploit 流程（`experiments/format_string/exploit.py`）

脚本做**两次本地启动**（每次都是 `process()`，仅本机）：

**第一次：泄露与验证**

1. 启动 `build/format_string/vulnerable`，等提示 `Enter banner text: `；在发送 payload 前，脚本会尽量读取 `/proc/<pid>/maps` 中该二进制 offset 0 的映射基址（用于交叉核对；不可用或有歧义时只记录，不据此单独判失败）；
2. 发送 `%1$p`（`sendline`，因为目标用 `fgets` 读取，换行会被 `strcspn` 去掉）；
3. 读取剩余输出，要求其中包含 `[-] Access denied.`（说明程序走到了正常的拒绝分支）；
4. 从输出中提取第一个 `0x...` 十六进制数作为泄露地址；
5. 用 `ELF("build/format_string/vulnerable")` 读取 `g_authorized` 的符号偏移；
6. 计算 `base = leak - symbol_offset`，检查：
   - 泄露地址的低 12 位与符号偏移的低 12 位一致（`leak & 0xfff == offset & 0xfff`）；
   - `base` 页对齐（`base & 0xfff == 0`）且在合理的用户空间范围内；
   - 若 `/proc/<pid>/maps` 中 offset 0 的映射基址唯一，则还要求 `maps_base == base`；
7. 该进程未修改 `g_authorized`，会输出 `[-] Access denied.` 后退出。

**第二次：写入并触发授权**

1. 重新启动目标（PIE 基址可能不同，但不需要它）；
2. 发送 `%4919c%1$hn`；
3. 等待并确认输出包含 `[+] Access granted.` 与 `FLAG{format_string_lab_local_only}`；
4. **字节计数检查**：`%4919c` 应正好输出 4919 个字符（而不是 4919 + 换行），`putchar('\n')` 再输出 1 个换行，因此 `[+] Access granted.` 应从输出（去掉提示后）的第 4920 个字节开始；脚本会检查该位置；
5. 成功后脚本返回 0。

`--skip-leak-check` 是可选的调试开关：跳过第一次泄露验证，仍执行第二次写入。默认必须做泄露验证（契约要求）。

注意：

- 两次运行不能合并：如果在同一个格式串里先 `%p` 再 `%hn`，前面的输出会改变字符计数，导致写入值不是 0x1337。泄露与写入分开是最清晰的做法。
- 脚本用 `sendline` 发送，因为目标用 `fgets` 读取并按 `strcspn` 去掉换行；换行会被去掉。
- 使用 `.venv/bin/python` 运行，否则可能找不到 pwntools。
- 这里的 `base` 验证用于理解参数位置与 ASLR；**写入本身不依赖泄露**，因为 `&g_authorized` 已由程序作为第 1 个 variadic 参数传入。

### 修复版检查：`experiments/format_string/check_fixed.py`

它只用 Python 标准库（不需要 pwntools），需要 `experiments/format_string/flag.txt` 存在（脚本从该文件读取应当不出现的 flag；缺失或为空返回 1）。它对 `build/format_string/fixed` 各发一次两个 probe：`%1$p`（泄露探针）与 `%4919c%1$hn`（写入探针），每次追加换行。每个 probe 都要求：

- 进程在超时内以退出码 0 正常结束；
- 输出**逐字回显**了 payload（包含 `You said:` 且 payload 原样出现），说明它被当作数据打印；
- 输出包含 `[-] Access denied.`；
- 不出现 `[+] Access granted.` 或 `Access granted` 字样；
- 不出现 `flag.txt` 中记录的 lab flag（若修复版被授权，就会打印它并出现 `[+] Access granted.`）。

两个 probe 都通过时打印 `[+] PASS: both payloads were echoed as ordinary data; the fixed target exited normally and only the denial path was printed.` 并返回 0；任一失败返回 1。`--timeout` 必须大于 0，否则返回 2。`scripts/verify_linux.sh` 步骤 `12-format-fixed-check` 还会断言日志中不出现 `[+] Access granted.`。

## 7. 动手实验（Linux 已实测；以下为复现命令）

`verify_linux.sh` 已实际执行 `make all`、Exploit 与修复检查（`11`/`12` 日志）；手动复现：

```bash
make clean all
.venv/bin/python experiments/format_string/exploit.py
.venv/bin/python experiments/format_string/check_fixed.py
```

不用 pwntools 的手工观察（本轮证据由脚本采集；以下为可选复现）：

```bash
echo '%1$p' | ./build/format_string/vulnerable
echo '%4919c%1$hn' | ./build/format_string/vulnerable
echo '%4919c%1$hn' | ./build/format_string/fixed
```

实测结果与预期对照（以 `11`/`12` 日志为准）：

- 泄露（`11`）：脚本记录泄露值 `0x63249763b030`，计算 PIE base `0x632497637000`，与 `/proc/<pid>/maps` 交叉核对一致；run 1 的完整 stdout 未逐字保存，`g_authorized` 仍为 0 时应走 `[-] Access denied.` 分支。地址每次运行可能不同（PIE + ASLR）；手工 `echo` 时输出格式可能略有差异。
- 写入（`11`）：`%4919c` 实际输出 4919 字节，`[+] Access granted.` 从第 4920 字节开始，并输出 `FLAG{format_string_lab_local_only}`。
- 修复版（`12`）：写入 probe `%4919c%1$hn` 输出 `You said: %4919c%1$hn (length=11)`，随后 `[-] Access denied.`，无 flag；泄露 probe `%1$p` 也逐字回显并 `length=4`、`Access denied`。

`scripts/verify_linux.sh` 的步骤：

- `11-format-exploit`：运行 `exploit.py`，断言日志中出现 `[+] Access granted.` 与 `FLAG{format_string_lab_local_only}`；已通过；
- `12-format-fixed-check`：运行 `check_fixed.py`，断言日志中不出现 `[+] Access granted.`；已通过。

## 8. 本实验的边界：受控写 vs 完全任意写

这是研究报告必须如实说明的一点：

- 本实验的 `%1$hn` 写入的是**程序主动传入的 `&g_authorized`**。攻击者没有自己把任意地址放到参数位置上；因此它演示的是“格式化字符串带来的受控写入”，**不等价于一般意义上的任意地址写**。
- 在真实漏洞中，攻击者通常需要先找到“自己输入的数据在变参列表中的位置”，把目标地址（如 GOT 项、返回地址）放进输入缓冲区，并用 `%n`/`%hn` 向它写入；这通常需要泄露、多次写入、甚至 `fmtstr_payload` 这类自动化。由于 PIE/ASLR，通常还要配合信息泄露绕过。
- 本实验额外启用 PIE、Canary、NX、Full RELRO，是为了证明“保护齐全也不代表逻辑正确”；但 `g_authorized` 的可写是程序逻辑本身提供的，不是绕过保护的结果。不要把本实验写成“成功绕过了 Full RELRO”。
- 扩展方向（仅在报告中讨论，本项目不交付利用代码）：若能控制变参列表中的地址，可用 pwntools 的 `fmtstr_payload(offset, {addr: value})` 构造任意写；这需要把目标地址嵌入格式串并确定偏移。堆漏洞（UAF/Double Free）同样只作为扩展路线讨论。

## 9. 常见失败与排查

| 现象 | 可能原因 | 处理 |
|---|---|---|
| 发送 `%1$p` 后没有看到地址 | 输入未送达/提示等待错误；或 `fgets` 读了空行 | 检查 `recvuntil` 的提示字符串；检查 `sendline` 与换行；用 GDB 确认 `vprintf` 收到格式串 |
| 泄露值与 `g_authorized` 符号不对应 | 参数位置不对（不是第 1 个变参）；PIE/符号偏移读错 | 用 GDB 在 `vprintf` 处看 `rsi`/`va_list`；用 `readelf -sW` 查 `g_authorized`；确认用的是 `vulnerable` 目标 |
| 写入后仍 `Access denied` | 计数不是 4919（前缀/换行影响）；`%hn` 位置不对；误开了 FORTIFY；`g_authorized` 初值变了 | 用独立进程、无前缀发送 `%4919c%1$hn`；检查 `readelf -d`/`elfscope security` 的 FORTIFY 状态；确认 `g_authorized` 为 0；用 GDB 在 `main` 的 `if` 前看变量值 |
| 程序输出 `%n in writable segment` 或类似报错 | glibc FORTIFY 在起作用 | 检查 `Makefile` 的 `FMT_VULN_CFLAGS` 与源码中的 `#error` 守卫；确认编译时 FORTIFY 被关闭 |
| 修复版仍然输出 `Access granted` | 用错了二进制，或修复版没有按设计编译 | 确认运行的是 `build/format_string/fixed`；阅读 `fixed.c`；检查是否误用旧产物（`make clean all`） |
| `recvuntil` 读不到 `Access granted` | 输出 4919 字符被截断/超时太短；进程提前退出 | 增大接收超时；接收直到固定标记；检查目标退出码 |

## 10. 自测题

<details>
<summary>1. 为什么 `%1$p` 泄露的是 `&g_authorized`，而不是 `g_authorized` 的值？</summary>

`show_banner(input, &g_authorized)` 把 `&g_authorized` 作为第 1 个 variadic 参数传入。`%p` 把参数当作指针值打印，不会解引用，所以打印的是地址本身。若写 `%1$s`，则会把该地址当字符串地址解引用（这里不适合，因为 `g_authorized` 是整数）。要读它的值，可用 `%1$lx`（把第 1 个参数按 `unsigned long` 打印，本实验未使用）。
</details>

<details>
<summary>2. 为什么 `%4919c%1$hn` 能把 `g_authorized` 变成 `0x1337`？</summary>

`%4919c` 正好输出 4919 个字符；`%hn` 把已输出字符数（4919）按 2 字节写入第 1 个参数指向的地址。`g_authorized` 初值为 0，所以低 16 位变成 0x1337 后整个值就是 0x1337。若前面还有其它输出字符，计数会不同，写入值也会不同。
</details>

<details>
<summary>3. 为什么不用 `%n` 直接写，而用 `%hn`？</summary>

`%n` 写 4 字节，`%hn` 写 2 字节，`%ln` 写 8 字节。用最窄的宽度只修改低 16 位，对相邻数据和初值条件的依赖最小；`g_authorized` 初值为 0，只需低 16 位写入 0x1337 即可满足判断。
</details>

<details>
<summary>4. 为什么开启了 Canary 和 NX，漏洞仍然成立？</summary>

Canary 在函数返回时检查栈上的哨兵，主要防止返回地址/栈数据被溢出改写；本攻击没有栈溢出，只写 `.bss` 里的普通变量，所以不会触发 Canary。NX 防止执行栈/数据区中的代码；本攻击没有注入代码，只是数据写入，所以不受影响。
</details>

<details>
<summary>5. 为什么 Full RELRO 也挡不住？什么情况下 RELRO 会起作用？</summary>

Full RELRO 让 GOT（以及其它重定位相关区域）在加载后只读，防止“改写 GOT 项劫持间接调用”。本实验目标是 `g_authorized`，它位于普通的可写数据区，不在 RELRO 保护范围，所以改写它不受影响。如果攻击者试图写 `printf` 的 GOT 项，Full RELRO 会增加难度（通常需要先通过其它原语修改页表/别的结构，或改其它可写目标）。
</details>

<details>
<summary>6. 修复版的 `printf("You said: %s ...", input, strlen(input))` 为什么安全？</summary>

格式串是编译器放进只读数据的字面量，只有 `%s` 和 `%zu`，没有 `%n`；`input` 作为 `%s` 的参数被当作字符串数据复制到输出，输入里的 `%` 不会被二次解析。即便 `input` 中含有 `%4919c%1$hn`，它也只是普通文本。
</details>

<details>
<summary>7. 为什么必须关闭 `vulnerable` 的 FORTIFY？</summary>

FORTIFY 版本的 `printf`/`vprintf`（`__printf_chk` 等）在格式串位于可写内存时可能拒绝 `%n`，从而让本实验的写入演示失败，掩盖漏洞。为了展示“格式化字符串本身导致的问题”，漏洞版关闭 FORTIFY；修复版则开启 FORTIFY（但根因修复仍是把输入当数据）。
</details>

<details>
<summary>8. 本实验是否等价于“任意地址写”？</summary>

不等价。`%1$hn` 写的是程序作为参数传入的 `&g_authorized`，不是攻击者任意指定的地址。通用格式化字符串利用需要把目标地址放入变参列表（或利用其它机制），通常还需泄露地址绕过 ASLR/PIE；本实验没有实现这一步。研究报告必须如实区分“受控写”和“任意写”。
</details>

## 11. 本周产出与状态

| 产出 | 位置 | 状态 |
|---|---|---|
| 漏洞版本源码 | `src/format_string/vulnerable.c` | 已就绪；含 FORTIFY 禁用守卫 |
| 修复版本源码 | `src/format_string/fixed.c` | 已就绪 |
| 两次启动的 Exploit | `experiments/format_string/exploit.py` | Linux 实测成功（`11`）：泄露与 `/proc/maps` 一致、写入 0x1337、grant/flag、第 4920 字节检查通过 |
| 修复版检查 | `experiments/format_string/check_fixed.py` | Linux 实测 PASS（`12`）：两个 probe 逐字回显、`length=4`/`length=11`、仅 `Access denied`、exit 0 |
| 实验说明 | `experiments/format_string/README.md` | 已落盘并核对；`%hn`/`%n`/`%ln` 字节数、类型不匹配与 POSIX/ISO C 边界说明已对齐 |
| 教学 flag | `experiments/format_string/flag.txt` | 已就绪：`FLAG{format_string_lab_local_only}`；两个脚本都会读取它 |
| GDB 观察脚本 | `experiments/format_string/gdb/inspect_vprintf.gdb` | Linux sentinel PASS（`15`）：SysV `va_list` 首个变参 = `&g_authorized`；Windows PE 干跑因 ABI 差异无 sentinel，属预期 |
| 运行证据 | `reports/evidence/linux/11-format-exploit.log`、`12-format-fixed-check.log`、`15-gdb-format.log` | 已生成（2026-12-29） |

## 12. 下一步

1. Exploit、修复版检查和 GDB 脚本已在 WSL/Linux 上运行；实际泄露地址 `0x63249763b030`、PIE base `0x632497637000`（当次示例）见 `11` 日志；`g_authorized` 最终值 `0x1337` 由 `11` 日志的授权分支与字节位置检查间接确认（未直接打印变量值），`12` 为修复版对照、`15` 为 GDB 参数观察。
2. 真实输出与“受控写 vs 任意写”的边界已写入 [`reports/format-string-analysis.md`](../reports/format-string-analysis.md)。
3. 进入第 7 周：[`week07-elfscope.md`](week07-elfscope.md)，把前面手工看到的保护机制与 ELF 结构用工具自动识别。
