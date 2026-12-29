# 格式化字符串漏洞实验分析

**日期**：2026-12-29（Linux 实测回填版）
**关联文件**：[`src/format_string/vulnerable.c`](../src/format_string/vulnerable.c)、[`src/format_string/fixed.c`](../src/format_string/fixed.c)、[`experiments/format_string/`](../experiments/format_string/)

> **验证状态（必读）**
>
> - **Linux 目标已实测（2026-12-29，WSL2 Ubuntu 24.04.5 / GCC 13.3.0 / glibc 2.39 / GDB 15.1），全部通过**：构建、格式化字符串 exploit、`check_fixed.py`、Linux GDB `va_list` 断言。证据：[`11-format-exploit.log`](evidence/linux/11-format-exploit.log)、[`12-format-fixed-check.log`](evidence/linux/12-format-fixed-check.log)、[`15-gdb-format.log`](evidence/linux/15-gdb-format.log)。一键验证总结果：**26 checks passed, 0 failed**（[`summary.txt`](evidence/linux/summary.txt)）。
> - 补充性的 **Windows PE** 结果仍保留：`inspect_vprintf.gdb` 停在 `show_banner`，`fmt` 与 `input` 地址相同；随后在 `ap[0].gp_offset` 处因 MinGW 的 `va_list` 是 `char *` 而失败、退出码 1、**没有 sentinel**。这是 ABI 不匹配的预期结果，**不能据此声称格式串 GDB 断言已通过**；Linux 的通过结论见 [`15`](evidence/linux/15-gdb-format.log)。Windows PE 证据：[`reports/evidence/windows-gdb-pe-dryrun.txt`](evidence/windows-gdb-pe-dryrun.txt)。
> - Windows 上未运行 `exploit.py` / `check_fixed.py` 的完整路径（没有 Linux 目标）；这些由 Linux 实测覆盖。

---

## 1. 漏洞概述

`vulnerable.c` 把用户的 banner 输入直接作为 `vprintf` 的格式串：

```c
volatile unsigned long g_authorized = 0;

static void show_banner(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);   /* 漏洞：fmt 由用户控制 */
    va_end(ap);
    putchar('\n');
}

int main(void)
{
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

这是一个 **CWE-134: Use of Externally-Controlled Format String**。正常路径只希望把输入当文字打印，但 `show_banner` 的 `fmt` 位于可写栈数组，且第一个 variadic 参数恰好是 `&g_authorized`。因此：

- `%1$p`/`%p` 一类转换可以泄露 variadic 参数值（这里是 `&g_authorized`，位于 PIE 映射中）；
- `%n` 家族可以按“已输出字符数”向该地址写值；
- 目标程序自己有一个 `g_authorized == 0x1337` 的授权判断，为“利用”提供了可观察的结果。

目标故意保留 **PIE、stack canary、NX、full RELRO**，只关闭 **FORTIFY_SOURCE**（原因见第 4 节），用来展示这些缓解措施不能修复格式化字符串根因。

## 2. 设计细节与关键数据

| 项目 | 设计值 | 说明 |
|---|---|---|
| 输入缓冲区 | `char input[256]` | `fgets(input, sizeof(input), stdin)` 读取，去掉换行 |
| 目标变量 | `volatile unsigned long g_authorized = 0` | 位于 `.bss`，8 字节（x86-64） |
| variadic 参数 1 | `&g_authorized` | 由 `show_banner(input, &g_authorized)` 传入 |
| 泄露 payload | `%1$p` | 输出 variadic 参数 1 的指针 |
| 写入 payload | `%4919c%1$hn` | 先输出 4919 (0x1337) 个字符，再把计数的低 16 位写入参数 1 |
| 授权条件 | `g_authorized == 0x1337` | 初始为 0；写入后为使条件成立 |
| 目标 build | PIE + canary + NX + full RELRO；无 FORTIFY | 见根 `Makefile` 的 `FMT_VULN_CFLAGS` |

`g_authorized` 的符号地址可从 ELF 的 `.symtab`/`.dynsym` 观察到；目标未 strip。pwntools 的 `ELF.symbols["g_authorized"]` 用于计算页内偏移。

## 3. 泄露：`%1$p` 与 PIE 基址

### 3.1 `vprintf` 的参数布局

在 x86-64 SysV ABI 中，`show_banner(input, &g_authorized)` 的调用约定如下：

- `fmt` 是第一个普通参数，占用一个 GP 寄存器；
- 其余可变参数通过寄存器/栈保存区传递；
- `va_start` 后，`fmt` 已被消耗，第一个 variadic 参数是 `&g_authorized`；
- 在 GDB 脚本中，`show_banner` 的 `va_list` 里 `gp_offset` 预期为 8，`reg_save_area + gp_offset` 指向第一个 variadic 参数槽，即 `&g_authorized`。

**2026-12-29 Linux 实测**：GDB 在 `*vprintf` 处确认 `fmt` 等于 `main` 的 `input` 地址；`ap` 的 `gp_offset=0x8`、`fp_offset=0x30`，首个 variadic 参数（`reg_save_area + gp_offset`）等于 `&g_authorized = 0x555555558030`，sentinel 出现（[`15-gdb-format.log`](evidence/linux/15-gdb-format.log)）。Windows PE 上脚本也停在 `show_banner` 并看到 `fmt == &input`，但因 MinGW 的 `va_list` 实现不同，无法执行 `ap[0].gp_offset` 断言。

### 3.2 为什么 `%1$p` 能泄露地址

`%1$p` 是 positional 转换，表示“把第 1 个 variadic 参数按指针格式输出”。第 1 个 variadic 参数是 `&g_authorized`，所以输出一个指向 `.bss` 的 PIE 地址。脚本截取输出中的十六进制数 `leak`，用 ELF 符号偏移计算：

```text
base = leak - elf.symbols["g_authorized"]
```

并检查：

- `leak` 的低 12 位与 `g_authorized` 符号页内偏移的低 12 位一致；
- `base` 页对齐（低 12 位为 0）；
- `base` 在预期的用户态范围内（`0 < base < 2^47`）。

如果 `/proc/<pid>/maps` 可读，脚本还查找该 ELF 的映射基址作为交叉核对；若 `/proc` 被屏蔽或解析结果不明确，会打印提示并继续依赖 ELF 符号偏移 + 页对齐检查。这个 `/proc` 检查是**额外证据**，不是 PIE 数学计算的一部分。

### 3.3 为什么需要泄露

PIE 目标每次启动基址会随机化（ASLR）。`g_authorized` 的绝对地址不是固定值，但它在 ELF 中的页内偏移固定；从栈上泄露 `&g_authorized` 即可得到本次进程的基址。需要注意：本实验只泄露了**一个全局变量的地址**，没有泄露 libc 地址或 canary；实验不涉及 canary 绕过，因为格式串写的是独立的全局变量，不是栈上 canary。

## 4. `%n` 家族与写入：`%4919c%1$hn`

### 4.1 字节宽度

C 标准中 `%n` 写入 int（4 字节），`%hn` 写入 short（2 字节），`%ln` 写入 long（x86-64 下 8 字节），`%hhn` 写入 1 字节。本实验：

- `g_authorized` 初始为 0（8 字节）；
- 使用 `%1$hn` 只写低 2 字节，目标值 `0x1337` 正好在 16 位范围内；
- 高 6 字节保持 0，因此写完后 `g_authorized == 0x1337`；
- 用 `%n` 会写 4 字节，用 `%ln` 会写 8 字节，都会覆盖更多字节并带来不同对齐/地址问题；本实验选择 `%hn` 以最小化写入宽度。

**类型不匹配**：目标变量类型是 `unsigned long *`，而 `%hn` 期待 `short *`。在 x86-64 小端 glibc 上，向该地址写入 2 字节就是修改 `unsigned long` 的低 2 字节，因此“能工作”；但这属于 ABI/实现特定行为，不是可移植的 C 代码。实验文档与源码注释明确标注这一点。

### 4.2 计数与偏移

`%4919c%1$hn` 的工作过程：

1. `%4919c` 按字段宽度至少输出 4919 个字符；`%c` 消费第 1 个 variadic 参数（在这个 payload 中与 `%1$hn` 的“第 1 个参数”位置相同；见 4.3）。`%c` 的字符内容可能是任意字节（包括 NUL），但**字节计数**仍恰好是 4919；
2. `putchar('\n')` 再输出 1 个换行字节；
3. `%1$hn` 把当前已输出计数（4919 = 0x1337）的 16 位写入 `g_authorized`；
4. `vprintf` 返回后，`main` 检查 `g_authorized == 0x1337`，打印 `[+] Access granted.`。

因此，在 `vprintf` 的输出中，`[+] Access granted.` 的起始字节位置应为相对输出开头（在提示符之后）的 **4919 + 1 = 4920**（`%4919c` 的 4919 个字符加上 `putchar('\n')` 的 1 字节）。`exploit.py` 的实际检查逻辑正是比较 `raw.find(b"[+] Access granted.")` 与 `WRITE_COUNT + 1`；这条检查验证了“恰好输出 4919 字节”和写入成功，而不是只相信 marker 文本。

### 4.3 混用 positional 与 non-positional：POSIX 与 glibc 的区别

`%4919c` 是非定位说明符（没有 `N$`），`%1$hn` 是定位说明符。**ISO C 标准并不定义 `$` 位置参数写法**（它是 POSIX 扩展）；**POSIX 规定**，同一格式串中混用带位置与不带位置的转换时行为未定义（参见 `printf(3)`、POSIX）。因此这个 payload **不是可移植 C 程序**，即使在 Linux 上，它也是针对 glibc 的具体实现：

- glibc 的解析器接受这种混用，并把非定位转换按顺序绑定到参数位置；本 payload 中 `%4919c` 与 `%1$hn` 都落到第 1 个 variadic 参数位置；
- 如果换用其他 libc/架构，参数绑定、`va_list` 布局或 `%hn` 行为可能不同；
- 所以实验文档要求只在本项目/glibc x86-64 环境使用该 payload，并用实际运行结果（成功 marker + 字节位置检查）验证，而不是把它当作通用绕过技术。

源码参考：glibc `stdio-common/printf-parsemb.c` 与 `stdio-common/vfprintf-internal.c`（见第 11 节链接）。本项目的静态结论来自这些实现的分析；**2026-12-29 Linux/glibc 2.39 实测**确认该混用在本目标上按预期工作（`[+] Access granted.` 从字节 4920 开始，见 [`11`](evidence/linux/11-format-exploit.log)），但这不改变其 POSIX 未定义、非可移植的性质。

### 4.4 为什么 FORTIFY 必须关闭（漏洞版）

glibc 的 FORTIFY 版本（`__printf_chk`/`__vprintf_chk` 等）在运行时可以检测到“格式串位于可写内存且包含 `%n`”并中止程序，常见报错类似：

```text
*** %n in writable segment detected ***
```

本实验的 `input[256]` 在栈上且可写；如果为漏洞版启用 FORTIFY，`%n` 写入会被 glibc 阻断，无法展示格式化字符串写入漏洞本身。因此：

- `src/format_string/vulnerable.c` 在编译时用 `#error` 守卫拒绝 `__USE_FORTIFY_LEVEL > 0`；
- 根 `Makefile` 为 `format_string/vulnerable` 设置 `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0`；
- 修复版则开启 FORTIFY_SOURCE，并以固定字面量格式消除根因。

这是**教学可控性**的取舍：漏洞版关闭 FORTIFY 以展示 `%n` 写入，不代表真实系统应关闭它。真实系统应同时修复格式串使用并保持加固开启。

## 5. 为什么常见保护没有阻止这次利用

| 保护 | 为什么没有阻止本实验 |
|---|---|
| PIE | 只随机化基址；`%1$p` 从栈上泄露了 `&g_authorized`，脚本由此算出基址 |
| NX | 只禁止执行栈/堆上的代码；本实验不注入代码，只是用 `%n` 写数据 |
| Stack Canary | 只检查栈上 canary 是否被覆盖；本实验没有栈缓冲区溢出，写的是 `.bss` 中的 `g_authorized` |
| Full RELRO | 将 GOT/相关重定位区域设为只读；不保护普通 `.bss` 全局变量 |
| FORTIFY（若开启） | 会对可写格式串中的 `%n` 做运行时限制；本实验漏洞版为了展示写入而关闭，修复版开启 |
| 编译器格式串警告 | 修复版使用 `-Wformat=2 -Werror=format-security`；根因修复是把输入当数据，不是仅依赖警告 |

这个对照说明了第 8 周的核心观点：**缓解措施与根因修复是不同层次**。格式化字符串漏洞的根治是“绝不把不可信输入作为格式串”；只在编译期/运行期加固，可能仍被信息泄露 + 数据写利用。

## 6. exploit.py 的流程与验证逻辑

### 6.1 两个独立进程

`exploit.py` 故意使用两个独立的目标进程：

- **run 1/2（leak）**：发送 `%1$p`，读取输出，解析地址，验证 PIE 基址；目标随后打印 `Access denied`；
- **run 2/2（write）**：发送 `%4919c%1$hn`，读取输出，要求出现 `[+] Access granted.` 与 flag，并检查 marker 起始字节位置为 4920。

分成两个进程的原因：`vprintf` 的输出字符计数是进程级的；把泄露和写入放在同一次输出里会让计数/输出相互干扰。`--skip-leak-check` 是调试选项，跳过 run 1；默认执行两步。

### 6.2 读 flag 与成功判定

脚本从 `experiments/format_string/flag.txt` 读取期望 flag（与 `vulnerable.c` 中的占位符一致），避免在代码里硬编码两份。失败时打印目标输出片段、退出码，并提示重建/GDB 检查；不会把“没有看到失败”当作成功。成功时输出 `[+] FLAG` 和 `[+] SUCCESS`，退出 0。

### 6.3 实际输出（Linux，2026-12-29，[`11`](evidence/linux/11-format-exploit.log)）

关键行（地址是本次 ASLR 示例，每次运行不同）：

```text
[*] %1$p leaked               : 0x63249763b030
[*] ELF g_authorized offset   : 0x4030
[*] PIE base = leak - offset  : 0x632497637000
[+] PIE base is page-aligned and its low 12 bits agree with the ELF symbol offset.
[*] /proc mapping base        : 0x632497637000
[+] /proc/<pid>/maps cross-check agrees with the leaked PIE base.
[*] %4919c printed exactly 4919 (0x1337) bytes before putchar('\n').
[*] %1$hn therefore stored 0x1337 in g_authorized; '[+] Access granted.' begins at byte 4920.
[+] Access granted.
FLAG{format_string_lab_local_only}
[+] SUCCESS: controlled write to g_authorized succeeded and the format_string lab flag was read.
```

进程退出码 0。完整输出、`/proc` 是否可用等以 `reports/evidence/linux/11-format-exploit.log` 为准。

## 7. 修复版与负向验证

`fixed.c` 移除了可变的 `show_banner`，改为：

```c
printf("You said: %s (length=%zu)\n", input, strlen(input));
puts("[-] Access denied.");
```

- 输入只作为 `%s` 参数，永远不会被解释为格式；
- 格式串是字面量，编译期可检查；
- 输出 `strlen(input)` 以保留一个真实的多转换 `printf` 调用，避免 GCC 在 `-O2` 下把 `"%s\n"` 折叠成 `puts`，从而让 FORTIFY 的 `__printf_chk` 可在产物中被观察到（Linux 实测已检测到，见 [`04-elfscope-security.log`](evidence/linux/04-elfscope-security.log)）；
- 没有变参 banner，也没有给用户可达的授权指针。

`check_fixed.py`（仅标准库，不需要 pwntools）发送两个 probe：

| probe | 输入 | 实际结果（2026-12-29，[`12`](evidence/linux/12-format-fixed-check.log)） |
|---|---|---|
| leak probe | `%1$p` | 被逐字回显为 `You said: %1$p (length=4)`；输出 `[-] Access denied.`；无 grant、无 flag；退出 0 |
| write probe | `%4919c%1$hn` | 被逐字回显为 `You said: %4919c%1$hn (length=11)`；输出 `[-] Access denied.`；无 grant、无 flag；退出 0 |

脚本还检查：有界超时、退出码为 0、输出包含 `You said:` 与 payload 原文、`DENIED` 行存在、没有任何 `Access granted`/grant line/flag。只有全部通过才打印 PASS，退出 0；Linux 实际运行输出 `[+] PASS`。它验证的是“修复版不会把这两个 payload 当格式串/不会走授权路径”，而不是“没有其他漏洞”。

## 8. GDB 断言

`experiments/format_string/gdb/inspect_vprintf.gdb` 使用良性输入，检查：

1. 在 `show_banner` 处停止后，回到 `main` 帧取 `&input`；
2. 在 `*vprintf`（函数入口，避免 prologue 后寄存器被复用）停止，检查 `$rdi` 指向的内容/值等于 `main` 的 `input` 地址；
3. 回到 `show_banner` 帧，读取 `ap`，检查：
   - 第一个 variadic 参数（`reg_save_area + gp_offset`）等于 `&g_authorized`；
   - 预期 `gp_offset == 8`（`fmt` 消耗了一个 GP 参数）。

只有 `fmt == &input` 且第一个 variadic 参数 == `&g_authorized` 才输出：

```text
=== GDB_EVIDENCE_OK: format_string ===
```

否则 `quit 1`。脚本还打印 `ap[0].gp_offset`、`fp_offset`、`overflow_arg_area`、`reg_save_area` 等，便于人工核对 SysV 布局。

在 Windows PE 上，脚本能停在 `show_banner` 并确认 `fmt` 与 `input` 地址相同，但随后因 MinGW 的 `va_list` 是 `char *` 而在 `ap[0].gp_offset` 处出错，退出码 1，无 sentinel。**2026-12-29 Linux 实测**：SysV `va_list` 断言完整执行，`gp_offset=0x8`、`fp_offset=0x30`，首变参 `0x555555558030 == &g_authorized`，sentinel 出现（[`15`](evidence/linux/15-gdb-format.log)）；Windows PE 的失败仅作为 ABI 差异记录，不代表 Linux 断言失败。

## 9. 运行与判定清单

| 步骤 | 命令（仓库根目录，Linux） | 实际结果（2026-12-29） |
|---|---|---|
| 构建 | `make clean all` | 退出 0，生成 `build/format_string/{vulnerable,fixed}` |
| exploit | `.venv/bin/python experiments/format_string/exploit.py` | leak + `/proc` 交叉核对成功；`[+] Access granted.` 从字节 4920 开始、flag、`[+] SUCCESS`；退出 0（[`11`](evidence/linux/11-format-exploit.log)） |
| 修复版检查 | `.venv/bin/python experiments/format_string/check_fixed.py` | 两个 probe 均 PASS（length=4 / 11）、Access denied、无 flag；退出 0（[`12`](evidence/linux/12-format-fixed-check.log)） |
| GDB | `gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb --args build/format_string/vulnerable` | sentinel `GDB_EVIDENCE_OK: format_string`（[`15`](evidence/linux/15-gdb-format.log)） |
| 一键验证 | `bash scripts/verify_linux.sh` | 步骤 11/12/15 通过；总结果 `RESULT: PASS (26 check(s) passed)`（[`summary.txt`](evidence/linux/summary.txt)） |

> 以上为 2026-12-29 Linux 实测结果；环境见 [`00-environment.log`](evidence/linux/00-environment.log)。

## 10. 边界、限制与后续工作

- **受控写而非任意写**：本实验只写 `show_banner` 传入的 `&g_authorized`（variadic 参数 1）。它不是任意地址写，也不构建复杂 ROP/`fmtstr_payload`；要展示任意写需要进一步把目标地址放到栈参数区域或调整参数布局。
- **glibc/x86-64 特定**：变参寄存器保存区、`%hn` 与 `unsigned long *` 的类型混用、positional/non-positional 混用都依赖实现。换 libc/架构必须重新验证。
- **未做 canary/libc 泄露**：本实验不需要；这不意味着格式串不能用于泄露 canary 或绕过 PIE 之外的机制。
- **未覆盖**：远程服务、ASLR 概率绕过、`%s` 任意读、堆/栈多目标写、其他 glibc 版本、FORTIFY 开启后 `%n` 的规避等。
- **已完成验证（2026-12-29）**：Linux 上的 exploit、`check_fixed`、GDB sentinel 全部通过（[`11`](evidence/linux/11-format-exploit.log)、[`12`](evidence/linux/12-format-fixed-check.log)、[`15`](evidence/linux/15-gdb-format.log)）；Windows PE 结果只保留为补充，不能替代 Linux。
- **仍可补充（非核心）**：截图采集、不同 glibc/编译器版本的对照；`check_fixed` 只对给定 payload 做了负向检查。GitHub Actions 已于 2026-12-29 实际运行通过（run `52470602066`）。
- **扩展方向**：用 `pwntools.fmtstr_payload` 做多字节写；将目标地址放在 `input` 缓冲区中并构造栈参数；比较不同 glibc 版本的 `%n` 保护；研究 `-D_FORTIFY_SOURCE=2` 对 `%n` 的实际报错与可用性。
- **安全边界**：同其他实验，仅本地自建目标、flag 为占位符；不得用于未授权系统。

## 11. 参考

- [src/format_string/vulnerable.c](../src/format_string/vulnerable.c)、[fixed.c](../src/format_string/fixed.c)
- [experiments/format_string/README.md](../experiments/format_string/README.md)
- [experiments/format_string/gdb/inspect_vprintf.gdb](../experiments/format_string/gdb/inspect_vprintf.gdb)
- [docs/architecture.md](../docs/architecture.md)、[MANUAL_VERIFICATION.md](../MANUAL_VERIFICATION.md)
- scut / Team TESO, *Exploiting Format String Vulnerabilities* (2001)
- glibc 源码：<https://sourceware.org/git/?p=glibc.git;a=blob;f=stdio-common/printf-parsemb.c;hb=HEAD>、<https://sourceware.org/git/?p=glibc.git;a=blob;f=stdio-common/vfprintf-internal.c;hb=HEAD>
- `printf(3)` man page：<https://man7.org/linux/man-pages/man3/printf.3.html>
