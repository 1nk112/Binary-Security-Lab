# 第 2 周：C 程序与内存布局

> **本周研究问题**：一个 C 程序运行起来之后，代码、只读数据、已初始化/未初始化全局变量、堆和栈分别位于哪里？哪些地址会随 ASLR 变化，哪些不会？
>
> **验证状态（2026-12-29 更新）**：`build/memory_layout/layout_demo` 已在 WSL2 Ubuntu 24.04.5 上实际运行一次，真实输出见 [`reports/evidence/linux/08-memory-layout.log`](../reports/evidence/linux/08-memory-layout.log)；`ASLR=2` 见 `00-environment.log`。**`verify_linux.sh` 只运行 `layout_demo` 一次**；连续多次运行观察 heap/stack 随 ASLR 变化需要手动另做，下文会明确区分“单次实测”与“待手动验证”。`readelf`/`nm`/`objdump` 输出未单独留档，相关命令可重跑核对。

## 1. 从 ELF 文件到进程

第 1 周看到的是磁盘上的静态文件；本周要把静态的 ELF 结构和运行中的进程地址空间对应起来。

一个简化后的启动过程：

1. 你执行 `./build/memory_layout/layout_demo`，shell 调用 `execve`。
2. 内核读取 ELF Header 和 Program Header Table，把类型为 `PT_LOAD` 的段映射进新进程的地址空间，并设置对应页权限（`R`/`W`/`X`）。
3. 内核在栈上压入启动参数：`argc`、`argv` 指针数组、`envp` 指针数组、辅助向量 `auxv` 等；`auxv` 中有程序头地址、入口地址、页大小等信息。
4. 如果存在 `PT_INTERP`，内核先把动态链接器映射进来并跳过去。动态链接器加载 `DT_NEEDED` 依赖库、做符号查找与重定位，再跳到程序的 `e_entry`。
5. 程序从 `_start` 开始，经 `__libc_start_main` 调用 `main`；`main` 返回后最终调用 `exit`。

因此，磁盘上的“节”（section）与内存中的“段”（segment）不是一一对应关系；进程地址空间是按段映射、按页保护的。

## 2. x86-64 Linux 进程的典型地址空间

**典型**布局（低地址在上，只是示意，不是精确地址）：

```text
低地址
  ┌────────────────────────────────────────────────────────┐
  │ .text / .rodata / .data / .bss                         │  ← 非 PIE：通常从 0x400000 附近开始
  │   （PIE 程序：代码与数据被随机搬到一个 0x55... 附近的基址）  │
  ├────────────────────────────────────────────────────────┤
  │ heap（brk 堆）：malloc 的小块内存，向高地址增长            │
  ├────────────────────────────────────────────────────────┤
  │ mmap 区域：共享库（libc、ld.so）、大块 malloc、栈的扩展...  │
  ├────────────────────────────────────────────────────────┤
  │ stack：向低地址增长；调用栈帧、局部变量、返回地址            │  ← 通常在 0x7fff... 附近
  ├────────────────────────────────────────────────────────┤
  │ vDSO / vvar / vsyscall（内核映射的辅助区域）              │
  ├────────────────────────────────────────────────────────┤
  │ 内核空间（用户态不可访问）                                │
  └────────────────────────────────────────────────────────┘
高地址
```

几个要点：

- **栈向低地址增长，堆向高地址增长**。`push` 先减 `rsp` 再写入；`call` 会把返回地址压到栈上。
- 共享库（libc、动态链接器）通常映射在 `0x7f...` 附近；栈通常在 `0x7fff...` 附近。PIE 可执行文件常见加载基址在 `0x55...` 附近；非 PIE 可执行文件固定在链接时地址（常见 `0x400000` 起步）。
- 这些数值受 ASLR、内核版本、加载器和环境变量影响，**不要背具体地址**，要理解“区域的相对位置”和“哪些会变”。
- `malloc(64)` 这种小块通常来自 `brk` 堆（也可能受实现与状态影响）；大块通常用 `mmap` 单独映射。本实验只演示，不展开分配器细节。
- 堆、栈、库是 ASLR 的主要随机化对象；对于非 PIE 程序，代码和全局变量在 ELF 中的地址是固定的（相对加载基址 0），但栈、堆、库仍然随机。

## 3. `src/memory_layout/layout_demo.c` 在演示什么

源码的核心变量与它们所属的区域：

| 源码对象 | 类型 | 所属区域 | 说明 |
|---|---|---|---|
| `main` | 函数 | `.text`（代码） | 程序代码，只读、可执行 |
| `g_rodata[]` | `static const char[]` | `.rodata`（只读数据） | 字符串常量 "read-only data" |
| `g_data` | `static unsigned long long` | `.data` | 已初始化全局变量：`0x1122334455667788` |
| `g_bss` | `static unsigned long long` | `.bss` | 零初始化全局变量；运行中再赋值为 `0xfeedface` |
| `heap` | `char *`，指向 `malloc(64)` | 堆 | 一块 64 字节的堆缓冲区 |
| `stack_var` | `int` 局部变量 | 栈 | 位于 `main` 的栈帧中 |
| `&stack_var` 本身 | 局部变量地址 | 栈 | 用来观察栈地址的变化 |

编译选项（见 `Makefile` 的 `LAYOUT_CFLAGS` / `LAYOUT_LDFLAGS`）是：

```text
-O0 -g -fno-omit-frame-pointer -fno-stack-protector -fno-pie
-no-pie -Wl,-z,norelro -Wl,-z,noexecstack
```

设计意图：

- **非 PIE**：代码/全局变量的地址在链接时就固定，便于与 `readelf`/`nm` 看到的符号值对照；
- **无栈保护**：简化栈帧，避免 Canary 干扰观察（本程序不承担漏洞利用）；
- **NX 开启**：`noexecstack` 让栈不可执行，这是正常编译的默认选择；本程序不涉及执行栈上代码；
- **`-O0 -fno-omit-frame-pointer`**：保留清晰的栈帧和调试信息；
- 它**不是**漏洞目标，只是观察地址空间的教学程序。

`08-memory-layout.log` 中的实际输出（**单次运行示例**；heap/stack 地址随 ASLR 变化，不能当作固定值）：

```text
=== memory layout demo (no PIE, no stack protector) ===
code      (main)         0x401216
rodata    (g_rodata)     0x402008
data      (g_data)       0x403550
bss       (g_bss)        0x403568
heap      (malloc)       0x2c7192a0
stack     (&stack_var)   0x7ffda1e14484

g_data    = 0x1122334455667788
g_bss     = 0xfeedface
g_rodata  = "read-only data"
stack_var = 0x5a5a
heap      = "heap buffer"
```

这次运行实际观察到：

- `code`、`rodata`、`data`、`bss` 按低 → 高排列（`0x401216` < `0x402008` < `0x403550` < `0x403568`），都落在非 PIE 映射区 `0x400000` 附近；相邻的节可能被合并到同一个 `PT_LOAD` 段；
- `heap`（`0x2c7192a0`）高于全局变量区；
- `stack`（`0x7ffda1e14484`）在最高处；
- 环境检查记录 `ASLR=2`（`00-environment.log`）。**本轮只运行了一次**，因此“连续多次运行时非 PIE 地址保持稳定、heap/stack 随 ASLR 变化”仍是待手动复现的观察项，不能把单次地址写成固定规律。

## 4. 动手：静态确认变量所属的节

Linux 构建已完成（`01-build.log`）；以下命令可重跑核对，其中 `readelf`/`nm` 输出未在本轮证据中单独留档：

```bash
make all
nm -n build/memory_layout/layout_demo | grep -E ' (main|g_data|g_bss|g_rodata)$'
readelf -sW build/memory_layout/layout_demo | grep -E 'main|g_data|g_bss|g_rodata'
readelf -SW build/memory_layout/layout_demo | grep -E '\.text|\.rodata|\.data|\.bss'
```

**单次实测与设计核对**：

- `08` 日志显示 `main` 的地址为 `0x401216`（据源码与链接布局在 `.text`；符号类型 `FUNC` 的 `readelf` 输出未留档）；
- `g_data` 的实际地址为 `0x403550`（`.data`），`g_bss` 为 `0x403568`（`.bss`），`g_rodata` 为 `0x402008`（`.rodata`）；这是运行输出的地址，节归属由源码/ELF 结构支持；
- `nm` 与 `readelf -sW` 均未在证据中留档；“两者地址一致”需重跑确认；
- `g_data` 的初始值 `0x1122334455667788` 在 `.data` 中按小端存放为 `88 77 66 55 44 33 22 11`，`g_bss` 在文件里不占实际数据（`NOBITS`）——这一层静态文件检查也需重跑 `objdump`/`readelf` 确认，本轮构建日志只证明编译成功。

> 注意：`static` 变量在 `.symtab` 中通常仍可见（编译带 `-g` 且未 strip），只是绑定为 `LOCAL`。若链接器做了优化，个别 `static` 变量名可能被裁剪或合并；以实际 `nm`/`readelf` 输出为准。

## 5. 动手：运行并观察 ASLR

```bash
./build/memory_layout/layout_demo
./build/memory_layout/layout_demo
./build/memory_layout/layout_demo
```

**单次实测（2026-12-29，`08` 日志）**：一次运行得到 `code`/`rodata`/`data`/`bss` = `0x401216`/`0x402008`/`0x403550`/`0x403568`，`heap` = `0x2c7192a0`，`stack` = `0x7ffda1e14484`。环境检查记录 `ASLR=2`。**连续三次运行没有在 `verify_linux.sh` 中执行**；要验证 `stack`/`heap` 是否变化、非 PIE 地址是否稳定，需要手动重复运行并在 `research-log.md` 记录；若手工环境中 ASLR 为 0，则所有地址都可能稳定，这同样是应记录的环境信息。

```bash
# 手动做多次 ASLR 观察（本轮 verify 未执行）
for i in 1 2 3; do ./build/memory_layout/layout_demo; done
```

查看当前 ASLR 设置：

```bash
cat /proc/sys/kernel/randomize_va_space
```

常见取值：0 = 关闭，1 = 部分随机化（共享库/栈等），2 = 完全随机化。Ubuntu 默认通常是 2，但**以本机实际值为准**；`scripts/env_check.sh` 会把这个值记录到 `reports/evidence/day01-environment.txt`。

观察进程映射的其他方式（可选；本轮证据未采集，可手动执行）：

```bash
# 在 GDB 中停在 main，然后查看进程映射
gdb -q ./build/memory_layout/layout_demo
(gdb) break main
(gdb) run
(gdb) info proc mappings
```

或者对运行中的进程查看 `/proc/<pid>/maps`。这些输出可用于核对代码段、堆、libc 和栈的区间；注意 GDB 默认可能尝试关闭 ASLR（`set disable-randomization on`），某些容器/WSL 环境会提示无法关闭，需要以实际行为为准。

> 不要在实验机器上随意改 `randomize_va_space` 或使用 `setarch -R` 改变系统行为；本项目的非 PIE 目标不依赖关闭 ASLR，第 5 周的 ret2win 也不依赖 libc 地址。若确实需要做“关闭 ASLR”的对照实验，请先记录原始值并在实验后恢复。

## 6. 小端序：为什么 payload 要用 `p64`

x86-64 是小端（little-endian）：多字节整数的最低有效字节放在最低地址。例如 64 位值 `0x1122334455667788` 在内存中按字节从低到高是：

```text
88 77 66 55 44 33 22 11
```

同理，地址 `0x0000000000401234` 的 8 字节表示是：

```text
34 12 40 00 00 00 00 00
```

pwntools 的 `p64(0x401234)` 就生成这 8 个字节。第 5 周构造返回地址覆盖时，必须用 `p64` 把地址按小端写入，而不能直接写地址的十六进制字符串。`g_data` 的初始值也是故意选成 `0x1122334455667788`，方便在 `.data` 的十六进制内容里直接认出它；验证方式：

```bash
objdump -s -j .data build/memory_layout/layout_demo | head
```

**手动核对（本轮证据未包含该 `objdump` 输出）**：重跑命令时应在 `.data` 的内容中看到 `88 77 66 55 44 33 22 11` 字节序列；`08` 日志已确认程序实际打印 `g_data = 0x1122334455667788`。这也直观说明了“内存里的字节顺序”和“你写代码时的数值顺序”不同。

## 7. 这些区域与后面漏洞的关系

- **栈**：局部数组、保存的 `rbp` 和返回地址相邻；向缓冲区写超长数据会沿“高地址方向”覆盖保存的 `rbp`、返回地址（第 3 周）。
- **堆**：`malloc` 返回的缓冲区在堆上；溢出影响堆元数据或相邻块，属于本项目范围外的扩展方向（UAF、Double Free 等只在报告中讨论，不交付利用代码）。
- **`.data`/`.bss`**：`format_string` 实验的 `g_authorized` 位于可写数据区，不属于 GOT，所以 Full RELRO 保护不到它（第 6 周）。
- **`.text`**：`win` 函数在代码段；ret2win 不注入新代码，只是复用已有代码，所以即使 NX 开启也能工作（第 5 周）。
- **`.got`**：动态链接的重定位目标；Full RELRO 让它加载后只读（第 8 周）。

理解这些位置关系后，后面的“为什么这个保护挡不住那个攻击”就不再是死记结论。

## 8. 自测题

<details>
<summary>1. 为什么 `g_bss` 不占 ELF 文件的数据字节，却能在运行时被赋值？</summary>

它位于 `.bss`（`SHT_NOBITS`），文件中只记录大小和地址，加载时内存区域被补零。程序运行后执行 `g_bss = 0xfeedface`，写入的是内存页，与文件中是否有初始字节无关。
</details>

<details>
<summary>2. `layout_demo` 是非 PIE，为什么 `heap` 和 `stack` 的地址仍会变？</summary>

非 PIE 只固定可执行文件自身代码/数据在链接时的虚拟地址；栈、堆、共享库等由内核/加载器在运行时布置，仍受 ASLR 影响。要固定这些区域需要关闭 ASLR 或使用 GDB 的 `set disable-randomization`，而本项目不依赖这种做法。
</details>

<details>
<summary>3. 为什么栈向低地址增长，但缓冲区溢出会写向更高地址？</summary>

栈增长指 `push`/函数调用时 `rsp` 减小；而 `read(buf, ...)`/`strcpy` 这类写入按“起始地址 + 索引”向高地址填。局部数组在栈帧的低地址端，往高地址写就会依次覆盖相邻局部变量、保存的 `rbp`，最终覆盖返回地址。
</details>

<details>
<summary>4. 共享库和 PIE 程序的代码都在什么位置？</summary>

通常在 `0x7f...`（共享库）和 `0x55...`（PIE 主程序）附近（典型值，受 ASLR 与系统影响）。非 PIE 主程序通常在 `0x400000` 附近。写报告时用 `/proc/<pid>/maps` 或 GDB 的实际映射说明，而不是照抄这里的示例区间。
</details>

<details>
<summary>5. 如果 `g_data` 的值是 `0x1122334455667788`，用 `x/gx` 和用 `x/8bx` 看会有什么区别？</summary>

`x/gx` 以 8 字节整数显示，会显示数值 `0x1122334455667788`（在支持小端的机器上）；`x/8bx` 按地址从低到高显示原始字节：`88 77 66 55 44 33 22 11`。`p64` 生成的正是后者这种字节序列。
</details>

<details>
<summary>6. 为什么本实验要单独观察 `.rodata`，它和 `.data` 有什么区别？</summary>

`.rodata` 是只读的（加载后 `R`、不可写），用于常量和字符串字面量；`.data` 是可写的已初始化全局变量（`RW`）。这个区别直接关系到 ELF 保护（RELRO、W^X）与“哪些数据能被程序改写”，比如 `g_authorized` 必须在可写区才能被 `%n` 修改。
</details>

## 9. 本周产出与记录建议

| 产出 | 位置 | 状态 |
|---|---|---|
| 内存布局演示源码 | `src/memory_layout/layout_demo.c` | 已就绪 |
| 演示说明 | `experiments/memory_layout/README.md` | 已落盘并核对；其中的地址为 illustrative example，真实单次输出见 `08` 日志 |
| 运行观察 | 本笔记第 3–5 节命令 | Linux 单次运行已实测（`08` 日志）；连续多次观察需手动 |
| ASLR 与映射信息 | `reports/evidence/day01-environment.txt`、`reports/evidence/linux/08-memory-layout.log` | 已生成：`ASLR=2`；`layout_demo` 单次地址见 `08` |

`research-log.md` 记录建议：

- 运行环境：WSL/发行版、内核（6.18.58.1-microsoft-standard-WSL2）、GCC 13.3.0、glibc 2.39、`ASLR=2`；
- 单次运行中 6 个地址的相对顺序：code < rodata < data < bss < heap < stack；多次运行对照仍待手动完成；
- `readelf`/`nm` 对 `g_data`/`g_bss`/`g_rodata` 所属节的静态确认未单独留档，可手动补齐；
- 与设计不一致的地方及解释（截至当前无；若手动运行时发现 `static` 变量被优化、堆与库区间等情况以实际输出为准）。

## 10. 安全边界

- `layout_demo` 只打印本进程的地址，不读写其他进程，不发起网络请求。
- ASLR 是系统级安全机制；不要为了做实验而长期关闭它或修改系统配置。GDB 的“尝试禁用 ASLR”只是调试便利，不代表部署时应关闭。
- 在公开报告中贴地址时，使用自己机器上的真实输出；不要编造“典型地址”当作实测数据。

## 11. 下一步

1. `make clean all` 与一次 `layout_demo` 已在 Linux 上完成（`01`/`08` 日志）；如需观察 ASLR，在 WSL 中手动多次运行并把地址记入研究日志（当前只有一次运行）。
2. 进入第 3 周：[`week03-stack-overflow.md`](week03-stack-overflow.md)，看“向高地址写”为什么能改写返回地址。
3. 阅读 [`reading-list.md`](reading-list.md) 中 CS:APP 第 3 章（机器级表示）与第 9 章（虚拟内存）的对应小节。
