# 内存布局演示：code / rodata / data / bss / heap / stack

> **仅限本地教学实验。** `layout_demo` 不是漏洞目标，也不接受外部输入；它只打印一个 x86-64 Linux 进程里各区域的代表性地址，用来建立内存布局直觉。flag/秘密与此程序无关。

## 1. 实验目标

运行 `build/memory_layout/layout_demo`，观察一个非 PIE 进程里：

- 代码（`main`）、只读数据（字符串字面量）、已初始化数据、零初始化数据、堆（`malloc`）、栈局部变量分别落在什么地址；
- 同一个 no-PIE 构建里，code/rodata/data/bss 的链接期地址固定，而 heap/stack 由运行时分配、受 ASLR 影响；本次 verify 只记录了一次运行，没有做多次对照（第 6/7 节说明如何手动观察）；
- 这些区域与栈溢出实验、格式化字符串实验中的地址概念如何对应。

## 2. 文件与构建

| 路径 | 说明 |
| --- | --- |
| `src/memory_layout/layout_demo.c` | 演示源码：`g_data`、`g_bss`、`g_rodata`、`malloc(64)`、局部变量 `stack_var` |
| `experiments/memory_layout/README.md` | 本文档 |
| `build/memory_layout/layout_demo` | 构建产物（Linux 目标，不在版本库中） |

根 `Makefile` 对 `layout_demo` 的设计参数是 no-PIE、无 Canary、无 FORTIFY、无 RELRO、non-executable stack：

```text
LAYOUT_CFLAGS  := -Wall -Wextra -O0 -g -fno-omit-frame-pointer \
                  -fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
LAYOUT_LDFLAGS := -no-pie -Wl,-z,norelro -Wl,-z,noexecstack
```

具体 flags 以根 `Makefile` 为准；这个程序选择 no-PIE 只是为了让 code/全局区域地址便于与 `readelf`/`nm` 的链接期地址对照，不代表它是可利用目标。2026-12-29 Linux 实测的 ELFScope 保护矩阵为 PIE disabled / NX enabled / Canary disabled / RELRO none / FORTIFY disabled / stripped no（[04-elfscope-security.log](../../reports/evidence/linux/04-elfscope-security.log)）。

```bash
# 仓库根目录
make all
# 或只构建本演示
make build/memory_layout/layout_demo
```

## 3. 运行

```bash
./build/memory_layout/layout_demo
```

程序不需要输入、参数或特权；正常退出码为 0。`scripts/verify_linux.sh` 已在 2026-12-29 的 `08-memory-layout` 步骤直接运行它，退出码 0，输出见 [08-memory-layout.log](../../reports/evidence/linux/08-memory-layout.log)。

## 4. 实测输出（2026-12-29；[08-memory-layout.log](../../reports/evidence/linux/08-memory-layout.log) 摘录）

> 以下为 2026-12-29 在 WSL2 Ubuntu 24.04.5 上运行 `bash scripts/verify_linux.sh` 时 `08-memory-layout` 步骤的真实输出。`code`/`rodata`/`data`/`bss` 由这次 no-PIE 构建决定，通常在同一构建的多次运行间不变；`heap`/`stack` 是**这一次运行**的值，ASLR 每次运行通常会变化（本次环境设置见 [00-environment.log](../../reports/evidence/linux/00-environment.log)：`randomize_va_space=2`）。`08` 日志只记录了一次运行；不要把这里的 heap/stack 地址当成固定常量，也不要用它推断其他环境/编译器的布局。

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

Typical x86-64 Linux layout (low -> high): code < rodata < data < bss < heap << stack
ASLR randomizes the stack/heap (and, for PIE, the code) between runs; the relative order of the regions stays the same.
```

本次实测地址顺序为 `0x401216 (main) < 0x402008 (g_rodata) < 0x403550 (g_data) < 0x403568 (g_bss) < 0x2c7192a0 (heap) << 0x7ffda1e14484 (stack)`，与程序打印的典型顺序一致。heap 与 stack 的数值只属于这一次运行。

说明：

- 第 1 行和最后的 `Typical x86-64 Linux layout...` 两行是程序打印的固定说明，不是断言。实际顺序在典型 Linux 进程里是 `code < rodata < data < bss < heap << stack`，但具体地址/距离随 ASLR 变化；**不要把 `heap` 的固定数值或“堆离 bss 多远”当作规律**。
- Linux glibc 的 `%p` 通常输出 `0x...`（不补前导零）；不同 C 库/平台可能补零（例如 MinGW）。格式差异不代表布局错误，报告里应说明采集环境。
- 本程序编译为 no-PIE，所以 `code`（`main`）、`rodata`、`data`、`bss` 的地址在**同一构建**的多次运行间应基本不变；`heap`/`stack` 随 ASLR 变化。若环境关闭了 ASLR（`/proc/sys/kernel/randomize_va_space` 为 0），堆/栈也可能稳定。
- `layout_demo` 的 `code` 地址是 `main` 的地址，位于 `.text`；`win`/`handle_input` 等也在 `.text`。`g_rodata` 是只读字符串，位于 `.rodata`；`g_data`、`g_bss` 是静态全局变量；`stack_var` 是 `main` 的局部变量。

## 5. 每个区域与输出值

| 输出行 | 区域 | 说明 |
| --- | --- | --- |
| `code      (main)` | `.text` | `main` 函数地址；no-PIE 下通常在 `0x401xxx` 附近 |
| `rodata    (g_rodata)` | `.rodata` | 只读字符串 `"read-only data"`；内容 `g_rodata = "read-only data"` |
| `data      (g_data)` | `.data` | 已初始化全局变量，`g_data = 0x1122334455667788` |
| `bss       (g_bss)` | `.bss` | 零初始化全局变量；程序在打印前把它赋值为 `0xfeedface`，所以运行时显示 `g_bss = 0xfeedface`（它仍在 `.bss` 中，只是在运行期被写入） |
| `heap      (malloc)` | heap | `malloc(64)` 返回的小块，内容 `"heap buffer"`；程序退出前 `free` |
| `stack     (&stack_var)` | 栈 | `main` 的局部变量 `stack_var`，值 `0x5a5a`；位于高地址 |

几个与漏洞实验相关的点：

- **栈溢出实验**：`handle_input` 的 `name[64]` 就在栈上（`rbp - 0x40`），saved RBP/saved RIP 在其上方；`layout_demo` 只展示“栈在高地址”，具体帧布局用 `experiments/stack_overflow/gdb/inspect_frame.gdb` 查看。
- **格式化字符串实验**：`g_authorized` 是 `.bss` 里的全局变量；PIE 下其运行时地址 = PIE base + ELF 符号偏移。`exploit.py` 用 `%1$p` 泄露该地址并减去符号偏移来验证 base；那属于另一个构建（`format_string/vulnerable` 是 PIE），不要拿 `layout_demo` 的非 PIE 地址去套。
- **no-PIE 的稳定地址**是 ret2win 能直接用 ELF 里 `win`、`ret` 地址的前提；`format_string` 则必须处理 PIE 基址。

## 6. 用 ELF 工具交叉验证（可选/手动；本次未执行）

**范围说明**：以下 `readelf`/`nm` 命令是可选的手动交叉核对。2026-12-29 的 `scripts/verify_linux.sh` **没有**执行这些命令，仓库中也没有对应的 `readelf`/`nm` 日志，因此本节结果不能标为“已实测”。本次真正的保护矩阵证据是 [04-elfscope-security.log](../../reports/evidence/linux/04-elfscope-security.log)，布局地址证据是 [08-memory-layout.log](../../reports/evidence/linux/08-memory-layout.log)。若你手动运行，可用下面命令与预期对照。

```bash
# 1) 确认是可执行文件、x86-64、非 PIE
readelf -h build/memory_layout/layout_demo | grep -E 'Type:|Machine:'
# 预期：Type: EXEC、Machine: Advanced Micro Devices X86-64

# 2) 查看 main 的 .text 以及 .rodata/.data/.bss 的链接期地址/大小
readelf -SW build/memory_layout/layout_demo | grep -E '\.text|\.rodata|\.data|\.bss'

# 3) 找符号地址（静态符号也能看到；no-PIE 下即运行时地址）
nm -n build/memory_layout/layout_demo | grep -E 'g_data|g_bss|g_rodata| main$'

# 4) 查看 LOAD 段与栈/RELRO 保护
readelf -lW build/memory_layout/layout_demo | grep -E 'LOAD|GNU_STACK|GNU_RELRO'
# 预期：GNU_STACK 为 RW（没有 E）；无 RELRO 段/或 norelro 生效
```

手动核对时的对照方法：

- 程序打印的 `code (main)`、`rodata (g_rodata)`、`data (g_data)`、`bss (g_bss)` 应分别落在 `nm`/`readelf` 给出的对应符号地址上（no-PIE：运行时地址 == 链接期 VMA）。
- `.bss` 是 `NOBITS`，在 ELF 文件里不占实际字节；`readelf -SW` 会显示 `NOBITS`，这不改变 `g_bss` 在内存中的存在。
- `heap` 和 `stack` 没有 ELF 符号；可用 `/proc/<pid>/maps` 在进程存活时观察。`layout_demo` 很快退出，若要看 maps 可在 GDB 中在 `main`/`printf` 处停住后用 `info proc mappings`，或在程序末尾加短暂等待（不要为实验而随意改交付源码；这不是必需的）。
- 若 `readelf`/`nm` 不存在，安装 `binutils`。

### 观察 ASLR（可选/手动；本次只有一次运行）

`00-environment.log` 记录 `randomize_va_space=2`，但 2026-12-29 的 verify 只在 08 步骤运行了一次 `layout_demo`；仓库中没有多次运行日志，因此本文档**不声称已实测“多次运行地址不同”**，也不把下面对比写成已完成的验证。

```bash
# 连续运行几次：比较 code/rodata/data/bss 与 heap/stack
./build/memory_layout/layout_demo
./build/memory_layout/layout_demo
./build/memory_layout/layout_demo

# 查看内核 ASLR 设置（2 通常表示开启）
cat /proc/sys/kernel/randomize_va_space
```

- 手动多次运行时的预期：同一 no-PIE 构建下 `code/rodata/data/bss` 相同；ASLR 开启时 `heap/stack` 通常每次不同（具体值取决于内核、glibc、ASLR 设置）。
- 可选：`setarch "$(uname -m)" -R ./build/memory_layout/layout_demo` 可在允许的环境里关闭 ASLR 做对照；某些沙箱/容器会阻止 `personality(2)`，失败时可忽略，不要为此修改系统设置。
- 若所有地址都稳定，先检查 ASLR 设置/环境；这本身不是程序错误。若 `code` 落在 `0x55...` 等随机化地址，说明构建成了 PIE，检查 `Makefile` 的 `-no-pie` 是否生效。

## 7. 验证状态（诚实记录）

- **Linux 实测（2026-12-29，WSL2 Ubuntu 24.04.5）**：实际运行 `bash scripts/verify_linux.sh`，结果为 **`RESULT: PASS (26 checks passed, 0 failed)`**；[summary.txt](../../reports/evidence/linux/summary.txt) 记录 `passed: 26`、`failed: 0`。环境为 Ubuntu 24.04.5 LTS、内核 6.18.58.1-microsoft-standard-WSL2、GCC 13.3.0、glibc 2.39、GDB 15.1（加载 pwndbg）、pwntools 4.15.1、ASLR=2（[00-environment.log](../../reports/evidence/linux/00-environment.log)）。与本演示相关的实测：
  - `make clean all` 成功（[01-build.log](../../reports/evidence/linux/01-build.log)）。ELFScope 保护矩阵与设计一致：PIE disabled / NX enabled / Canary disabled / RELRO none / FORTIFY disabled / stripped no（[04-elfscope-security.log](../../reports/evidence/linux/04-elfscope-security.log)）。
  - 步骤 `08-memory-layout` 实际运行 `layout_demo` **一次**，退出码 0；输出见 [08-memory-layout.log](../../reports/evidence/linux/08-memory-layout.log)：`code (main) = 0x401216`、`rodata (g_rodata) = 0x402008`、`data (g_data) = 0x403550`、`bss (g_bss) = 0x403568`、`heap (malloc) = 0x2c7192a0`、`stack (&stack_var) = 0x7ffda1e14484`；值 `g_data=0x1122334455667788`、`g_bss=0xfeedface`、`g_rodata="read-only data"`、`stack_var=0x5a5a`、`heap="heap buffer"` 也均正确。这些地址来自这一次运行；`/proc/sys/kernel/randomize_va_space=2` 时 heap/stack 通常每次变化，但本次没有做多次运行对照。
  - **本次未执行**：第 6 节的可选 `readelf`/`nm` 命令，以及手动多次运行/关闭 ASLR 的对照；仓库中没有对应日志，因此本文档不把它们写成已实测结果。
- **补充（非 Linux）：Windows PE 烟雾测试**：`layout_demo.c` 的 C 语法/警告检查在 TDM-GCC 9.2.0 下通过（`-fsyntax-only`，退出码 0；见 [windows-c-syntax-check.txt](../../reports/evidence/windows-c-syntax-check.txt)）。另用 TDM-GCC 编译并运行了 Windows PE 烟雾版本（TDM-GCC 构建/运行均退出码 0，输出全部 6 个区域行与各字段值）。**Windows PE 的区域地址/顺序（例如 heap 与 stack 的相对位置、`%p` 是否补前导零）与 Linux 不同**；它只证明 C 逻辑与格式串能在 Windows 上编译、运行并输出这些字段，**不是 Linux 布局结果**。本机临时日志在 `%TEMP%\bsl_windows_smoke\layout_demo_win.log`（不属于仓库）。
- **剩余边界**：`08` 只记录一次 layout 运行，不能据此声称已观察多次 ASLR 变化；`readelf`/`nm` 交叉核对属于可选手动步骤且本次未执行；Windows PE 结果是补充证据；本演示只能说明该次构建的布局，不能替代其他编译器/环境的实测。

## 8. 故障排查

| 现象 | 排查 |
| --- | --- |
| 地址顺序与“code < rodata < data < bss < heap << stack”不符 | 先确认是 Linux 目标（不是 Windows PE 烟雾构建）；heap 的位置受内核/glibc/ASLR 影响会有较大距离，但通常仍在 bss 之上；不要把 Windows 结果当 Linux 结果 |
| `code` 每次都变 / 不在 `0x40xxxx` | 可能构建成了 PIE，检查 `Makefile` 的 `-no-pie`/`-fno-pie`；确认 ELF `Type: EXEC` |
| 所有地址都固定，看不到 ASLR 变化 | `cat /proc/sys/kernel/randomize_va_space`；容器/环境可能关闭或限制 ASLR；这是环境行为，不是 `layout_demo` 的 bug |
| `%p` 输出补零 | 是 C 库的格式化差异（MinGW 会补前导零，Linux glibc 通常不补）；地址数值不受影响 |
| `g_bss` 显示 0xfeedface 而不是 0 | 程序在打印前执行了 `g_bss = 0xfeedfaceUL;`；它属于 `.bss`（ELF 文件中无初值），运行期被赋非零值是正常的 |
| `readelf`/`nm` 找不到 | 安装 `binutils`；确认在仓库根目录、目标是 `build/memory_layout/layout_demo` |
| `make` 报 `-no-pie`/`norelro` 不支持 | 本实验要求在 Linux GNU ld 环境构建；Windows 上不能验证这些链接选项 |
| 程序退出码非 0 | 只有 `malloc` 失败会返回 1（打印 `malloc: ...`）；检查内存限制；正常环境应返回 0 |

## 9. 与其他实验的关系

- 本演示的 no-PIE/无 Canary flags 与 **stack_overflow/vulnerable** 的“固定布局”思路一致；但 `layout_demo` 没有漏洞，也不参与 exploit。
- **format_string/vulnerable** 是 PIE：同一类全局变量（如 `g_authorized`）的地址在每次运行时会随 base 移动；`layout_demo` 的非 PIE 全局变量不会移动——注意不要混淆两种构建的地址语义。
- 栈帧的精确布局（`rbp - 0x40 == &name`、saved RIP 在 `rbp + 8`）见 `experiments/stack_overflow/gdb/inspect_frame.gdb` 和该实验的 README。
