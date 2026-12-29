# 第 1 周：环境搭建与 ELF 基础

> **本周研究问题**：一个 Linux 可执行文件内部记录了哪些信息？内核和动态链接器是如何根据这些信息把程序加载并运行起来的？
>
> **验证状态（2026-12-29 更新）**：本周的 ELF 观察已在 Linux/WSL 上实际执行。真实产物为 `build/` 下的五个目标，ELFScope 的 `info`/`security`/`compare`/`inventory` 输出保存在 [`reports/evidence/linux/`](../reports/evidence/linux/) 的 `03`–`07` 日志；Linux 环境检查见 `00-environment.log`。下文的具体字段与保护矩阵均以这些日志为准，未单独留档的 `readelf`/`file` 输出会明确标注，读者可自行重跑。Windows 证据（含 PE 干跑）仅作补充。

## 1. 为什么先学 ELF

后面几周要回答的问题都落在 ELF 的某个结构上：

- 为什么 `stack_overflow/vulnerable` 中的 `win` 地址是固定的？→ 它被编译成 **ET_EXEC**（非 PIE），没有地址随机化。
- 为什么 `stack_overflow/fixed` 的地址每次不同？→ 它被编译成 **ET_DYN**（PIE）。
- 为什么有的程序能执行栈上的数据？→ `PT_GNU_STACK` 的权限位不同（`-z execstack` 与 `-z noexecstack`）。
- 为什么全保护的程序仍然可能被格式化字符串打穿？→ 保护机制保护的是特定位置（如 GOT、返回地址），不是程序的全部逻辑。
- ELFScope 的 `security` 到底在看哪些字段？→ 正是本周的结构：程序头、动态段、符号表。

所以本周的目标不是背下所有字段，而是建立“**字节偏移 → 结构 → 运行时含义**”的映射。

## 2. 三种视角看同一个 ELF 文件

同一个文件可以从三个角度理解：

1. **文件布局视角**：从偏移 0 开始依次是 ELF Header、程序头表、各段内容、节头表等。`readelf -h`、十六进制查看器看到的是这个视角。
2. **链接视角（Sections）**：以节（section）为单位，如 `.text`、`.data`、`.bss`、`.symtab`。链接器和调试器关心它；`.symtab` 里的符号名就是给调试/分析用的。
3. **执行视角（Segments）**：以段（segment）为单位，由程序头表描述。内核和动态链接器关心它；只有 `PT_LOAD` 段会被映射到进程地址空间。

关键区别：

- **Section Header Table 不参与运行时加载**（动态加载所需的信息在 `PT_DYNAMIC` 指向的 `.dynamic` 中）；它主要用于链接、调试和静态分析。
- 程序头表描述的“段”可以包含多个“节”；一个节也可能不装入内存（例如 `.symtab`、`.comment`）。
- `stripped` 只会去掉 `.symtab`/`.strtab` 等调试符号，不会删除程序运行所必需的 `.dynsym`。

## 3. ELF Header：文件的总说明书

ELF 文件开头固定是 4 个 magic 字节：`0x7f 'E' 'L' 'F'`（十六进制 `7f 45 4c 46`）。`file` 命令、ELFScope、`readelf` 都靠它识别文件类型。

64 位 ELF Header 的字段布局如下（共 64 字节）：

| 偏移 | 大小 | 字段 | 含义 |
|---:|---:|---|---|
| 0 | 16 | `e_ident` | 魔数、位数、字节序、版本、OS ABI 等 |
| 16 | 2 | `e_type` | 文件类型：`ET_REL`(1)、`ET_EXEC`(2)、`ET_DYN`(3)、`ET_CORE`(4) |
| 18 | 2 | `e_machine` | 目标架构：x86-64 为 `EM_X86_64`(62)，i386 为 `EM_386`(3) |
| 20 | 4 | `e_version` | ELF 版本，通常为 1 |
| 24 | 8 | `e_entry` | 程序入口的虚拟地址；对 PIE 是相对基址的偏移 |
| 32 | 8 | `e_phoff` | Program Header Table 的文件偏移 |
| 40 | 8 | `e_shoff` | Section Header Table 的文件偏移（可为 0） |
| 48 | 4 | `e_flags` | 处理器相关标志 |
| 52 | 2 | `e_ehsize` | ELF Header 自身大小（ELF64 为 64） |
| 54 | 2 | `e_phentsize` | 单个 Program Header 的大小（ELF64 为 56） |
| 56 | 2 | `e_phnum` | Program Header 数量 |
| 58 | 2 | `e_shentsize` | 单个 Section Header 的大小（ELF64 为 64） |
| 60 | 2 | `e_shnum` | Section Header 数量 |
| 62 | 2 | `e_shstrndx` | 节名字符串表（`.shstrtab`）的节索引 |

`e_ident` 里最重要的几个字节：

| 索引 | 字段 | 取值 |
|---:|---|---|
| 0–3 | `EI_MAG0..3` | `0x7f`、`'E'`、`'L'`、`'F'` |
| 4 | `EI_CLASS` | 1 = ELF32，2 = ELF64 |
| 5 | `EI_DATA` | 1 = 小端（LSB），2 = 大端（MSB） |
| 6 | `EI_VERSION` | 1 |
| 7 | `EI_OSABI` | 如 0 = System V，3 = Linux |

**两个高频误解**：

- `e_entry` 不是 `main` 的地址，而是 `_start`（来自 `crt1.o` 等启动代码）的地址。`_start` 负责从栈上取出 `argc/argv/envp`、设置对齐，然后调用 `__libc_start_main`，最终才调用 `main`。
- `ET_DYN` 不等于“动态库”。PIE 可执行文件同样是 `ET_DYN`；区别在于它通常带有 `PT_INTERP`（解释器）并且是一个可执行入口。共享库也是 `ET_DYN`，但没有 `PT_INTERP`。

命令（Linux 可复现；ELFScope 实测字段见 `03`/`05` 日志；`readelf`/`file` 的原始终端输出未单独留档）：

```bash
readelf -h build/stack_overflow/vulnerable
readelf -h build/stack_overflow/fixed
file build/stack_overflow/vulnerable build/stack_overflow/fixed
```

**实测核对**：`03-elfscope-info-stack-vuln.log` 记录 `build/stack_overflow/vulnerable` 为 `ELF64 (little-endian)`、`ET_EXEC`、`EM_X86_64`、`Entry 0x401130`、解释器 `/lib64/ld-linux-x86-64.so.2`、Build ID `22ee488a…`；`05-elfscope-compare-stack.log` 记录 `fixed` 为 `ET_DYN`、`Entry 0x11d0`。`vulnerable` 是非 PIE，符号地址固定（`win` = `0x401216`）；`fixed` 是 PIE，入口 0x11d0 是相对加载基址的偏移，运行时需加上加载基址。`file` 输出未在日志中保存，可重跑对照；以上数值以所引日志为准。

## 4. Program Header：运行时如何映射

ELF64 的 Program Header 共 56 字节：

| 字段 | 大小 | 含义 |
|---|---:|---|
| `p_type` | 4 | 段类型 |
| `p_flags` | 4 | 权限：`PF_R`=4、`PF_W`=2、`PF_X`=1 |
| `p_offset` | 8 | 段在文件中的偏移 |
| `p_vaddr` | 8 | 段的虚拟地址（PIE 中是相对偏移） |
| `p_paddr` | 8 | 物理地址（通常与 `p_vaddr` 相同，Linux 上基本不用） |
| `p_filesz` | 8 | 段在文件中占用的字节数 |
| `p_memsz` | 8 | 段在内存中占用的字节数（可大于 `p_filesz`） |
| `p_align` | 8 | 对齐要求 |

常见段类型：

| 类型 | 值 | 作用 |
|---|---:|---|
| `PT_LOAD` | 1 | 需要映射进内存的段；通常 code / rodata / data 各一个 |
| `PT_DYNAMIC` | 2 | 指向 `.dynamic`，动态链接器据此找到依赖、符号表、重定位等 |
| `PT_INTERP` | 3 | 指向解释器路径（如 `/lib64/ld-linux-x86-64.so.2`）；PIE 可执行文件通常有它 |
| `PT_NOTE` | 4 | 附加信息，如 `.note.gnu.build-id`、GNU 属性 |
| `PT_PHDR` | 6 | 程序头表在内存中的位置（可选） |
| `PT_GNU_EH_FRAME` | `0x6474e550` | 异常展开信息 |
| `PT_GNU_STACK` | `0x6474e551` | 栈的权限：`RW` 表示 NX，`RWE` 表示可执行栈 |
| `PT_GNU_RELRO` | `0x6474e552` | RELRO 区域，加载后会被设为只读 |
| `PT_GNU_PROPERTY` | `0x6474e553` | 处理器/平台属性（如 CET 相关） |

**地址换算**是读 ELF 最常用的技能：

- 对 `ET_EXEC`：虚拟地址一般就是 `p_vaddr + (addr - p_vaddr)`，加载基址通常为 0。
- 对 `ET_DYN`：运行时地址 = **加载基址（load bias）** + 文件中的虚拟地址（`p_vaddr`、`e_entry`、符号值等）。PIE 的基址由内核/加载器随机选择，通常是页对齐的。
- 段内文件偏移换算：若 `vaddr` 落在 `[p_vaddr, p_vaddr + p_filesz)`，则 `file_offset = vaddr - p_vaddr + p_offset`；落在 `[p_vaddr + p_filesz, p_vaddr + p_memsz)` 的部分对应 `.bss`，在内存中补零、不占文件字节。

命令（Linux 可复现；`03` 日志含 `vulnerable` 的程序头表）：

```bash
readelf -lW build/stack_overflow/vulnerable
readelf -lW build/stack_overflow/fixed
```

**实测核对**：`03-elfscope-info-stack-vuln.log` 中 `vulnerable` 的 `PT_GNU_STACK` 权限为 `rwx`（对应 Makefile 的 `-Wl,-z,execstack`），`PT_LOAD` 段位于 `0x400000`–`0x403xxx`，并有 `PT_INTERP` 指向 `/lib64/ld-linux-x86-64.so.2`；`04-elfscope-security.log` 与 `05` 日志确认 `fixed` 的 NX 为 `enabled`、RELRO 为 `full`、PIE 为 `enabled`，且没有可执行栈。`fixed` 的完整程序头表未单独留档；`vulnerable` 没有 `PT_GNU_RELRO`，其 RELRO 为 `none`。这些字段与 Makefile 设计一致。

## 5. Section Header：链接与分析的视角

ELF64 的 Section Header 共 64 字节：

| 字段 | 大小 | 含义 |
|---|---:|---|
| `sh_name` | 4 | 节名在 `.shstrtab` 中的偏移 |
| `sh_type` | 4 | 节类型（`PROGBITS`、`SYMTAB`、`STRTAB`、`NOBITS` 等） |
| `sh_flags` | 8 | 属性，如 `SHF_ALLOC`、`SHF_WRITE`、`SHF_EXECINSTR` |
| `sh_addr` | 8 | 节在内存中的虚拟地址（不装入内存的节为 0） |
| `sh_offset` | 8 | 节在文件中的偏移 |
| `sh_size` | 8 | 大小 |
| `sh_link` | 4 | 关联的节索引（如符号表指向字符串表） |
| `sh_info` | 4 | 额外信息 |
| `sh_addralign` | 8 | 对齐 |
| `sh_entsize` | 8 | 表项大小（表类型节使用） |

必认的节：

| 节 | 作用 | 备注 |
|---|---|---|
| `.text` | 机器码 | `SHF_ALLOC \| SHF_EXECINSTR` |
| `.rodata` | 只读常量、字符串字面量 | 也可能被合并进 `.text` 所在的只读段 |
| `.data` | 已初始化的可写全局/静态变量 | 占文件字节 |
| `.bss` | 未初始化或初始化为 0 的全局/静态变量 | `SHT_NOBITS`，**不占文件字节**，运行时补零 |
| `.got` / `.got.plt` | 全局偏移表，动态重定位的目标 | RELRO 主要保护对象 |
| `.plt` | 延迟绑定的跳板 | 与 `.got.plt` 配合 |
| `.init_array` / `.fini_array` | 构造/析构函数指针数组 | 有时在 RELRO 区内 |
| `.dynamic` | 动态段内容 | 与 `PT_DYNAMIC` 对应 |
| `.dynsym` / `.dynstr` | 动态符号表/字符串表 | 运行时加载器使用；strip 后仍保留 |
| `.symtab` / `.strtab` | 完整符号表/字符串表 | 调试与静态分析使用；通常 `strip` 删除 |
| `.shstrtab` | 节名字符串表 | 解析节名必需 |
| `.comment` | 编译器版本等注释 | 常能看出 GCC 版本 |
| `.note.gnu.build-id` | 构建 ID | 可用于标识同一个二进制；`readelf -n` 查看 |
| `.rela.dyn` / `.rela.plt` | 重定位表 | RELRO/PLT 相关 |

命令（Linux 可复现；`03` 日志含 `vulnerable` 的节头表）：

```bash
readelf -SW build/stack_overflow/vulnerable
readelf -SW build/stack_overflow/fixed | grep -E '\.text|\.data|\.bss|\.got|\.symtab|\.dynsym'
readelf -n build/stack_overflow/vulnerable   # 查看 build-id / 属性
readelf -p .comment build/stack_overflow/vulnerable   # 查看编译器版本
```

**实测核对**：`03` 日志中 `vulnerable` 有 `.text`（`0x401130`，大小 `0x1ab`）、`.rodata`、`.data`（`0x4033d8`）、`.bss`（`0x4033e8`，类型 `SHT_NOBITS`）、`.got`、`.got.plt`、`.dynsym`、`.symtab`（未 strip，含 44 项）与 `.rela.plt` 等；`.comment` 记录编译器 `GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`。`fixed` 未单独保存节头表，但 `03`/`04`/`05` 日志显示它未 strip，且启用 PIE/NX/Canary/Full RELRO/FORTIFY。`fixed` 的节地址不应从本笔记推测，需重跑 `readelf -SW` 查看。

## 6. 符号表：找到 `win` 和 `g_authorized`

符号表项（ELF64 的 `Elf64_Sym`）主要字段：

- `st_name`：名字在对应字符串表中的偏移；
- `st_info`：绑定（LOCAL/GLOBAL/WEAK）与类型（FUNC/OBJECT/NOTYPE 等）；
- `st_other`：可见性；
- `st_shndx`：所属节的索引；
- `st_value`：符号值。对 `ET_EXEC` 是绝对虚拟地址；对 `ET_DYN` 是相对加载基址的偏移；
- `st_size`：符号大小。

`.dynsym` 与 `.symtab` 的区别：

- `.dynsym` 是动态链接所需的导出/导入符号，运行时必须保留；即使二进制被 `strip`，`.dynsym` 通常还在。
- `.symtab` 是完整符号表，包含局部函数、静态变量、源码变量等；`strip` 或 `-s` 会移除它。
- 因此：**stripped 只能说明没有 `.symtab`，不代表 ELFScope 的所有启发式检测都会失效**——像 `__stack_chk_fail`、`__printf_chk` 这种导入符号通常仍在 `.dynsym` 中。

命令（Linux 可复现；实测符号见 `03`、`09`、`11`、`15` 日志与 GDB 输出）：

```bash
readelf -sW build/stack_overflow/vulnerable | grep -E 'win|handle_input|g_authorized| main$'
readelf -sW build/format_string/vulnerable | grep -E 'g_authorized|show_banner| main$'
nm -n build/stack_overflow/vulnerable | tail
nm -D build/stack_overflow/vulnerable | head
```

**实测核对**：

- `03` 日志显示 `stack_overflow/vulnerable` 的 `.symtab` 有 44 项；选中符号中 `win` 值为 `0x401216`（大小 63，`FUNC GLOBAL`）、`main` 为 `0x4012b3`、`_start` 为 `0x401130`。非 PIE 下 `win` 的固定地址正是第 5 周 payload 使用的 `win` 地址（`09` 日志）。
- `format_string/vulnerable` 是 PIE；`11` 日志记录 `g_authorized` 的 ELF 偏移为 `0x4030`，泄露出的 PIE 基址为 `0x632497637000`（该次运行示例），运行时地址 = 基址 + `0x4030`；`15` GDB 日志中 `g_authorized` 的运行时地址为 `0x555555558030`，减去同一偏移 `0x4030` 可推得该次基址 `0x555555554000`（`15` 未直接打印基址）。不同运行基址不同，不能写死。
- `format_string/vulnerable` 的 `show_banner` 是 `static` 函数，出现在 `.symtab` 而不在 `.dynsym`；`15` GDB 日志以 `show_banner` 为断点（当次运行地址 `0x555555555286`）。源码与 GDB 输出均支持这一点。

## 7. 动态链接：`PT_DYNAMIC`、依赖与重定位

动态链接器根据 `PT_INTERP` 找到解释器（通常 `/lib64/ld-linux-x86-64.so.2`），再由 `PT_DYNAMIC` 指向的 `.dynamic` 表找到需要的信息。`.dynamic` 是一组 `(d_tag, d_val/d_ptr)` 键值对：

| 标签 | 含义 |
|---|---|
| `DT_NEEDED` | 依赖的共享库名字符串在 `.dynstr` 中的偏移 |
| `DT_STRTAB` / `DT_SYMTAB` | 动态字符串表/符号表的地址 |
| `DT_HASH` / `DT_GNU_HASH` | 符号哈希表，加速查找 |
| `DT_RELA` / `DT_JMPREL` | 重定位表 / PLT 重定位表 |
| `DT_PLTGOT` | `.got.plt` 地址 |
| `DT_BIND_NOW` / `DT_FLAGS` / `DT_FLAGS_1` | 立即绑定、PIE 标记等 |
| `DT_RPATH` / `DT_RUNPATH` | 共享库搜索路径 |
| `DT_TEXTREL` | 是否存在文本段重定位（需要可写文本，是危险信号） |
| `DT_INIT` / `DT_FINI` / `DT_INIT_ARRAY` | 初始化/析构相关 |

PLT/GOT 的简化模型：

- 第一次调用外部函数时，`.plt` 跳板跳到 `.got.plt` 中尚未解析的地址，由解析器（resolver）查出真实地址，写回 GOT，再跳转过去。
- 之后的调用直接通过 GOT 跳转。
- **延迟绑定（lazy binding）** 使 GOT 在运行期仍需可写；**Full RELRO** 通过 `-Wl,-z,now`（`BIND_NOW`）在加载时完成全部重定位，再把 RELRO 区域设为只读；**Partial RELRO** 只保护一部分（通常 `.got` 只读，但 `.got.plt` 仍可写）。

命令（Linux 可复现；实测动态字段见 `03`–`06` 日志）：

```bash
readelf -dW build/stack_overflow/vulnerable
readelf -dW build/stack_overflow/fixed
ldd build/stack_overflow/vulnerable
readelf -rW build/stack_overflow/vulnerable | head
```

**实测核对**：`03` 日志记录 `vulnerable` 的动态依赖 `DT_NEEDED: libc.so.6`，`BIND_NOW: no`，`TEXTREL: no`，`DT_RPATH`/`DT_RUNPATH` 均为空；`05` 与 `06` 的 compare 日志记录 `fixed` 与 `format_string` 的两个目标均为 `libc.so.6`、`BIND_NOW` 为 `yes`，其中 `stack_overflow/fixed` 的 RELRO 为 `full`。`04` 日志还显示 `vulnerable` 的 RELRO 为 `none`、`fixed` 为 `full`（`PT_GNU_RELRO + BIND_NOW`）。`ldd` 与 `readelf -d` 的原始输出未单独留档，可重跑核对。

安全相关的两个动态字段：

- `DT_RPATH` / `DT_RUNPATH`：库搜索路径；若写成相对路径或可写路径，可能被劫持。ELFScope 会单独标记。
- `DT_TEXTREL`：文本段重定位；一般正常编译不会出现，出现时要警惕。

## 8. PIE、ET_EXEC 与保护机制预览

把本周内容和后面的保护机制对应起来：

| 概念 | ELF 层的依据 | 本项目中的例子 |
|---|---|---|
| PIE | `e_type == ET_DYN` + `PT_INTERP`（或 `DF_1_PIE` 标志） | `stack_overflow/fixed`、`format_string/*` |
| NX | `PT_GNU_STACK` 的 `PF_X` 未置位 | `stack_overflow/fixed`、`layout_demo`、`format_string/*` |
| 可执行栈 | `PT_GNU_STACK` 的 `PF_X` 置位 | `stack_overflow/vulnerable` |
| Canary | 导入 `__stack_chk_fail`（启发式） | `stack_overflow/fixed`、`format_string/*` |
| RELRO | `PT_GNU_RELRO`；Full 还需 `BIND_NOW` | `fixed` 与 `format_string/*` |
| FORTIFY | 导入 `__*_chk` 符号（启发式） | `stack_overflow/fixed`、`format_string/fixed` |
| RPATH/RUNPATH | `.dynamic` 中的 `DT_RPATH`/`DT_RUNPATH` | 正常情况下本项目目标没有 |

> 这些“由符号/段推断”的规则是本项目 ELFScope 的设计基础；它们是启发式，不是反汇编证明。例如 FORTIFY 是否实际生效还取决于调用点是否被优化成 `_chk` 版本。详见 [`week07-elfscope.md`](week07-elfscope.md)。

## 9. 用 ELFScope 做同一件事

ELFScope 用纯 Python 标准库解析上述结构。契约（`docs/architecture.md` 第 6 节）要求：

```bash
python3 tools/run_elfscope.py info FILE [--format text|markdown|json]
python3 tools/run_elfscope.py security FILE [FILE ...] [--format text|markdown|json]
python3 tools/run_elfscope.py compare FILE_A FILE_B [--format text|markdown|json]
python3 tools/run_elfscope.py inventory DIR [--format text|markdown|json]
```

本周可以这样对照 `readelf` 的结果：

```bash
# 已在 Linux 上执行；真实输出见 reports/evidence/linux/03–07 日志
python3 tools/run_elfscope.py info build/stack_overflow/vulnerable --format text
python3 tools/run_elfscope.py security build/stack_overflow/vulnerable build/stack_overflow/fixed --format markdown
python3 tools/run_elfscope.py inventory build --format markdown
```

`info` 按契约至少应包含：文件元信息（大小、SHA-256）、架构/类型/入口、依赖库、程序头、节头、关键符号、保护机制摘要。`markdown` 适合直接摘进报告，`json` 适合脚本二次处理。具体输出字段、JSON 结构与已知局限以 [`tools/README.md`](../tools/README.md) 为准。

Windows 上可以运行 ELFScope 的单元测试（测试夹具在运行时合成，不依赖 Linux 目标）：

```powershell
py -3 -m unittest discover -s tests -v
```

> **Windows 单元测试结果以 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt) 为准；Linux 结果以 [`reports/evidence/linux/`](../reports/evidence/linux/) 为准。** Linux 上对真实编译产物的 `info/security/compare/inventory` 已在 `scripts/verify_linux.sh` 步骤 03–07 中实际运行：`02` 日志为 35 个 unittest，`03`–`07` 为真实目标与 `build` 目录输出（含 ELF32 大端样本的 Windows 证据另存）。

## 10. 自测题（先想再展开答案）

<details>
<summary>1. ELF 的 magic 字节是什么？为什么所有工具都先检查它？</summary>

`7f 45 4c 46`（`\x7fELF`）。文件扩展名不可靠，magic 是判断“是否为 ELF”的最直接依据；ELFScope 的 `inventory` 也是按 magic 查找 ELF，而不是按扩展名。
</details>

<details>
<summary>2. 为什么 `e_entry` 不是 `main`？</summary>

`e_entry` 指向启动代码 `_start`。`_start` 解析 `argc/argv`、对齐栈，调用 `__libc_start_main`，后者再调用 `main` 并在 `main` 返回后退出进程。入口地址由链接器/启动文件决定。
</details>

<details>
<summary>3. 运行时用 Section Header 还是 Program Header？</summary>

内核和动态链接器按 Program Header 加载/映射段；Section Header 主要服务链接器、调试器与分析工具。运行时需要的动态信息通过 `PT_DYNAMIC` 指向的 `.dynamic` 表获取。
</details>

<details>
<summary>4. `.bss` 为什么不占文件字节？</summary>

`.bss` 中的变量初始值全为 0，不需要在文件里存 0，只要记录大小和内存位置；加载时由内存映射补零。因此它的节类型是 `SHT_NOBITS`，`sh_offset` 与 `sh_size` 不能按普通文件数据来读。
</details>

<details>
<summary>5. PIE 程序里符号 `win` 的 `st_value` 是什么？如何得到运行时地址？</summary>

对 `ET_DYN`，`st_value` 是相对加载基址的偏移；运行时地址 = PIE 加载基址 + `st_value`。这也解释了第 5 周为什么可以直接用 pwntools 的 `ELF.symbols["win"]` 拼 payload（非 PIE 下基址为 0，值就是绝对地址）。
</details>

<details>
<summary>6. 一个共享库也是 `ET_DYN`，如何与 PIE 可执行文件区分？</summary>

看是否有 `PT_INTERP`（以及 `DF_1_PIE` 等标志）和可执行入口。PIE 可执行文件是带解释器的 `ET_DYN`；共享库通常没有 `PT_INTERP`。ELFScope 的 PIE 判定规则见 `tools/README.md`。
</details>

<details>
<summary>7. Full RELRO 需要哪两个条件？</summary>

存在 `PT_GNU_RELRO`（加载后把该区域设为只读）且启用立即绑定（`BIND_NOW`，即 `-Wl,-z,now`）。只有前者时，延迟绑定仍会让 `.got.plt` 可写，属于 Partial RELRO。
</details>

<details>
<summary>8. `strip` 之后，ELFScope 还能检测 Canary 和 FORTIFY 吗？</summary>

通常仍可：`strip` 主要删除 `.symtab`，但动态导入的 `__stack_chk_fail`、`__printf_chk` 等符号仍在 `.dynsym`，所以基于符号的启发式通常还能工作。但对静态链接、符号被完全裁剪或有特殊命名的情况可能误判；应以反汇编与编译选项交叉验证。这是启发式检测的已知局限。
</details>

## 11. 本周产出与状态

| 产出 | 位置 | 状态 |
|---|---|---|
| 本笔记 | `notes/week01-elf-basics.md` | 已写完并按 Linux 实测更新 |
| Makefile 与编译矩阵 | `Makefile`、`docs/architecture.md` 第 3 节 | Linux 编译已实际执行（`01-build.log`；`vulnerable` 有预期的 read 溢出警告） |
| ELF 观察命令 | 本笔记第 3–7 节 | 已通过 ELFScope（`03`–`07` 日志）核对；`readelf`/`file` 输出未单独留档，可重跑 |
| ELFScope 信息/保护输出 | `tools/run_elfscope.py` | Linux 35 个 unittest PASS（`02` 日志）与真实目标 CLI 输出（`03`–`07`）；Windows 证据另存 |
| 环境检查证据 | `reports/evidence/day01-environment.txt`、`reports/evidence/linux/00-environment.log` | 已生成（Ubuntu 24.04.5 / GCC 13.3.0 / GDB 15.1 / pwntools 4.15.1 / ASLR=2） |

记录到 `research-log.md` 时，建议至少记下：GCC 版本、`readelf -h` 中 `Type/Entry`、主要 `LOAD` 段、`GNU_STACK` 权限、`GNU_RELRO` 与 `BIND_NOW` 是否存在、`win` 的符号值、`g_authorized` 的符号值。它们会直接支撑第 3、5、6、8 周的分析。

## 12. 下一步

1. Day 01 环境检查已完成（2026-12-29，见 [`day01-environment.md`](day01-environment.md) 与 `reports/evidence/day01-environment.txt`）。
2. `make clean all` 已在 Linux 上执行；如需补充 `readelf`/`file` 的终端记录，可在 WSL 中重跑本笔记第 3–7 节的命令，并与 ELFScope 的 `03`–`07` 日志对照。
3. 进入第 2 周：[`week02-memory-layout.md`](week02-memory-layout.md)，把静态 ELF 结构和进程运行时的地址空间对应起来。

延伸阅读见 [`reading-list.md`](reading-list.md) 中“第 1 周”部分：ELF 规范、`readelf`/`objdump`/`nm` 手册、*Practical Binary Analysis* 的相关章节。
