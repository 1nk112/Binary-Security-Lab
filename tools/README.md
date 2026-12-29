# ELFScope

ELFScope 是本项目自研的纯 Python 标准库 ELF 分析工具，用于 W7 工具开发和后续研究中的“保护机制对照实验”。它不是 `readelf` / `checksec` / `pwntools` 的替代品，而是一个可读、可测试、可解释判定依据的教学型实现。

- 仅依赖 Python 标准库（无 `pyelftools`、无第三方包），支持 Python 3.9+；
- 可在 Windows、Linux 上运行；
- 只读分析，不执行目标，不联网；
- 支持 ELF32/ELF64、小端/大端；
- 支持 `info`、`security`、`compare`、`inventory` 四个子命令与 `text` / `markdown` / `json` 三种输出格式。

## 快速开始

在仓库根目录执行。

Windows：

```powershell
py -3 -m unittest discover -s tests -v
py -3 tools\run_elfscope.py info build\stack_overflow\vulnerable
py -3 tools\run_elfscope.py security build\stack_overflow\vulnerable build\stack_overflow\fixed --format markdown
py -3 tools\run_elfscope.py compare build\stack_overflow\vulnerable build\stack_overflow\fixed
py -3 tools\run_elfscope.py inventory build --format json
```

Linux / WSL：

```bash
python3 -m unittest discover -s tests -v
python3 tools/run_elfscope.py info build/stack_overflow/vulnerable
python3 tools/run_elfscope.py security build/stack_overflow/vulnerable build/stack_overflow/fixed --format markdown
python3 tools/run_elfscope.py compare build/stack_overflow/vulnerable build/stack_overflow/fixed
python3 tools/run_elfscope.py inventory build --format json
```

也可以作为模块运行（需要把 `tools/` 放进 `PYTHONPATH`）：

```bash
PYTHONPATH=tools python3 -m elfscope security build/stack_overflow/vulnerable --format text
```

`tools/run_elfscope.py` 会自动把脚本所在目录加入 `sys.path`，所以不要求安装包、也不要求调用者设置 `PYTHONPATH`。但 `info` / `compare` 等命令中的文件路径仍按调用者的当前目录解析；在仓库根目录执行最简单。

测试：

```bash
py -3 -m unittest discover -s tests -v          # Windows
python3 -m unittest discover -s tests -v        # Linux
```

测试使用运行时构造的合成 ELF 夹具（`tests/elf_fixtures.py`），不依赖网络、WSL 或仓库外文件。当前断言覆盖 64 位/32 位、大小端、PIE/非 PIE/shared object、动态段、RPATH/RUNPATH、符号表、Build ID、`.comment`、保护判定、错误路径、inventory 单文件语义和四个子命令的三种输出格式。

## 命令与输出

### `info FILE`

输出一个 ELF 的完整摘要：

- 文件元信息：大小、SHA-256；
- ELF Header：class/位数/字节序/OS ABI/类型/机器/入口/解释器/Build ID/`.comment`/stripped；
- Program Headers：类型、权限、offset/vaddr/paddr/filesz/memsz/align；
- Section Headers：序号、名字、类型、flags、地址、文件偏移、大小、link/info、对齐、entsize；
- Dynamic：DT_NEEDED、DT_SONAME、DT_RPATH、DT_RUNPATH、BIND_NOW、TEXTREL、DT_FLAGS/FLAGS_1；
- 关键符号：`_start`、`main`、`win`、`g_authorized`、`__stack_chk_fail`、`__printf_chk` 等（按本项目关心的名字筛选，并包含入口地址对应符号）；
- 保护机制摘要与证据。

`text` 适合终端查看，`markdown` 适合直接嵌入实验报告，`json` 适合脚本消费（见下节）。

### `security FILE [FILE ...]`

checksec 风格的保护矩阵，覆盖：

| 字段 | 含义 | 判定方式 |
|---|---|---|
| `pie` | 位置无关可执行文件 | `ET_EXEC` → disabled；`ET_DYN` 且存在 `PT_INTERP` 或 `DF_1_PIE` → enabled；否则为 shared object → n/a |
| `nx` | 栈不可执行 | `PT_GNU_STACK` 不含 `PF_X` → enabled；含 `PF_X` → disabled；无该段 → unknown；无 program header → n/a |
| `canary` | 栈保护符号 | `.symtab`/`.dynsym` 中是否出现 `__stack_chk_fail`、`__stack_chk_guard` 或 `__stack_chk_fail_local` |
| `relro` | RELRO | 有 `PT_GNU_RELRO` 且 `BIND_NOW` → full；仅有 `PT_GNU_RELRO` → partial；无 → none |
| `fortify` | `_FORTIFY_SOURCE` 特征 | 符号中是否存在 `__*_chk`（如 `__printf_chk`、`__memcpy_chk`） |
| `stripped` | 是否去掉 `.symtab` | 是否存在类型为 `SHT_SYMTAB` 的节 |
| `rpath` / `runpath` | 动态库搜索路径 | `DT_RPATH` / `DT_RUNPATH` 是否存在 |
| `textrel` | 文本重定位 | `DT_TEXTREL` 或 `DF_TEXTREL` |
| `writable_executable_segments` | 同时可写可执行的 PT_LOAD | 检查 `PF_W|PF_X` |
| `bind_now` | 立即绑定 | `DT_BIND_NOW`、`DF_BIND_NOW` 或 `DF_1_NOW` |
| `executable_stack` | 栈是否可执行 | 与 NX 使用同一个 `PT_GNU_STACK` 判定 |

`security` 的 `markdown` 输出先给矩阵，再按文件列出每项判定的证据；`text` 输出等价；`json` 同时包含完整描述与矩阵：

```json
{
  "files": [ { "...": "同 info 的 JSON 结构" } ],
  "matrix": [
    { "path": "build/stack_overflow/vulnerable", "pie": "disabled", "nx": "disabled", "...": "..." }
  ]
}
```

### `compare FILE_A FILE_B`

并排比较两个 ELF 的：

- ELF 元信息（class/type/machine/entry/interpreter/Build ID/stripped）；
- 全部保护机制（PIE/NX/Canary/RELRO/FORTIFY/Stripped/BIND_NOW/Executable stack/RPATH/RUNPATH/TEXTREL/W+X）；
- DT_NEEDED 依赖列表；
- 关键差异列表（只列出不同的字段）。

JSON 结构：

```json
{
  "left": { "...": "A 的完整描述" },
  "right": { "...": "B 的完整描述" },
  "differences": [
    { "field": "type", "a": "ET_EXEC", "b": "ET_DYN" },
    { "field": "security.pie", "label": "PIE", "a": "disabled", "b": "enabled" }
  ]
}
```

### `inventory DIR`（也接受单个文件）

按 magic（前 4 字节 `\x7fELF`）递归查找目录下所有 ELF，不依赖扩展名，输出：

- 找到的 ELF 数量；
- 被跳过的非 ELF 文件数量；
- 解析失败的 ELF 列表（文件路径 + 错误信息）；
- 每个 ELF 的 class/machine/type/entry/interpreter 与保护矩阵。

对于**目录**中的损坏文件，扫描会记录错误并继续，命令仍返回 0；对于**显式指定的单个文件**，若不是 ELF 或无法解析，命令返回 1 并向 stderr 输出错误。这是为了兼顾“批量扫描容错”和“单文件调用可诊断”。

## JSON Schema

顶层 `info` 对象：

```text
{
  "file": { "path": str, "size": int, "sha256": str },
  "elf": {
    "class": "ELF32" | "ELF64",
    "bits": 32 | 64,
    "endianness": "little" | "big",
    "ident_version": int,
    "osabi": str,
    "abi_version": int,
    "type": str, "type_value": int,
    "machine": str, "machine_value": int,
    "entry": "0x...", "flags": "0x...",
    "header_size": int,
    "interpreter": str | null,
    "build_id": str | null,
    "comment": str | null,
    "stripped": bool
  },
  "program_headers": [
    { "type": str, "type_value": int, "flags": "rwx-style str", "flags_value": int,
      "offset": "0x...", "vaddr": "0x...", "paddr": "0x...",
      "filesz": "0x...", "memsz": "0x...", "align": "0x..." }
  ],
  "sections": [
    { "index": int, "name": str, "type": str, "type_value": int, "flags": "0x...",
      "addr": "0x...", "offset": "0x...", "size": "0x...",
      "link": int, "info": int, "addralign": "0x...", "entsize": "0x..." }
  ],
  "dynamic": {
    "present": bool, "needed": [str], "soname": str | null,
    "rpath": str | null, "runpath": str | null,
    "flags": "0x...", "flags_1": "0x...",
    "bind_now": bool, "textrel": bool, "pie_flag": bool
  },
  "symbols": {
    "symtab_count": int, "dynsym_count": int,
    "selected": [
      { "name": str, "value": "0x...", "size": int,
        "type": str, "bind": str, "source": str }
    ]
  },
  "security": {
    "pie": { "status": str, "evidence": str },
    "...": "同结构；键见上表"
  }
}
```

所有地址/大小字段在 JSON 中以十六进制字符串表示（如 `"0x1000"`），计数与编号使用十进制整数。`type`/`machine`/`flags` 等同时提供可读名与原始值。JSON 使用 `indent=2`、UTF-8、非 ASCII 字符不转义（`ensure_ascii=False`）。

`inventory` 的 JSON 结构：

```json
{
  "root": "build",
  "elf_count": 5,
  "skipped_non_elf": 0,
  "elf_files": [
    { "path": "stack_overflow/vulnerable", "size": 12345, "sha256": "...",
      "class": "ELF64", "machine": "EM_X86_64", "type": "ET_EXEC",
      "entry": "0x4011a9", "interpreter": "...",
      "security": { "...": "..." } }
  ],
  "errors": [ { "path": "broken.bin", "error": "..." } ]
}
```

## 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 成功（`inventory` 扫描目录时存在损坏 ELF 但仍为 0，错误会记录在输出中） |
| 1 | 文件不存在/不可读、非 ELF、截断或畸形字段、单文件 `inventory` 无法解析 |
| 2 | argparse 命令行用法错误（缺少参数、非法 `--format` 等） |

错误信息写到 `stderr`，格式为 `elfscope: error: ...`；不会把 traceback 作为普通用户的唯一输出（内部 `ELFError` 被捕获）。对于未预期的编程错误，仍可能抛出 traceback，这属于 bug。

## 判定规则与启发式说明

- **Canary**：通过符号名判断，不反汇编检查栈帧。若编译器把 `__stack_chk_fail` 内联/隐藏（例如某些静态链接或特殊 LTO 场景），可能误报 disabled。本实验的固定版本由 `-fstack-protector-strong` 生成，预期可在 `.dynsym` 中看到 `__stack_chk_fail`。
- **FORTIFY**：同样基于符号名 `__*_chk`。如果某个本可被强化的调用被优化器折叠成等价但未强化的调用（例如 `printf("%s\n", s)` 被折叠成 `puts(s)`），该二进制可能不导入 `__*_chk`，工具会显示 disabled，即使编译时定义了 `_FORTIFY_SOURCE=2`。本项目的 fixed 程序特意打印 `strlen()` 长度以保留真实的 `printf` 调用，正是为了让这一启发式能观察到 `__printf_chk`。
- **RELRO**：只检查 `PT_GNU_RELRO` 与 BIND_NOW 标志；不验证所有 GOT 项实际是否只读。静态无动态链接的程序通常没有 `.dynamic`，`BIND_NOW` 显示 no，从而得到 partial/none，这符合本工具定义。
- **NX**：依赖 `PT_GNU_STACK`。若 ELF 缺少该段，Linux 对可执行文件通常按可执行栈处理（历史行为），但本工具出于不猜测的原则报告 `unknown`，不把它武断判为 enabled/disabled。
- **PIE**：shared object（ET_DYN、无 `PT_INTERP`、无 `DF_1_PIE`）报告 `n/a`，并不伪装成“PIE 二进制”。
- **stripped**：仅指 `.symtab` 被移除；`.dynsym` 仍可能存在，调试信息也未必被移除。若要更严格判断“无调试信息”，需要额外检查 `.debug_*` 节。
- **RPATH/RUNPATH**：两者同时存在时分别报告，不互相覆盖。
- **Build ID**：从 `SHT_NOTE`/`PT_NOTE` 中解析 GNU build-id（name=`GNU`、type=`NT_GNU_BUILD_ID`=3）。
- **动态字符串**：优先使用 `.dynstr` 节；若节表不可用，会尝试通过 `DT_STRTAB`/`DT_STRSZ` + `PT_LOAD` 做虚拟地址到文件偏移的映射。若既没有节表也没有可映射的 `PT_LOAD`，DT_NEEDED/RPATH 等字符串无法解析，`needed` 可能为空。这是有意的退让，避免在缺少证据时猜测。
- 对非常规 ELF（例如缺少 section header、extended numbering、损坏的 shstrtab）有有限的容错；见“局限”。

## 实现结构

```text
tools/
├── run_elfscope.py          # 便捷入口
├── elfscope/
│   ├── __init__.py          # 版本号
│   ├── __main__.py          # python -m elfscope
│   ├── elf.py               # 文件布局、ELF header/phdr/shdr、动态、符号、note 解析
│   ├── analysis.py          # 结构化摘要与保护判定、inventory 扫描
│   ├── render.py            # text/markdown/json 渲染
│   └── cli.py               # argparse 子命令、错误处理、退出码
└── README.md
```

- `elf.py` 不依赖 `analysis`/`render`/`cli`，可单独用于解析；
- `analysis.describe()` 返回 JSON 可序列化的稳定 dict，渲染层不重新解析文件；
- 所有 I/O 错误与 ELF 结构错误集中在 `ELFError`，CLI 统一转为 stderr 信息与退出码 1。

## 局限与已知边界

1. **不做反汇编/控制流验证**：无法确认 canary 是否真正插入每个函数、FORTIFY 是否覆盖全部危险调用、`win()` 是否被优化掉等。它回答的是“二进制里有没有相应保护特征”，不是“保护是否无懈可击”。
2. **不解析版本化符号/GNU hash**：符号名来自 `.symtab`/`.dynsym` 的名称字符串，不展开版本后缀，不枚举 `.gnu.hash` 中的动态符号；若完全没有节头且没有 `DT_STRTAB` 映射，动态符号可能不可用。真实样本通常有节头；`strip` 后 `.dynsym` 仍在。
3. **不解析重定位、PLT/GOT、DWARF、压缩节**：这些不在本工具目标内，请用 `readelf -r`、`objdump -d`、`gdb`、`pwntools`。
4. **动态段解析是读取文件中的 `.dynamic`/`PT_DYNAMIC`**：不模拟加载器，不处理 `DT_NEEDED` 传递依赖，不查系统库路径；`RPATH`/`RUNPATH` 只报告字符串本身。真实加载行为需要 `ldd`、`readelf -d` 或运行验证。
5. **ELF 结构异常时的容错是有限的**：如 shstrtab 越界会报错；符号表 size 不是 entsize 的整数倍会报错；节/程序头数量上限为 100000，符号上限 2,000,000。恶意构造的超大但表内自洽的文件可能消耗较多时间和内存（目前整文件读入内存）。本工具用于自建课件与本地样本，不应作为不可信输入的安全边界。
6. **Build ID/notes 解析是“尽力而为”**：只识别 GNU build-id（type 3）；对于 Core 文件或非 4 字节对齐的 note 可能截断/跳过。
7. **不处理 ELF64 大端 + 某些架构特有字段**（如 MIPS 的 EF_MIPS_*、ARM 的 EABI 版本）；只按通用 ELF 结构解析 class/data/type/machine 等通用字段，因此不会歪曲基本结构，但 `e_flags` 只显示原值。
8. **不保证与最新 GCC/glibc 的所有 FORTIFY 符号命名同步**：采用 `__*_chk` 通用规则，若未来 glibc 引入新的强化函数命名，可能漏报。

这些局限也正是 W7 工具有价值的地方：先诚实说明“能测什么”，再让 `readelf`/GDB/pwntools 的实证补上其余部分。

## 与实验脚本的关系

- `scripts/verify_linux.sh` 在 WSL/Linux 上编译实验目标后调用本工具，生成 `reports/evidence/linux/04-elfscope-security.log` 等证据；2026-12-29 已在 WSL2 Ubuntu 24.04.5 实际运行。
- `tests/test_elfscope.py` 的合成夹具是工具的单测基线；当地真实 ELF 样本用于额外的交叉验证（详见 `reports/evidence/windows-tool-verification.txt`）。
- 工具本身不编译、不运行目标、不联网；Linux 动态部分已由 2026-12-29 的实测证明（[`reports/evidence/linux/`](../reports/evidence/linux/)），不以本工具的输出代替。
