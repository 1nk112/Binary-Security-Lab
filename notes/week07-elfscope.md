# 第 7 周：ELF 自动化分析工具 ELFScope

> **本周研究问题**：如何把前 6 周手工使用的 `readelf`/`nm`/`checksec` 经验，变成一套可复用、可测试、能输出机器可读结果的 ELF 分析工具？
>
> **验证状态（2026-12-29 更新）**：ELFScope 是纯 Python 标准库工具，Windows 与 Linux 上均实际运行过。Linux（WSL2 Ubuntu 24.04.5）上 `verify_linux.sh` 的 `02`–`07` 步骤已完成：`02-elfscope-tests.log` 记录 **35 个 unittest OK**（1.171s）；`03`–`07` 记录真实编译目标的 `info`/`security`/`compare`/`inventory` 输出，保护矩阵与设计一致。Windows 上的 35 个 unittest 与真实样本 CLI（含 ELF32 大端 SPARC）记录在 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt)，**Windows 单元测试结果以该文件为准**。本笔记的矩阵与差异以 [`reports/evidence/linux/`](../reports/evidence/linux/) 为准。

## 1. 为什么要自己写一个 ELF 工具

现成工具（`readelf`、`checksec`、`file`、`nm`）已经能回答大部分问题。自己写 ELFScope 的价值在于：

1. **真正理解 ELF 解析**：自己处理 `e_ident`、端序、32/64 位、程序头/节头、符号表和动态段，比“会运行 readelf”更深入。
2. **结果可复现、可比较**：把 vulnerable/fixed 的保护机制并排对比，并输出适合写报告的 Markdown 和适合测试的 JSON。
3. **覆盖本项目需要的场景**：`inventory` 按 magic 递归找目录里的 ELF；`compare` 针对“漏洞 vs 修复”设计；字段都带判定依据（evidence），方便在报告中引用。
4. **工程能力训练**：CLI 契约、错误处理、单元测试、合成夹具、输出格式稳定性——这是安全工具开发的重要部分。

> 这不是替代 `readelf`/`checksec` 的意思。实际分析时应把 ELFScope 的结果与 `readelf -l/-S/-s/-d`、`readelf -n` 以及（可选）`checksec` 互相印证；两者不一致时，以 ELF 原始字段和反汇编为准。

## 2. 仓库中的位置与模块

```text
tools/
├── run_elfscope.py           # 便捷入口：python3 tools/run_elfscope.py ...
├── README.md                 # 用法、字段、判定规则与局限（最终以它为准）
└── elfscope/
    ├── __init__.py           # 版本号等
    ├── __main__.py           # 支持 python3 -m elfscope
    ├── elf.py                # 底层 ELF 解析器：头、表、符号、动态段、错误类型
    ├── analysis.py           # 语义层：describe / security / inventory / 对比差异
    ├── render.py             # 输出层：text / markdown / json
    └── cli.py                # argparse 子命令与退出码
tests/
├── elf_fixtures.py           # 运行时构造合成 ELF 的夹具（build_elf 等）
└── test_elfscope.py          # unittest：TestELFParser / TestErrors / TestCLI
```

两种等价入口（Windows 上用 `py -3`，Linux 上用 `python3`）：

```bash
python3 tools/run_elfscope.py --help
PYTHONPATH=tools python3 -m elfscope --help
```

模块职责的划分也是本周值得学习的设计：**解析层 `elf.py` 只关心“字节 → 结构”，分析层 `analysis.py` 把结构转成稳定字典和保护判定，渲染层 `render.py` 只负责格式，CLI 层只做参数解析与错误映射。** 这样 JSON 输出可以稳定地供测试/脚本使用， Markdown 排版变化也不会影响分析逻辑。

## 3. CLI 契约与用法

契约见 `docs/architecture.md` 第 6 节；具体实现以 `tools/README.md` 与源码为准：

```bash
python3 tools/run_elfscope.py info FILE [--format text|markdown|json]
python3 tools/run_elfscope.py security FILE [FILE ...] [--format text|markdown|json]
python3 tools/run_elfscope.py compare FILE_A FILE_B [--format text|markdown|json]
python3 tools/run_elfscope.py inventory PATH [--format text|markdown|json]
```

`inventory` 的 `PATH` 既可以是目录，也可以是单个 ELF 文件。

退出码（`tools/README.md` 与 `cli.py` 的约定）：

- `0`：成功；`inventory` 扫描**目录**时，即使某些 ELF 损坏、被记入 `errors`，命令仍返回 0；
- `1`：文件不存在/不可读、非 ELF、截断或畸形字段，或**单个文件**的 `inventory` 无法解析（错误信息以 `elfscope: error: ...` 形式写到 stderr，不把 traceback 当作唯一输出）；
- `2`：命令行用法错误（由 `argparse` 返回）。

示例（前两条需要先 `make all`；以下命令已于 2026-12-29 在 Linux 上实际运行，结果见 `03`–`07` 日志）：

```bash
# 单个目标的完整信息
python3 tools/run_elfscope.py info build/stack_overflow/vulnerable --format text

# 五个目标的保护矩阵（Markdown）
python3 tools/run_elfscope.py security \
  build/stack_overflow/vulnerable build/stack_overflow/fixed \
  build/format_string/vulnerable build/format_string/fixed \
  build/memory_layout/layout_demo --format markdown

# 漏洞版 vs 修复版
python3 tools/run_elfscope.py compare \
  build/stack_overflow/vulnerable build/stack_overflow/fixed --format markdown

# 递归识别 build/ 下的 ELF
python3 tools/run_elfscope.py inventory build --format markdown
```

Windows 上可运行的部分：单元测试与 CLI（对任何 ELF 文件）。可用 Python 3 执行上面的命令；例如对一个现成的 ELF 文件运行 `py -3 tools/run_elfscope.py security <file>`。**单元测试的实际结果以 Windows 证据文件为准。**

## 4. 解析了什么

`elf.py` 负责从字节解析，契约要求（并在实现中覆盖）以下内容：

| 类别 | 内容 |
|---|---|
| 文件识别 | magic `7f 45 4c 46`；ELF32/ELF64；小端/大端 |
| ELF Header | `e_type`、`e_machine`、`e_entry`、`e_phoff/e_shoff`、数量/表项大小、`e_flags`、OSABI 等 |
| Program Header | 类型、权限、偏移、虚拟地址、文件/内存大小、对齐；解释器（`PT_INTERP`）、`PT_GNU_STACK`、`PT_GNU_RELRO`、`PT_DYNAMIC` 等 |
| Section Header | 节名（经 `.shstrtab`）、类型、标志、地址、偏移、大小、link/info、对齐、表项大小；即使节头缺失/异常也要给出清晰错误 |
| 符号表 | `.symtab` 与 `.dynsym`（名称、值、大小、类型、绑定、来源） |
| 动态段 | `DT_NEEDED`、`DT_SONAME`、`DT_RPATH`、`DT_RUNPATH`、`DT_FLAGS/DT_FLAGS_1`、`BIND_NOW`、`TEXTREL`、PIE 标志等 |
| 其他元信息 | 文件大小、SHA-256、Build ID（`.note.gnu.build-id`）、`.comment`（编译器版本）、是否 stripped |

两种读取路径：

- **区段解析**：通过 Section Header 与 `.dynamic`/`.dynsym` 等节读取（适合常规编译产物）；
- **程序头/动态段解析**：通过 `PT_DYNAMIC` 读取动态信息，避免依赖节头（更接近加载器视角；`PT_INTERP`、`PT_GNU_STACK`、`PT_GNU_RELRO` 本来就在程序头里）。

ELF32 与 ELF64 的结构体字段宽度和顺序不同，大端/小端的多字节字段解释也不同。ELFScope 在解析前按 `EI_CLASS`/`EI_DATA` 选择字段格式；这也是为什么测试里要包含 **32 位小端** 与 **32 位大端** 的合成夹具。

## 5. 保护机制判定规则

`analysis.py` 的 `_security()` 把每个检查写成 `status` + `evidence`；这样在 `security` 的输出里能直接看到“为什么这么判”。当前实现规则如下（若 `tools/README.md` 与代码后续调整，以实际为准）：

| 检查 | 判定规则（当前实现） | evidence 示例 |
|---|---|---|
| **PIE** | `ET_EXEC` → disabled；`ET_DYN` 且有 `PT_INTERP`（或 `DF_1_PIE`）→ enabled；`ET_DYN` 既无 `PT_INTERP` 也无 `DF_1_PIE` → n/a（共享库）；`ET_REL`/其他 → n/a | `e_type is ET_EXEC`；`ET_DYN + PT_INTERP` |
| **NX** | 有 `PT_GNU_STACK` 且无 `PF_X` → enabled；有 `PF_X` → disabled；没有该段 → unknown；没有程序头 → n/a | `PT_GNU_STACK lacks PF_X` |
| **Stack Canary** | 符号表中出现 `__stack_chk_fail`、`__stack_chk_guard`、`__stack_chk_fail_local` 之一 → enabled；否则 disabled（**启发式**） | `symbols: __stack_chk_fail` |
| **RELRO** | 有 `PT_GNU_RELRO` 且 `BIND_NOW` → full；有 `PT_GNU_RELRO` 无 `BIND_NOW` → partial；无 `PT_GNU_RELRO` → none | `PT_GNU_RELRO + BIND_NOW`；`PT_GNU_RELRO without BIND_NOW` |
| **FORTIFY** | 符号表中存在任何 `__*_chk`（如 `__printf_chk`、`__fgets_chk`）→ enabled；否则 disabled（**启发式**） | `fortified symbols: __printf_chk, ...` |
| **RPATH / RUNPATH** | 动态段中存在 `DT_RPATH` / `DT_RUNPATH` → present，否则 none | `DT_RPATH='...'` |
| **TEXTREL** | `DT_TEXTREL` 或 `DF_TEXTREL` → enabled；否则 disabled | `DT_TEXTREL or DF_TEXTREL set` |
| **Stripped** | 存在 `SHT_SYMTAB` 节 → no；不存在 → yes；无节头 → yes（并说明无法确认） | `SHT_SYMTAB section present` |
| 其他 | `executable_stack`、`bind_now`、`writable_executable_segments`（是否有同时 W+X 的 `PT_LOAD`）也会作为附加检查输出 | `PT_GNU_STACK has PF_X` 等 |

### 为什么这些规则足以支撑本项目

对于本仓库用 GCC 编译出的目标，这些符号/段与编译选项的对应关系比较稳定：

- `-fstack-protector-strong` 通常引入 `__stack_chk_fail`；
- `-D_FORTIFY_SOURCE=2` 配合 `-O2` 通常生成 `__printf_chk`、`__fgets_chk` 等；
- `-fPIE -pie` 产生带 `PT_INTERP` 的 `ET_DYN`；
- `-Wl,-z,relro,-z,now` 产生 `PT_GNU_RELRO` + `BIND_NOW`；
- `-Wl,-z,execstack` / `noexecstack` 改变 `PT_GNU_STACK` 的 `PF_X`。

但它们是**启发式**：没有反汇编确认某个函数是否真的使用了 Canary/Checked 版本，也没有判断 RPATH 是否真的可被利用。报告里应把 ELFScope 结果与 `readelf`、反汇编、实际运行相互印证。

### 实测保护矩阵（2026-12-29）

`04-elfscope-security.log` 对 5 个目标的实测结果（与 `Makefile` 设计一致）：

| 目标 | PIE | NX | Canary | RELRO | FORTIFY |
|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled |

> 该日志还记录了每个判定的 evidence，例如 PIE 的 `e_type is ET_EXEC` / `ET_DYN + PT_INTERP + DF_1_PIE`、NX 的 `PT_GNU_STACK has PF_X` / `lacks PF_X`、Canary 的 `symbols: __stack_chk_fail`、RELRO 的 `PT_GNU_RELRO + BIND_NOW` / `no PT_GNU_RELRO segment`、FORTIFY 的 `fortified symbols: __printf_chk` / `no __*_chk symbols found (heuristic)`。`07` 日志的 `inventory build` 同样识别出这 5 个 ELF（0 个跳过、0 个解析错误）。FORTIFY 仍是启发式，不能替代反汇编确认。

## 6. 四种输出与 JSON 结构

按当前 `render.py` 的实现：

- **`info`** 的 JSON 顶层为：
  ```json
  {
    "file": {"path": "...", "size": 123, "sha256": "..."},
    "elf": {"class": "...", "bits": 64, "endianness": "...", "type": "...", "machine": "...", "entry": "0x...", "interpreter": "...", "build_id": "...", "comment": "...", ...},
    "program_headers": [...],
    "sections": [...],
    "dynamic": {"present": true, "needed": [...], "rpath": null, "runpath": null, "bind_now": true, "textrel": false, ...},
    "symbols": {"symtab_count": 0, "dynsym_count": 0, "selected": [...]},
    "security": {"pie": {"status": "...", "evidence": "..."}, ...}
  }
  ```
- **`security`** 的 JSON：`{"files": [...每个文件完整描述...], "matrix": [...]}`；文本/Markdown 输出“保护矩阵 + 每个文件的 evidence”。
- **`compare`** 的 JSON：`{"left": ..., "right": ..., "differences": [...]}`；差异项如 `{"field": "type", "a": "ET_EXEC", "b": "ET_DYN"}` 或 `{"field": "security.pie", "label": "PIE", "a": "disabled", "b": "enabled"}`。文本/Markdown 输出元数据表、保护表、依赖和关键差异。
- **`inventory`** 的 JSON：`{"root": "...", "elf_count": n, "skipped_non_elf": n, "elf_files": [...], "errors": [...]}`；每个 ELF 的摘要含路径（相对 `root`）、大小、SHA-256、class、machine、type、entry、interpreter、security。非 ELF 文件被计数跳过；以 ELF magic 开头但解析失败的损坏文件进入 `errors`，不会让整个扫描崩溃。
- 所有地址/大小字段在 JSON 中以十六进制字符串表示（如 `"0x1000"`），计数/编号为十进制整数；`type`/`machine`/`flags` 等同时提供可读名与原始值（`type_value` 等）。

> 字段与 JSON schema 的完整定义见 `tools/README.md`；这里只列结构要点。写报告引用 JSON 时，建议固定使用一个版本的输出，并在 README 中说明。

`compare` 的 Linux 实测结果（`05`/`06` 日志）：

- 栈溢出目标 `05-elfscope-compare-stack.log`：`Type` `ET_EXEC` → `ET_DYN`；`Entry` `0x401130` → `0x11d0`；`Build ID` 不同（`22ee488a…` → `788596c3…`）；`PIE` disabled → enabled、`NX` disabled → enabled、`Canary` disabled → enabled、`RELRO` none → full、`FORTIFY` disabled → enabled、`BIND_NOW` no → yes、`Executable stack` yes → no。两者都有 `/lib64/ld-linux-x86-64.so.2` 解释器，依赖库同为 `libc.so.6`；`vulnerable` 是非 PIE 但仍是动态链接的 ET_EXEC，所以解释器并非“从无到有”。
- 格式化字符串目标 `06-elfscope-compare-format.log`：保护项中**只有 FORTIFY: disabled → enabled** 不同；其余 PIE/NX/Canary/RELRO 均为 enabled/full，`BIND_NOW` 均为 yes，依赖库同为 `libc.so.6`；元数据差异为 `Entry` 与 `Build ID`。这正好对应第 6 周的论点：**保护机制不是这个漏洞的根因修复**。
- 若在其它构建上 compare 出现不同结果（例如 `format_string/vulnerable` 的 RELRO 不是 full），应先检查实际编译选项和工具解析，而非照抄本笔记。

## 7. 库存与错误处理

`inventory` 的设计目标：

- 递归遍历目录，**按 magic** 判断是否是 ELF，不依赖文件扩展名；
- 非 ELF 文件计入 `skipped_non_elf` 并静默跳过；
- 对以 ELF magic 开头、但内容损坏/截断的文件，记录到 `errors` 并继续处理其它文件（不崩溃）；只有显式指定单个文件且无法解析时，CLI 才以错误退出；
- 输出 Markdown/文本表格时展示每个文件的保护摘要。

错误处理（通用）：

- 文件不存在 → 清晰的 `elfscope: error: ...`，退出码 1；
- 非 ELF（没有 magic）→ 同样报错退出，不输出 traceback；
- 截断/恶意字段（例如表数量异常、偏移越界）→ 解析层捕获并转为 `ELFError`，CLI 统一映射为退出码 1；
- 用法错误（缺参数、非法 `--format`）→ argparse 退出码 2。

这些都是测试重点，也是“工具”和“一次性脚本”的区别。

## 8. 测试：合成 ELF、Windows 与 Linux 验证

测试位于 `tests/test_elfscope.py`（三组：`TestELFParser`、`TestErrors`、`TestCLI`），使用标准库 `unittest`，不依赖 pytest；夹具由 `tests/elf_fixtures.py` 的 `build_elf(...)` 在测试运行时用 Python **现场构造**（不依赖网络、WSL 或 Linux GCC）。覆盖（见 `tools/README.md` 与 `docs/architecture.md` 第 6 节）：

- 64 位小端 `ET_EXEC`、无明显保护的目标；
- 64 位小端 `ET_DYN` PIE、典型保护（`PT_INTERP`、`PT_GNU_STACK`、`PT_GNU_RELRO`、`DT_NEEDED`、`__stack_chk_fail`、`__printf_chk` 等）；
- 32 位小端与 32 位大端（验证字段宽度与字节序）；
- shared object / stripped、符号表、Build ID、`.comment`、`DT_NEEDED`、RPATH/RUNPATH、TEXTREL；
- 缺少 `PT_GNU_STACK` 时 NX 报 unknown、PIE 标记/解释器变体等规则；
- 非 ELF、截断输入、畸形表计数等错误路径；`inventory` 对目录中损坏 ELF 的容错；
- 四个子命令的 text/markdown/json 输出、退出码与启动脚本入口。

在 Windows 上运行：

```powershell
py -3 -m unittest discover -s tests -v
```

Linux 上（仓库根目录）：

```bash
python3 -m unittest discover -s tests -v   # 或 make test（Makefile 用 PYTHONPATH=tools）
```

`tests/test_elfscope.py` 会把 `tools/`、`tests/` 加入 `sys.path`，所以直接运行 `unittest discover` 即可。`make test` 是 Linux 侧的便捷方式（`Makefile` 依赖 `make`/`gcc`，并额外设置 `PYTHONPATH=tools`）；**Windows 上未安装 GNU make 时不可用，应使用 `py -3 -m unittest discover -s tests -v`**。

> **Windows 单元测试结果以 [`reports/evidence/windows-tool-verification.txt`](../reports/evidence/windows-tool-verification.txt) 为准**；Linux 结果以 [`reports/evidence/linux/02-elfscope-tests.log`](../reports/evidence/linux/02-elfscope-tests.log) 为准。Linux 上 `verify_linux.sh` 步骤 02–07 已执行：35 个测试 `Ran 35 tests in 1.171s ... OK`，并用真实编译目标生成了 `info`/`security`/`compare`/`inventory` 输出。本笔记记录方法与观察要点，不代替证据文件下结论。

## 9. 已知局限（写报告时要说明）

1. **Canary/FORTIFY 基于符号存在性**，没有反汇编确认实际使用；被 strip 的静态二进制、被优化掉的调用、内联或特殊命名都可能导致误判。
2. **不解析 DWARF 调试信息**（不显示源码行号/变量位置）；不反汇编、不反编译，因此不能替代 GDB/objdump 的语义分析。
3. **RELRO/PIE/NX 的判定基于段/动态段**，不模拟加载器；对非标准 ELF（如静态 PIE、缺少节头、缺少 `PT_GNU_STACK` 的少见链接器产物）只能给出 unknown/n/a 或启发式判断。
4. **RPATH/RUNPATH 只报告存在性**，不判断其是否真的可被利用（还取决于权限、目录可写性等）。
5. **不检测所有缓解措施**：如 CFI、CET/Shadow Stack、`-fstack-clash-protection` 的实际效果、内核级保护等，不在当前检查范围。
6. **不解析重定位、PLT/GOT、DWARF、压缩节，也不解析版本化符号/GNU hash**：这些交给 `readelf -r`、`objdump -d`、GDB、pwntools；若缺少节头且没有可映射的 `DT_STRTAB`，动态符号可能不可用。它也不做漏洞存在性/可利用性判断——是“静态描述工具”，不是漏洞扫描器。
7. **Build ID 只识别 GNU build-id**（`SHT_NOTE`/`PT_NOTE` 中 name=`GNU`、type=3），其它 note 可能跳过；`stripped` 只指 `.symtab` 是否存在，不等于“没有调试信息”。
8. **32/64 位、大小端的解析**有合成测试覆盖，但真实世界中缺少节头/动态段损坏等极端样本仍可能触发未覆盖路径；遇到问题应报告并补充测试，而不是把 traceback 当结果。ELF 结构异常时的容错有限（如 shstrtab 越界、符号表 size 不是 entsize 整数倍会报错），且有表项数量/符号数量上限；恶意构造的超大但自洽文件可能消耗较多时间和内存（目前整文件读入内存）。
9. **性能/规模**：`inventory` 会递归读取并逐个解析文件；对超大目录/大文件没有专门优化；本项目规模足够。
10. **JSON 稳定性**：字段是为了本项目和测试而设计的；对外部消费者而言，应在版本变化时检查 schema（以 `tools/README.md` 为准）。

## 10. 动手与验证清单（Linux 已实测）

```powershell
# Windows（PowerShell）：只跑纯 Python 工具测试，不需要 make/gcc
py -3 -m unittest discover -s tests -v
```

```bash
# Linux（仓库根目录）
python3 -m unittest discover -s tests -v   # 或 make test（Makefile 依赖 make/gcc，并设置 PYTHONPATH=tools）
bash scripts/verify_linux.sh               # 其中步骤 02–07 覆盖 ELFScope
```

2026-12-29 的实际结果：

- `02-elfscope-tests.log`：`Ran 35 tests in 1.171s`，`OK`；
- `03-elfscope-info-stack-vuln.log`：包含文件摘要（16,192 bytes、SHA-256、ELF64、ET_EXEC、GCC 13.3.0）、program headers、section headers、dynamic、selected symbols 与 security；
- `04-elfscope-security.log`：矩阵与第 5 节实测表一致；
- `05-elfscope-compare-stack.log` / `06-elfscope-compare-format.log`：关键差异分别如第 6 节所述（栈目标 PIE/NX/Canary/RELRO/FORTIFY 均变化；格式目标只有 FORTIFY 变化）；
- `07-elfscope-inventory.log`：`ELF files found: 5`、`Non-ELF files skipped: 0`、`Parse errors: 0`。

真实矩阵与命令输出已写入 [`reports/mitigation-analysis.md`](../reports/mitigation-analysis.md) 与 `research-log.md`。

## 11. 自测题

<details>
<summary>1. 为什么 PIE 检测不能只看“是不是 ET_DYN”？</summary>

共享库也是 `ET_DYN`，但它不是可执行程序。当前实现进一步检查是否有 `PT_INTERP` 或 `DF_1_PIE`：带解释器的 `ET_DYN` 才是 PIE 可执行文件；无解释器且非 PIE 标记的 `ET_DYN` 被判为 n/a（共享对象）。这比“ET_DYN 就是 PIE”更准确。
</details>

<details>
<summary>2. 为什么 NX 检测看 `PT_GNU_STACK`，而不是 `.text` 的权限？</summary>

`PT_GNU_STACK` 描述的是栈的权限；`PF_X` 置位表示栈可执行（通常由 `-z execstack` 产生），未置位表示 NX。`.text` 的权限是代码段是否可执行，和栈是否可执行是两件事。一个程序可以有不可执行栈但仍允许 NX 绕过（ROP）。
</details>

<details>
<summary>3. Full RELRO 与 Partial RELRO 的区别是什么？</summary>

Partial：存在 `PT_GNU_RELRO`，加载后把 RELRO 区域设为只读，但延迟绑定（lazy binding）仍可能让 `.got.plt` 保持可写。Full：同时启用 `BIND_NOW`（`-Wl,-z,now`），启动时完成全部重定位，再统一设为只读。工具通过 `PT_GNU_RELRO` + `BIND_NOW` 判定 full；缺少 `GNU_RELRO` 时为 none。
</details>

<details>
<summary>4. 为什么 Canary/FORTIFY 的判定要注明“启发式”？</summary>

它们基于符号是否存在，而不是检查每个函数是否真的插入 Canary/调用了带检查的函数。优化可能内联/消除调用；strip 可能移除 `.symtab`（但动态导入符号可能仍在）；静态链接或特殊编译方式也可能导致误判。报告里应结合 `readelf`、反汇编和编译选项验证。
</details>

<details>
<summary>5. 为什么测试要用“运行时合成 ELF 夹具”，而不直接编译几个 Linux 程序？</summary>

测试需要在 Windows 上独立运行，并且要覆盖 32 位大端、畸形表计数等在常规 x86-64 Linux 编译中不容易构造的情况。用 Python 按规范直接拼字节能精确控制字段、测试解析边界，也避免依赖某个 GCC 的输出。真实编译产物则通过 Linux 上的 `verify_linux.sh` 另行验证。
</details>

<details>
<summary>6. 如果 ELFScope 显示 `format_string/vulnerable` 的保护全绿（除 FORTIFY），能说它安全吗？</summary>

不能。保护机制（PIE/Canary/NX/RELRO）只覆盖特定攻击面；本实验的漏洞是把用户输入当 format string，属于逻辑/API 使用缺陷。FORTIFY 被刻意关闭以满足 `%n` 演示；即使开启，`%p` 等信息泄露或其它格式串错误也可能存在。保护矩阵是“缓解措施的清单”，不是“无漏洞证明”。
</details>

<details>
<summary>7. `inventory` 遇到一个以 ELF magic 开头但截断的文件会怎样？</summary>

它会尝试解析，捕获 `ELFError`/`OSError`，把路径和错误信息记入 `errors` 列表，然后继续扫描其它文件；非 ELF 文件只计入 `skipped_non_elf`。只有把损坏文件作为单个 `info`/`security` 输入时才直接报错退出（退出码 1）。
</details>

## 12. 本周产出与状态

| 产出 | 位置 | 状态 |
|---|---|---|
| ELFScope 包 | `tools/elfscope/` | 已实现（解析/分析/渲染/CLI） |
| 便捷入口 | `tools/run_elfscope.py` | 已实现 |
| 工具说明 | `tools/README.md` | 已就绪（字段、规则、局限已核对） |
| 单元测试 | `tests/test_elfscope.py`、`tests/elf_fixtures.py` | Linux 35 个 unittest OK（`02`）；Windows 35 个 unittest 与真实样本 CLI（含 ELF32 大端 SPARC）见 Windows 证据文件，以该文件为准 |
| Windows 测试证据 | `reports/evidence/windows-tool-verification.txt` | 已落盘；包含 35 个 unittest 与真实样本 `inventory`/`security` CLI 输出；以该文件为准 |
| Linux 真实目标输出 | `reports/evidence/linux/03-*.log` … `07-*.log` | 已生成（2026-12-29）；含实测矩阵、compare 与 inventory（5 个 ELF、0 错误） |

## 13. 下一步

1. 查看 `reports/evidence/windows-tool-verification.txt`：核对 35 个 unittest 与真实样本 `inventory`/`security`（含 ELF32 大端 SPARC）的命令、退出码和输出；Linux 侧则看 `02`–`07` 日志。
2. Linux 上的保护矩阵已与设计核对一致；若重新构建后不一致，先检查编译选项与工具解析，并把差异写进研究日志。
3. 进入第 8 周：[`week08-mitigations.md`](week08-mitigations.md)，把 ELFScope 的输出与“这些保护为什么挡不住/能挡住什么”联系起来。
