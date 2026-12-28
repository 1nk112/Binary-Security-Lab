# ELF Binary Vulnerability Analysis & Verification Lab

一个面向本科阶段、可本地复现的 **ELF 二进制漏洞分析与验证实验室**。项目按 8 周学习路线组织，覆盖五个模块：ELF 分析、漏洞研究、逆向分析、漏洞验证与安全工具开发。

- **栈溢出实验**：无界 `read(..., 256)` 写入 `char name[64]` → 覆盖 saved RIP → ret2win 到程序中已有的 `win()` → 启动本地 `/bin/sh`。
- **格式化字符串实验**：`show_banner(input, &g_authorized)` → `vprintf` 可控格式串 → `%1$p` 泄露 PIE 基址 → `%4919c%1$hn` 把 `g_authorized` 写成 `0x1337` → 触发授权分支。
- **修复与负向验证**：有界输入 / 字面量格式串 + 加固编译选项；`check_fixed.py` 重放相同恶意输入，确认修复版不被利用。
- **ELFScope**：纯 Python 标准库的只读 ELF 分析器，支持 ELF32/ELF64、大小端、保护矩阵、符号/动态段与多格式报告。
- **GDB 证据**：批处理脚本 + sentinel，自动验证栈帧偏移、saved-RIP 覆盖和 SysV `va_list` 参数布局。
- **一键验证**：Linux 上 `bash scripts/verify_linux.sh` 按步骤构建、测试、利用、负向验证、采集 GDB 证据并汇总 `RESULT: PASS/FAIL`。

> **仅用于本地教学与已授权环境。** 目标程序是故意保留漏洞的教学样本；flag 为本地占位符，不是真实秘密。利用脚本不会连接任何远程主机。请勿将这些代码或 payload 用于未授权的真实系统。

---

## 当前验证状态（2026-12-28）

> 这一节是项目最重要的事实说明。**Linux 动态验证尚未执行**，原因是本机 WSL2 Ubuntu 24.04 的 VM 卡死（`wsl --shutdown` / `wsl -l -v` 超时），且当前会话没有管理员权限。项目没有用“预期输出”冒充 Linux 实测结果。

| 范围 | 状态 | 证据 |
|---|---|---|
| ELFScope 单元测试（Windows 11 + Python 3.14.6） | **35 个测试全部通过**，退出码 0 | [`reports/evidence/windows-tool-verification.txt`](reports/evidence/windows-tool-verification.txt) |
| ELFScope 真实样本扫描（Windows） | **已实际运行**：`inventory`/`security`/`info` 对本地 ELF 样本成功；含 ELF32 大端 SPARC 与 ELF64 S390/RISC-V 样本 | 同上 |
| 5 个 C 源文件的 TDM-GCC 语法检查（Windows） | **已实际运行**：`-fsyntax-only`，全部 exit 0；仅语法/警告检查，不是 Linux 构建 | [`reports/evidence/windows-c-syntax-check.txt`](reports/evidence/windows-c-syntax-check.txt) |
| Windows PE GDB 烟雾测试 | **已实际运行**（补充性）：两个栈脚本输出 OK sentinel；格式脚本在 MinGW `va_list` 断言处按预期失败、无 sentinel；`quit 1` 退出码为 1 | [`reports/evidence/windows-gdb-pe-dryrun.txt`](reports/evidence/windows-gdb-pe-dryrun.txt) |
| Linux 目标构建与保护矩阵 | **待执行**（`make clean all` 后实测） | 待生成 `reports/evidence/linux/` |
| 栈溢出 exploit / 修复版检查 | **待 Linux 执行** | 待生成 `reports/evidence/linux/09-*.log`、`10-*.log` |
| 格式化字符串 exploit / 修复版检查 | **待 Linux 执行** | 待生成 `reports/evidence/linux/11-*.log`、`12-*.log` |
| Linux GDB sentinel（3 个脚本） | **待 Linux 执行** | 待生成 `reports/evidence/linux/13`–`15-*.log` |
| GitHub Actions CI | 已编写，**未在 GitHub 上实际运行** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |

**Windows 上未执行** `exploit.py` / `check_fixed.py` 的完整路径（没有 Linux 目标），只检查过 `--help` 与依赖缺失等失败路径。**Windows PE GDB 烟雾测试不是 Linux 验证**：PE 使用 MinGW ABI/地址布局，Linux 使用 SysV x86-64 ABI，`win()` 地址、栈偏移、`va_list` 布局都不同。

### 你需要手动做的最短路径

1. 恢复 WSL/Ubuntu（详见 [`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md) 第 1 节；如果无法恢复，可使用任意 Ubuntu 24.04 机器或 GitHub Actions）。
2. 在仓库根目录执行 `bash scripts/setup_linux.sh`（或手动安装 gcc、gdb、make、python3、pwntools）。
3. 执行 `bash scripts/verify_linux.sh`。
4. 把 `reports/evidence/linux/summary.txt`（以及失败步骤日志）回传/提交；按 `MANUAL_VERIFICATION.md` 第 5.3 节更新报告和笔记中的“待 Linux 实测”标记。
5. （可选）推送到 GitHub，让 `.github/workflows/ci.yml` 的 `linux-lab` job 在真实 Ubuntu runner 上再次验证；将证据作为 artifact 上传。

完整步骤、预期观察、常见问题和验收清单见 [`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md)。

---

## 快速开始

### Windows（当前可运行的部分）

前提：Python 3.10+（本机为 3.14.6）；ELFScope 只用标准库。

```powershell
cd D:\develop\dsh\PROGRAM\Binary-Security-Lab
py -3 -m unittest discover -s tests -v
py -3 tools\run_elfscope.py --help
```

ELFScope 需要真实 ELF 输入（不能分析 PE/COFF）。例如对已有的 ELF 文件：

```powershell
py -3 tools\run_elfscope.py info path\to\binary
py -3 tools\run_elfscope.py security path\to\binary --format markdown
py -3 tools\run_elfscope.py inventory path\to\elf\directory --format json
```

实际 Windows 证据中的测试与样本命令见 [`reports/evidence/windows-tool-verification.txt`](reports/evidence/windows-tool-verification.txt)。Windows 上不能构建/运行本项目的 Linux C 目标；`experiments/*.py` 需要 Linux 目标。

### Linux x86-64（目标环境；待执行）

前提：Ubuntu 24.04（含 WSL2）、GCC、GNU make、GDB、readelf、Python 3、pwntools。构建目标使用了 GNU ld 的 `-z execstack`/`-z norelro` 等选项，必须在 Linux 上构建。

```bash
# 1) 安装 Python 依赖（推荐隔离到 .venv）
bash scripts/setup_linux.sh

# 2) 构建、测试、利用、修复检查、GDB 证据
make clean all
make test

# 3) 一键验证（自动使用 .venv，若存在）
bash scripts/verify_linux.sh

# 4) 查看结果
cat reports/evidence/linux/summary.txt
```

单独运行实验（示例）：

```bash
.venv/bin/python experiments/stack_overflow/exploit.py
.venv/bin/python experiments/stack_overflow/check_fixed.py
.venv/bin/python experiments/format_string/exploit.py
.venv/bin/python experiments/format_string/check_fixed.py

gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb \
    --args build/stack_overflow/vulnerable
gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb \
    --args build/stack_overflow/vulnerable
gdb -q -batch -x experiments/format_string/gdb/inspect_vprintf.gdb \
    --args build/format_string/vulnerable
```

> 一键验证的步骤与预期标记、`RESULT: PASS` 判定见 [`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md) 第 3 节。当前 **尚未运行**，不要把这些命令的预期输出当作结果。

---

## 8 周路线与当前交付

| 周次 | 主题 | 交付物 | 动态验证状态 |
|---|---|---|---|
| Day 01 / W1 | 环境、目录、ELF 基础 | 环境脚本、ELFScope 解析器/测试、W1 笔记 | ELFScope 已在 Windows 测试；Linux 环境脚本待运行 |
| W2 | C 与内存布局 | `layout_demo`、W2 笔记 | 待 Linux |
| W3 | 栈溢出研究 | 漏洞/修复 C、W3 笔记 | 待 Linux（Windows PE 栈帧烟雾通过） |
| W4 | GDB 与反汇编 | 三个 GDB 脚本、W4 笔记 | 栈脚本在 PE 烟雾通过；格式脚本按预期在 MinGW `va_list` 处失败；Linux 待验证 |
| W5 | pwntools 与漏洞验证 | 栈 exploit、`check_fixed`、W5 笔记 | 待 Linux |
| W6 | 格式化字符串 | 源码、exploit、`check_fixed`、GDB、W6 笔记 | 待 Linux |
| W7 | ELF 自动化工具 | `elfscope` CLI、测试、真实样本扫描、W7 笔记 | 已在 Windows 测试；Linux 待复核 |
| W8 | 缓解措施与总结 | 保护矩阵、报告、W8 笔记、验收清单 | 设计已写；Linux 实测待回填 |

8 周课程内容在本交付周期内按路线完成；这不表示已经实际经历了 8 周的 Linux 实验。

---

## 目录结构

```text
Binary-Security-Lab/
├── README.md                      # 本文件：入口、状态与快速开始
├── MANUAL_VERIFICATION.md         # WSL 恢复后的手动验证、预期观察、验收清单
├── Makefile                       # 构建 5 个 Linux 目标；test / verify / clean
├── requirements.txt               # pwntools 版本范围
├── LICENSE                        # MIT
├── docs/
│   ├── architecture.md            # 设计契约：目录、构建矩阵、实验设计、ELFScope CLI
│   └── diagrams/                  # 可选的图示/占位说明
├── src/
│   ├── stack_overflow/{vulnerable.c,fixed.c}
│   ├── format_string/{vulnerable.c,fixed.c}
│   └── memory_layout/layout_demo.c
├── experiments/
│   ├── stack_overflow/            # exploit.py, check_fixed.py, README, flag.txt, gdb/
│   ├── format_string/             # exploit.py, check_fixed.py, README, flag.txt, gdb/
│   └── memory_layout/             # README
├── tools/
│   ├── elfscope/                  # ELF 解析、保护分析、渲染、CLI
│   ├── run_elfscope.py            # 启动器
│   └── README.md                  # 用法、规则、JSON 字段、局限
├── tests/
│   ├── elf_fixtures.py            # 合成 ELF 夹具（32/64、大/小端）
│   └── test_elfscope.py           # 35 个 unittest
├── scripts/
│   ├── env_check.sh
│   ├── setup_linux.sh
│   └── verify_linux.sh
├── reports/
│   ├── research-report.md         # 综合研究报告
│   ├── stack-overflow-analysis.md
│   ├── format-string-analysis.md
│   ├── mitigation-analysis.md
│   └── evidence/
│       ├── windows-tool-verification.txt
│       ├── windows-c-syntax-check.txt
│       ├── windows-gdb-pe-dryrun.txt
│       └── linux/                 # 待 verify_linux.sh 生成
├── notes/                         # 8 周笔记、Day 01、研究日志、阅读清单
├── screenshots/README.md          # 证据/截图规范；以 reports/evidence 为准
└── .github/workflows/ci.yml       # Windows unittest + Linux verify CI
```

> 证据/截图必须以真实终端日志为准；不要伪造截图或结果。`reports/evidence/linux/` 在运行验证前不存在。

---

## 报告与笔记

- 综合研究报告：[`reports/research-report.md`](reports/research-report.md)
- 栈溢出与 ret2win 分析：[`reports/stack-overflow-analysis.md`](reports/stack-overflow-analysis.md)
- 格式化字符串分析：[`reports/format-string-analysis.md`](reports/format-string-analysis.md)
- 缓解措施与修复验证分析：[`reports/mitigation-analysis.md`](reports/mitigation-analysis.md)
- 8 周学习笔记与阅读清单：[`notes/README.md`](notes/README.md)、[`notes/reading-list.md`](notes/reading-list.md)、[`notes/research-log.md`](notes/research-log.md)
- 实验说明：
  - [`experiments/stack_overflow/README.md`](experiments/stack_overflow/README.md)
  - [`experiments/format_string/README.md`](experiments/format_string/README.md)
  - [`experiments/memory_layout/README.md`](experiments/memory_layout/README.md)
- 工具说明：[`tools/README.md`](tools/README.md)
- 设计契约：[`docs/architecture.md`](docs/architecture.md)
- 手动验证：[`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md)

---

## 预期保护矩阵（设计值，待 Linux 实测）

| 目标 | PIE | NX | Canary | RELRO | FORTIFY | 说明 |
|---|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | 可执行栈 + 无 canary/PIE；ret2win 与可执行栈两条教学路线 |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled（启发式） | 有界 `fgets` + 加固编译 |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled | 全保护仍可被格式串利用；必须关闭 FORTIFY 才能展示 `%n` 写入 |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled（启发式） | 固定字面量格式 + 加固编译 |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | 仅用于地址/ASLR 演示 |

**重要**：这是基于根 `Makefile` 的设计目标，**不是实测输出**。Linux 上 `make clean all` 后，应使用 `py -3 tools/run_elfscope.py security ...`（或 `python3`）并对照 `readelf` 复核，结果写入 `reports/evidence/linux/`。FORTIFY 检测为基于 `__*_chk` 符号的启发式；不要仅凭工具输出下结论。

---

## 已知限制与诚实记录

- **Linux 动态部分未验证**是当前最大缺口；任何报告/笔记/README 中与 Linux 运行结果有关的内容均需在实测后回填。当前没有 `reports/evidence/linux/summary.txt`。
- ELFScope 是只读启发式工具：PIE、Canary、FORTIFY 的检测依赖 ET_DYN/符号等特征；它不反汇编、不执行、不替代动态验证。
- 格式化字符串 payload 混用 positional/non-positional 格式说明符；`$` 位置参数是 POSIX 扩展，POSIX 规定这种混用行为未定义。该 payload 依赖 **glibc x86-64** 的具体行为，不是可移植写法。`%hn` 还依赖 `unsigned long *` 与 `short *` 的表示差异（x86-64 小端）。详见格式化字符串分析报告与实验 README。
- `format_string/vulnerable` 的 FORTIFY 关闭是教学所需；不要把这个配置用于真实项目。
- Windows PE GDB 烟雾测试的 MinGW ABI 与 Linux 不同；其栈偏移和栈帧观察不能当作 Linux 结论。
- 本实验只覆盖单一输入路径、x86-64、Linux/glibc；不包含堆利用、远程服务、CFI/CET、ASLR 暴力等。
- 仓库中还包含 “预期输出” 的文字（均标注“待 Linux 验证”）；执行验证后必须以实际日志更新这些标记。

---

## 安全与伦理

- 只在本地、隔离环境中运行本仓库的漏洞目标；不要暴露到公网或真实服务。
- 漏洞版故意关闭/弱化保护，仅用于学习；不要把 `-fno-stack-protector -no-pie -z execstack` 等配置用于真实项目。
- 格式串 payload、stack payload 仅在你拥有明确授权的环境中使用；不得用于未授权系统。
- flag 是本地占位符，不是真实凭证；不要将其替换为真实秘密后提交。
- 发现真实漏洞时，遵循负责任的披露流程。

## 许可

MIT，见 [`LICENSE`](LICENSE)。依赖与外部资源的许可/使用条款以各自官方说明为准。
