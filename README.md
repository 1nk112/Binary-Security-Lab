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

## 当前验证状态（2026-12-29）

> **Linux 动态验证已完成。** WSL2 Ubuntu 24.04 在重启 Windows 后恢复（2026-12-29）；在仓库根目录实际运行 `bash scripts/verify_linux.sh`，结果为 **`RESULT: PASS (26 checks passed, 0 failed)`**。证据：[reports/evidence/linux/summary.txt](reports/evidence/linux/summary.txt) 及同目录 00–15 步骤日志。

**GitHub 仓库（公开）**：<https://github.com/1nk112/Binary-Security-Lab>。2026-12-29 已推送 `main`；针对首次推送（`efdb2bd`）实际运行了 GitHub Actions：`Lab Verification` run [52470602066](https://github.com/1nk112/Binary-Security-Lab/actions/runs/52470602066) 的 `windows-tool` 与 `linux-lab` 两个 job 均为 success。

> **公开说明（2026-12-29）**：仓库已从私有改为公开。公开前对全部跟踪文件做了 token/云密钥/私钥模式扫描，未发现匹配；仓库中仍包含本机用户名/路径（如 `yzm`、`/mnt/d/...`）、提交作者邮箱和本地占位 flag，均非真实秘密，公开时请知悉。

| 范围 | 状态 | 证据 |
|---|---|---|
| ELFScope 单元测试（Windows 11 + Python 3.14.6） | **35 个测试全部通过** | [`reports/evidence/windows-tool-verification.txt`](reports/evidence/windows-tool-verification.txt) |
| ELFScope 真实样本扫描（Windows） | **已实际运行**：`inventory`/`security`/`info` 对本地 ELF 样本成功；含 ELF32 大端 SPARC 与 ELF64 S390/RISC-V 样本 | 同上 |
| 5 个 C 源文件的 TDM-GCC 语法检查（Windows） | **已实际运行**：`-fsyntax-only`，全部 exit 0；仅语法/警告检查，不是 Linux 构建 | [`reports/evidence/windows-c-syntax-check.txt`](reports/evidence/windows-c-syntax-check.txt) |
| Windows PE GDB 烟雾测试 | **已实际运行**（补充性）：两个栈脚本输出 OK sentinel；格式脚本在 MinGW `va_list` 断言处按预期失败、无 sentinel | [`reports/evidence/windows-gdb-pe-dryrun.txt`](reports/evidence/windows-gdb-pe-dryrun.txt) |
| Linux 环境（WSL2 Ubuntu 24.04.5 LTS，x86-64） | **已实测**：GCC 13.3.0、GDB 15.1、glibc 2.39、make 4.3、readelf 2.42、Python 3.12.3、pwntools 4.15.1；ASLR=2 | [`reports/evidence/linux/00-environment.log`](reports/evidence/linux/00-environment.log)、[`day01-environment.txt`](reports/evidence/day01-environment.txt) |
| Linux 构建、保护矩阵、ELFScope（Linux） | **通过**：5 个目标构建成功；保护矩阵与设计一致；Linux 上 35 个 unittest 也通过 | [`01-build.log`](reports/evidence/linux/01-build.log)、[`04-elfscope-security.log`](reports/evidence/linux/04-elfscope-security.log)、[`02-elfscope-tests.log`](reports/evidence/linux/02-elfscope-tests.log) |
| 栈溢出 exploit / 修复版检查（Linux） | **通过**：输出 WIN marker、`PWNED_BY_RET2WIN`、flag；fixed 的 `name length=63`、无劫持、exit 0 | [`09-stack-exploit.log`](reports/evidence/linux/09-stack-exploit.log)、[`10-stack-fixed-check.log`](reports/evidence/linux/10-stack-fixed-check.log) |
| 格式化字符串 exploit / 修复版检查（Linux） | **通过**：`%1$p` 泄露并与 `/proc/<pid>/maps` 交叉验证一致；`[+] Access granted.` 从字节 4920 开始；fixed 两个 probe 逐字回显、拒绝、exit 0 | [`11-format-exploit.log`](reports/evidence/linux/11-format-exploit.log)、[`12-format-fixed-check.log`](reports/evidence/linux/12-format-fixed-check.log) |
| Linux GDB sentinel（3 个脚本） | **全部通过**：`GDB_EVIDENCE_OK: stack_overflow` / `stack_frame` / `format_string` | [`13-gdb-stack-overflow.log`](reports/evidence/linux/13-gdb-stack-overflow.log)、[`14`](reports/evidence/linux/14-gdb-stack-frame.log)、[`15`](reports/evidence/linux/15-gdb-format.log) |
| 汇总 | **26 checks passed, 0 failed**（2026-12-29T06:49:36Z） | [`reports/evidence/linux/summary.txt`](reports/evidence/linux/summary.txt) |
| 截图 / PNG | **尚未采集**：`screenshots/` 仅有说明文档，没有伪造截图 | [`screenshots/README.md`](screenshots/README.md) |
| GitHub Actions CI | **已实际运行并通过**（2026-12-29）：run [52470602066](https://github.com/1nk112/Binary-Security-Lab/actions/runs/52470602066)，`windows-tool` 与 `linux-lab` 均 success；`linux-verification-evidence` artifact 已上传 | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |

**Windows 上未执行** `exploit.py` / `check_fixed.py` 的完整路径（没有 Linux 目标）；Windows PE GDB 烟雾测试只是补充性的控制流检查，**不是 Linux 验证**。Linux 的权威结果是上面的 `reports/evidence/linux/`。

### 2026-12-29 实际运行结果（摘要）

- **构建**：`make clean all` 成功；`stack_overflow/vulnerable` 出现预期的 `read` 溢出编译警告（故意的漏洞，不是构建失败）。
- **栈溢出**：offset 72、ret gadget `0x40101a`、`win()` `0x401216`、payload 88 字节；拿到 shell 后执行命令，输出 `uid=1000(yzm)`、`FLAG{stack_overflow_lab_local_only}`，退出码 0；修复版输出 `(name length: 63 bytes)`，没有 marker/PWNED/flag，退出码 0。
- **格式化字符串**：`g_authorized` ELF 偏移 `0x4030`；`%1$p` 泄露的地址与 `/proc/<pid>/maps` 求出的 PIE 基址一致；第二个 payload 使 `[+] Access granted.` 从字节 4920 开始并读出 flag；修复版对两个 probe 分别回显 `(length=4)`、`(length=11)`，只走 `[-] Access denied.`，退出码 0。
- **GDB**：saved-RIP 槽读到 `0x4242424242424242`，`$rip` 停在 `ret`（`0x4012b2`，而非 `0x4242...`），`bt #1` 为 `0x4242...`；`$rbp - &name = 0x40`、`$rbp + 8 - &name = 0x48`；`vprintf` 的 `va_list` 第一个变参等于 `&g_authorized`。
- **内存布局**：`08-memory-layout.log` 记录了一次实际运行（`code 0x401216`、`heap 0x2c7192a0`、`stack 0x7ffda1e14484` 等）；ASLR 使每次运行不同，`verify_linux.sh` 只跑了一次，多轮 ASLR 观察可按实验 README 手动进行。
- **Linux 实测时发现并修复的脚本问题**：`scripts/env_check.sh` 与 `scripts/setup_linux.sh` 原先用 `pwn.__version__` 检查 pwntools；在 pwntools 4.15.1 中版本属性位于 `pwnlib.__version__`，导致误报“NOT IMPORTABLE”。已修复并重新运行，最终证据来自修复后的运行。`notes/week05` 的示例命令也同步修正。
- **GitHub Actions CI**：首次运行（run `52470602066`，commit `efdb2bd`）两个 job 均完成且 conclusion=success；`linux-lab` 实际执行了 `bash scripts/verify_linux.sh` 并上传 `linux-verification-evidence` artifact。CI 是在 `ubuntu-latest` runner 上的独立复核，不替代本机 WSL 证据。

### 重新运行 / 复现

```bash
# 在 Ubuntu / WSL 的仓库根目录
bash scripts/setup_linux.sh      # 如缺系统工具可用 --apt；创建 .venv 并安装 pwntools
bash scripts/verify_linux.sh     # 生成 reports/evidence/linux/*.log 与 summary.txt
cat reports/evidence/linux/summary.txt
```

`setup_linux.sh` 只在需要时重新安装依赖；`verify_linux.sh` 会自动优先使用 `.venv/bin/python`。2026-12-29 的运行环境与完整步骤见 [`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md)；Windows 机器现在可以运行 ELFScope 测试，但不能运行这些 Linux C 目标。GitHub Actions 已于 2026-12-29 实际运行并通过（run `52470602066`）；后续每次推送到 `main` 会自动触发 `.github/workflows/ci.yml` 的 `windows-tool` 和 `linux-lab`。

> 当前无管理员权限的 WSL 故障排查记录见 `MANUAL_VERIFICATION.md` 第 1 节；2026-12-29 的恢复方式是重启 Windows，随后 `wsl --status` / `wsl -l -v` / Ubuntu 命令恢复正常。

---

## 快速开始

### Windows（ELFScope 部分）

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

### Linux x86-64（目标环境；2026-12-29 已在 WSL2 实测通过）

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

> 一键验证的步骤、预期标记与 `RESULT: PASS` 判定见 [`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md) 第 3 节。当前离线证据已经包含 09–15 各步日志；上述命令用于复现或修改后重跑。

---

## 8 周路线与当前交付

| 周次 | 主题 | 交付物 | 验证状态（Linux，2026-12-29） |
|---|---|---|---|
| Day 01 / W1 | 环境、目录、ELF 基础 | 环境脚本、ELFScope 解析器/测试、W1 笔记 | 环境检查通过；35 个 unittest 通过；ELF 字段观察已有实际日志 |
| W2 | C 与内存布局 | `layout_demo`、W2 笔记 | `08-memory-layout.log` 实际运行；保护矩阵符合预期 |
| W3 | 栈溢出研究 | 漏洞/修复 C、W3 笔记 | 构建 + exploit + fixed 检查；GDB 栈帧/溢出 sentinel 通过 |
| W4 | GDB 与反汇编 | 三个 GDB 脚本、W4 笔记 | 三个实际 Linux GDB 运行均输出 sentinel |
| W5 | pwntools 与漏洞验证 | 栈 exploit、`check_fixed`、W5 笔记 | ret2win 成功；fixed 未被劫持（name length=63） |
| W6 | 格式化字符串 | 源码、exploit、`check_fixed`、GDB、W6 笔记 | 泄露 + `%hn` 写入成功；fixed 拒绝；GDB `va_list` 断言通过 |
| W7 | ELF 自动化工具 | `elfscope` CLI、测试、真实样本扫描、W7 笔记 | Linux 测试与 CLI（info/security/compare/inventory）通过；Windows 真实样本扫描保留 |
| W8 | 缓解措施与总结 | 保护矩阵、报告、W8 笔记、验收清单 | 实际矩阵与设计一致；26 项验证 PASS；报告已回填 |

8 周课程内容在本交付周期内按路线完成；这不表示已经实际经历了 8 周的课程周期。Linux 动态结果于 2026-12-29 首次完整取得。

---

## 目录结构

```text
Binary-Security-Lab/
├── README.md                      # 本文件：入口、状态与快速开始
├── MANUAL_VERIFICATION.md         # 验证手册：步骤、预期观察、故障排查、验收清单（含 2026-12-29 实测记录）
├── Makefile                       # 构建 5 个 Linux 目标；test / verify / clean
├── requirements.txt               # pwntools 版本范围
├── LICENSE                        # MIT
├── docs/
│   ├── architecture.md            # 设计契约：目录、构建矩阵、实验设计、ELFScope CLI
│   └── diagrams/README.md         # 可选图示与机制速览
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
│       ├── day01-environment.txt  # Linux 实测环境（2026-12-29）
│       ├── windows-tool-verification.txt
│       ├── windows-c-syntax-check.txt
│       ├── windows-gdb-pe-dryrun.txt
│       └── linux/                 # 2026-12-29 实跑生成的 00–15 日志与 summary.txt
├── notes/                         # 8 周笔记、Day 01、研究日志、阅读清单
├── screenshots/README.md          # 证据/截图规范；目前无 PNG
└── .github/workflows/ci.yml       # Windows unittest + Linux verify CI（2026-12-29 已实际运行通过）
```

> 证据必须以真实终端日志为准；不要伪造截图或结果。当前 `reports/evidence/linux/` 已存在，`screenshots/` 仍只有说明。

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
- 验证手册与证据：[`MANUAL_VERIFICATION.md`](MANUAL_VERIFICATION.md)、[`reports/evidence/linux/summary.txt`](reports/evidence/linux/summary.txt)

---

## 保护矩阵（Linux 实测，2026-12-29）

来源：[`reports/evidence/linux/04-elfscope-security.log`](reports/evidence/linux/04-elfscope-security.log)，由 `verify_linux.sh` 的步骤 `04-elfscope-security` 在真实构建产物上运行 ELFScope 得到；与 Makefile 的设计预期一致。

| 目标 | PIE | NX | Canary | RELRO | FORTIFY | Stripped |
|---|---|---|---|---|---|---|
| `stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | no |
| `stack_overflow/fixed` | enabled | enabled | enabled | full | enabled | no |
| `format_string/vulnerable` | enabled | enabled | enabled | full | disabled | no |
| `format_string/fixed` | enabled | enabled | enabled | full | enabled | no |
| `memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | no |

说明：

- `stack_overflow/vulnerable` 为 `ET_EXEC`、可执行栈、无 canary/PIE/RELRO；`stack_overflow/fixed` 的 `__printf_chk` 与 `__stack_chk_fail`、`PT_GNU_RELRO + BIND_NOW`、`PT_GNU_STACK` 无 PF_X 都被实际检测到。
- `format_string/vulnerable` 的 PIE/NX/Canary/RELRO 全开、FORTIFY 关闭，仍可被格式串利用；`format_string/fixed` 的 FORTIFY 开启。
- `memory_layout/layout_demo` 仅用于内存布局演示，设计为 no-PIE、无 canary/RELRO/FORTIFY、NX 开启。
- FORTIFY 是 ELFScope 基于 `__*_chk` 导入符号的启发式（例如 `__printf_chk`）；`readelf`/反汇编交叉核对仍是推荐做法，但本次保护矩阵来自真实 Linux 构建，不是设计值。
- `stack_overflow/fixed` 的 Canary 实际符号为 `__stack_chk_fail`；`format_string` 两目标也检测到 canary（本次 GCC/glibc 构建结果）。

---

## 已知限制与诚实记录

- **仍需注意的证据边界**：`screenshots/` 还没有 PNG；`verify_linux.sh` 只做一次内存布局运行，重复 ASLR 观察需按实验 README 手动进行；GitHub Actions 已运行通过，但它是 `ubuntu-latest` 上的独立复核，不能替代本机 WSL 证据。
- **修复版验证的边界**：`check_fixed.py` 用与原 exploit 相同的 payload 做负向检查，证明“给定 payload 在给定目标/环境下没有成功”，不证明不存在其他漏洞；代码审查和更广泛测试仍然必要。
- **平台相关**：格式化字符串 payload 混用 positional/non-positional 格式说明符；`$` 是 POSIX 扩展，POSIX 规定这种混用行为未定义；该 payload 依赖 **glibc x86-64** 的具体行为，不是可移植写法。`%hn` 依赖 `unsigned long *` 与 `short *` 的表示差异（x86-64 小端）。Linux 实测成功不等同于可移植性保证。
- **FORTIFY 配置**：`format_string/vulnerable` 的 FORTIFY 关闭是教学所需；不要把这个配置用于真实项目。
- **工具边界**：ELFScope 是只读启发式工具（PIE/Canary/FORTIFY 依赖 ET_DYN、符号等特征），不反汇编、不执行，不能替代动态验证；Linux 上实际测试和 CLI 运行已通过，但输入样本/编译器版本改变时仍需复核。
- **Windows 证据定位**：Windows PE GDB 烟雾测试使用 MinGW ABI，与 Linux 的 SysV x86-64 ABI 不同；它的 sentinel 结果只用于验证脚本控制流，Linux 结论以 `reports/evidence/linux/` 为准。
- **一次运行的数据**：GDB/exploit 中的具体地址（如 `0x401216`、`0x555555554000`、堆/栈地址）会因构建、ASLR、环境不同而变化；它们是证据示例，不是固定常量或断言。
- **范围限制**：只覆盖单一输入路径、x86-64、Linux/glibc；不包含堆利用、远程服务、CFI/CET、ASLR 暴力等。构建警告（漏洞版 `read` 溢出）是教学内容，不是需要修复的构建错误。
- **历史排查**：2026-12-28 WSL 曾因 VM 卡死无法使用；2026-12-29 重启 Windows 后恢复并完成验证。详细经过见 `MANUAL_VERIFICATION.md` 与 `notes/research-log.md`。

---

## 安全与伦理

- 只在本地、隔离环境中运行本仓库的漏洞目标；不要暴露到公网或真实服务。
- 漏洞版故意关闭/弱化保护，仅用于学习；不要把 `-fno-stack-protector -no-pie -z execstack` 等配置用于真实项目。
- 格式串 payload、stack payload 仅在你拥有明确授权的环境中使用；不得用于未授权系统。
- flag 是本地占位符，不是真实凭证；不要将其替换为真实秘密后提交。
- 发现真实漏洞时，遵循负责任的披露流程。

## 许可

MIT，见 [`LICENSE`](LICENSE)。依赖与外部资源的许可/使用条款以各自官方说明为准。
