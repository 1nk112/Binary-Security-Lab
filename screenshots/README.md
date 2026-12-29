# 截图与证据说明（screenshots/）

本目录只存放**真实终端截图**（可选）。本项目的**主证据是 `reports/evidence/` 下的文本日志**——它们可复现、可 grep、可随代码一起版本化；截图只是辅助展示，不能替代日志，更不能伪造。

## 1. 当前状态（2026-12-29）

| 证据 | 路径 | 当前状态 |
|---|---|---|
| Windows 工具验证与辅助干跑 | `reports/evidence/windows-tool-verification.txt`（ELFScope 测试/CLI）；`reports/evidence/windows-gdb-pe-dryrun.txt`（GDB 干跑）；`reports/evidence/windows-c-syntax-check.txt`（5 个 C 源文件语法检查） | Windows 上实际运行的补充证据，**Windows 单元测试结果以 `windows-tool-verification.txt` 为准**；`inspect_overflow`、`inspect_frame` 在 PE 上通过，`inspect_vprintf` 因 Windows x64 `va_list` 布局不同无 sentinel；都不是 Linux 目标/ABI 的验证 |
| Day 01 环境检查 | `reports/evidence/day01-environment.txt`、`reports/evidence/linux/00-environment.log` | **已生成（2026-12-29）**：Ubuntu 24.04.5 LTS、GCC 13.3.0、GDB 15.1、pwntools 4.15.1、ASLR=2，`Verdict PASS` |
| Linux 一键验证 | `reports/evidence/linux/summary.txt` 及 `00`–`15` 日志 | **已生成（2026-12-29）**：WSL2 Ubuntu 24.04.5 实际运行 `bash scripts/verify_linux.sh`，`RESULT: PASS (26 checks passed, 0 failed)` |
| 截图 | `screenshots/*.png` | **本目录暂无 PNG**。Linux 验证已实际完成，但本轮没有进行终端截图；日志已足以支撑结论，截图仍是可选未采集项，不用示意图、合成图或旧图充数 |

> 只有在 Linux 上实际执行命令后，才把对应截图放进本目录，并在第 6 节的清单中登记“文件、命令、对应日志、日期”。如果暂不采集截图，保持本目录为空、以文本证据为准即可——**不要为了“看起来完整”而生成截图**。

## 2. 基本原则

1. **日志优先**：任何结论必须以 `reports/evidence/` 的真实日志为依据；截图是这些日志的视觉呈现。
2. **不伪造、不拼接、不 PS 文字**：不生成假的终端窗口，不把不同时间/机器的输出拼在一起，不用 AI 生成图代替真实截图。可以裁剪空白、缩放、遮挡无关的隐私信息，但不能改变命令与输出内容。
3. **命令可见**：截图应包含提示符、执行的命令和关键输出；只拍一行结果而不显示命令，无法作为可复现证据。
4. **与日志对应**：每张截图必须能指出来源命令与对应的 `.log`（或手动日志）；必要时在清单里注明“截图对应日志第 N 行”。
5. **安全边界**：只截本地自建目标（`build/` 中的目标）和本仓库脚本；不涉及真实网络服务、第三方系统或未授权目标。本地 flag 是教学占位符，可以展示。
6. **隐私**：截图不要包含无关的个人文件、账号、token、浏览器数据等；如果公开仓库，可裁剪/遮蔽用户名路径（例如把 `/home/<user>` 处理掉）。截图不要泄露任何真实凭据。
7. **图示 ≠ 截图**：架构图、栈帧示意图、工作流程图不是运行证据。若需要图示，放在 `docs/diagrams/` 并标注“示意图”，不要放进 `screenshots/` 冒充实测。

## 3. 证据是怎么生成的（已在 WSL 实际执行，2026-12-29）

以下命令均在 WSL 的仓库根目录执行。**2026-12-29 已实际运行并生成 `reports/evidence/linux/summary.txt` 与 `00`–`15` 日志（`RESULT: PASS (26 checks passed, 0 failed)`）**；下面是复现步骤，不代表每次重跑的环境都相同：

```bash
# 从 Windows 进入 WSL（发行版名称以 wsl -l -v 的实际输出为准）
wsl -d Ubuntu-24.04
cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab

# 1) 环境检查：生成 reports/evidence/day01-environment.txt
bash scripts/env_check.sh

# 2) 如缺系统工具或 pwntools（按 MANUAL_VERIFICATION.md 第 2 节）
bash scripts/setup_linux.sh --apt   # 仅在缺 build-essential/gdb 等时
bash scripts/setup_linux.sh

# 3) 一键验证：生成 reports/evidence/linux/summary.txt 与各步骤 .log
bash scripts/verify_linux.sh

# 4) 查看汇总
cat reports/evidence/linux/summary.txt
```

`scripts/verify_linux.sh` 的输出约定（以脚本实际实现为准）：

- `reports/evidence/linux/00-environment.log`：环境检查输出；
- `reports/evidence/linux/01-build.log`：`make clean all`；
- `reports/evidence/linux/02-elfscope-tests.log`：ELFScope 单元测试；
- `reports/evidence/linux/03-elfscope-info-stack-vuln.log`、`04-elfscope-security.log`、`05-elfscope-compare-stack.log`、`06-elfscope-compare-format.log`、`07-elfscope-inventory.log`：ELF 分析与保护矩阵；
- `reports/evidence/linux/08-memory-layout.log`：内存布局演示；
- `reports/evidence/linux/09-stack-exploit.log`、`10-stack-fixed-check.log`：栈溢出利用与修复版检查；
- `reports/evidence/linux/11-format-exploit.log`、`12-format-fixed-check.log`：格式化字符串利用与修复版检查；
- `reports/evidence/linux/13-gdb-stack-overflow.log`、`14-gdb-stack-frame.log`、`15-gdb-format.log`：三个 GDB 证据脚本；
- `reports/evidence/linux/summary.txt`：通过/失败汇总；
- 环境文件也会被复制到 `reports/evidence/linux/day01-environment.txt`。

如果你要**手动**执行某一步并留档，建议写到 `reports/evidence/manual/`（避免被 `verify_linux.sh` 启动时的 `rm -f reports/evidence/linux/*.log` 清掉），例如：

```bash
mkdir -p reports/evidence/manual
readelf -h build/stack_overflow/vulnerable 2>&1 | tee reports/evidence/manual/readelf-stack-vuln.txt
```

**不要**在 `verify_linux.sh` 运行期间把它的标准输出 `tee` 到 `reports/evidence/linux/*.log`：脚本启动时会清理该目录下的 `*.log`，可能把正在写的文件删除/覆盖。它自己已经把每一步保存成 `.log`。

## 4. 截图怎么采集

推荐方式：**Windows Terminal + Windows 截图工具**。

1. 在 Windows 上打开 Windows Terminal，进入 WSL：
   ```powershell
   wsl -d Ubuntu-24.04
   ```
2. 进入仓库并执行要展示的命令，等输出完整出现：
   ```bash
   cd /mnt/d/develop/dsh/PROGRAM/Binary-Security-Lab
   # 例如：
   bash scripts/env_check.sh
   # 或
   cat reports/evidence/linux/summary.txt
   ```
3. 调整终端窗口大小/字号，保证**命令和关键输出行**都在画面内、不被截断；不要只截最末一行。
4. 按 `Win + Shift + S`（截图工具/截图和草图）选择区域，保存为 PNG 到 `screenshots/`，按第 5 节命名。
5. 回到本 README 第 6 节登记：文件名、命令、对应日志、采集日期。
6. 检查截图与日志一致；如果重新跑过命令导致输出变化，重新截图，不能沿用旧图。

其他可选方式（不强制；WSLg/图形工具可能未安装，不要为此花时间）：

- WSL 中安装截图工具后 `gnome-screenshot -f screenshots/xx.png`；
- ImageMagick 的 `import -window root screenshots/xx.png`；
- 复制终端文本再加工成图片：**不建议**，因为容易被误认为伪造；要展示文本时直接使用日志文件。

不建议使用的“截图”：

- 用脚本绘制/模拟终端窗口；
- 把日志文本贴进图片生成器；
- 使用旧版本/其它机器/他人的截图；
- 拼接不同时间点的输出，或修改图片中的任何字符。

## 5. 建议采集的截图清单（可选；Linux 验证已完成，PNG 尚未采集）

是否全部采集由你决定；**没有截图不影响项目交付**。Linux 验证结果已经以文本日志落盘（`00`–`15` 与 `summary.txt`），下表是可选的真实终端截图建议，便于与验证脚本的步骤对应：

| 建议文件名 | 画面内容 | 来源命令 | 对应日志 |
|---|---|---|---|
| `01-day01-env-check.png` | `env_check.sh` 的工具检查结果 | `bash scripts/env_check.sh` | `00-environment.log`、`day01-environment.txt` |
| `02-readelf-elf-types.png` | `readelf -h` 中 vulnerable/fixed 的 Type 等字段 | 第 1 周命令（见 `week01-elf-basics.md`） | 手动日志（`reports/evidence/manual/`） |
| `03-layout-demo.png` | 内存布局演示的地址输出 | `./build/memory_layout/layout_demo` | `08-memory-layout.log` |
| `04-gdb-stack-frame.png` | GDB 中 `rbp - name = 0x40`、`saved RIP = name + 0x48` 等 | `gdb -q -batch -x experiments/stack_overflow/gdb/inspect_frame.gdb ...` | `14-gdb-stack-frame.log` |
| `05-gdb-crash-rip.png` | 崩溃时 `$rip` 停在 `ret`、saved-RIP 槽 = `0x4242424242424242` 与栈内容 | `gdb -q -batch -x experiments/stack_overflow/gdb/inspect_overflow.gdb ...` | `13-gdb-stack-overflow.log` |
| `06-stack-exploit-win.png` | 栈溢出 Exploit 的 `WIN` 标记、`PWNED_BY_RET2WIN`、flag | `.venv/bin/python experiments/stack_overflow/exploit.py` | `09-stack-exploit.log` |
| `07-stack-fixed-check.png` | 修复版检查：无劫持、正常退出 | `.venv/bin/python experiments/stack_overflow/check_fixed.py` | `10-stack-fixed-check.log` |
| `08-format-leak-pie.png` | `%1$p` 泄露与 PIE 基址验证 | `.venv/bin/python experiments/format_string/exploit.py`（第一次启动部分） | `11-format-exploit.log` |
| `09-format-exploit-granted.png` | `[+] Access granted.` 与 flag | 同上 | `11-format-exploit.log` |
| `10-format-fixed-check.png` | 修复版把 payload 当普通文本打印、无授权 | `.venv/bin/python experiments/format_string/check_fixed.py` | `12-format-fixed-check.log` |
| `11-elfscope-security-matrix.png` | ELFScope `security` 的 5 个目标保护矩阵 | `python3 tools/run_elfscope.py security ... --format markdown` | `04-elfscope-security.log` |
| `12-verify-summary.png` | `summary.txt` 的 `RESULT: PASS` 与通过项 | `cat reports/evidence/linux/summary.txt` | `summary.txt` |

> 上表中的命令与步骤名以 `scripts/verify_linux.sh` 和 `experiments/*/README.md` 的最终实现为准；若脚本调整，文件名/日志名请同步更新。截图只截关键区域即可，但应保证命令可见、输出可读。

## 6. 截图登记表（采集后填写）

| 文件名 | 采集日期 | 命令/步骤 | 对应证据 | 备注 |
|---|---|---|---|---|
| （暂无） | — | — | — | 本目录当前没有 PNG；2026-12-29 Linux 验证已跑通并留有文本日志，截图仍是可选未采集项 |

登记时建议：

- 写清是“本机 WSL”还是“GitHub Actions CI”或“其它 Ubuntu 机器”；
- 注明对应的 commit / 构建时间（若已入库）；
- 若截图中有任何遮挡/裁剪，说明范围，确保未改变命令与关键结论。

## 7. 真实性检查清单

提交截图前，按下面逐项自查：

- [ ] 画面里能看到执行命令（或至少提示符 + 命令），不是只有孤立的输出片段；
- [ ] 输出与 `reports/evidence/` 中对应日志一致（尤其关键数字/标记：偏移 `0x48`、saved-RIP 槽 `0x4242424242424242` 且 `$rip` 停在 `ret`、`PWNED_BY_RET2WIN`、`FLAG{...}`、`Access granted`、`RESULT: PASS`）；
- [ ] 截图来自本机实际运行，不是旧版本/别人的截图/合成图；
- [ ] 没有拼接或修改文字；裁剪/缩放/隐私遮挡已说明；
- [ ] 不包含真实凭据、无关个人数据或未授权目标；
- [ ] 已在本 README 登记文件名、命令与日期；
- [ ] 如果命令执行失败，不要用成功截图掩盖；保留失败日志并记录原因，修复后重新采集。

## 8. 如果暂不采集截图，或以后需要在其它环境复核

- **本机 WSL 验证已于 2026-12-29 实际完成**，主证据是 `reports/evidence/linux/` 下的文本日志；不要因此伪造 Linux 截图或日志。若以后本机环境不可用、需要其它环境复核：
  - Windows 侧的 ELFScope 测试/CLI 证据（`reports/evidence/windows-tool-verification.txt`），以及 MinGW PE 目标上的 GDB 干跑记录（`reports/evidence/windows-gdb-pe-dryrun.txt`，非 Linux 验证）；
  - 在 GitHub Actions 的 `linux-lab` job 中运行 `scripts/verify_linux.sh`，下载 `linux-verification-evidence` artifact（这是真实 Ubuntu runner 的证据，但应注明“CI”，不能冒充本机 WSL 证据；**本仓库的 CI 已于 2026-12-29 实际运行通过**：run `52470602066`，artifact 内 `summary.txt` 记录 26/0）；
  - 在另一台 Ubuntu 24.04 机器上克隆仓库后按 `MANUAL_VERIFICATION.md` 执行，截图注明环境。
- 学术/报告写作中应诚实区分“本机 WSL 执行”“CI 执行”“Windows 补充证据”；三者的环境与证据范围不同。
- 本目录可以保持为空，这本身就是如实状态；等有真实截图需要时再补采集与登记。

## 9. 安全与伦理边界

- 截图只针对本项目自建目标（`build/stack_overflow/*`、`build/format_string/*`、`build/memory_layout/*`）和本地工具运行；
- 不截取真实网站、第三方系统、生产环境或未授权目标的任何内容；
- 本地 flag 是教学占位符；`win()` 启动的 `/bin/sh` 仅用于本地验证，不扩展为提权、持久化或远程控制；
- 如将来使用 CI 或其它机器，也只在你自己拥有的仓库/环境中执行并截图，不把漏洞程序暴露到公网。

## 10. 常见问题

**Q：截图里终端太宽/输出被截断怎么办？**
调小字号或最大化窗口，分两张拍（命令一张、结果一张，并标明顺序）；或者直接引用 `reports/evidence/` 的日志，截图不是必须的。

**Q：GDB 输出被 pwndbg/GEF 插件改得很花，截图看不清？**
可以用 `gdb -nx -q -batch -x <script> --args <binary>` 在干净环境中重跑（以脚本实际运行结果为准）；或者直接使用脚本已写入的 `.log`。不要为了美观修改 GDB 输出。

**Q：截图对应日志被下一次运行覆盖了怎么办？**
`verify_linux.sh` 每次会重新生成 `reports/evidence/linux/` 下的日志；截图应与它同一次运行对应。重新运行后如结果变化，重新截图并更新登记。不要用“旧截图 + 新日志”混搭。

**Q：Windows 上的 GDB 8.3.1 + MinGW PE 干跑可以当作 Linux GDB 证据/截图吗？**
不能。那只能检查脚本控制流、sentinel 契约和部分偏移约定（`inspect_overflow`、`inspect_frame` 在 PE 上通过；`inspect_vprintf` 因 Windows x64 `va_list` 布局不同无 sentinel），不是 Linux ELF/SysV ABI 的验证，也不能替代 `reports/evidence/linux/13-*`、`14-*`、`15-*`。其记录见 `reports/evidence/windows-gdb-pe-dryrun.txt`；如需截图，应单独注明平台，不能冒出 Linux 截图。

**Q：能不能把栈帧/内存布局示意图放在这里？**
不建议。示意图放在 `docs/diagrams/`，并在图注中标明“示意图，非运行截图”；`screenshots/` 只放真实终端画面。

**Q：`screenshots/` 需要 `.gitkeep` 或在 `.gitignore` 中忽略吗？**
不需要忽略；截图是真实证据的一部分时可以正常提交。本项目 `.gitattributes` 已把 `*.png` 标为二进制。若本目录暂时为空、又需要保留目录，可放 `.gitkeep`（不伪造图片）；当前目录已有本 README，目录本身可被 Git 跟踪。
