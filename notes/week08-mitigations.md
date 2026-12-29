# 第 8 周：安全修复与总结

> **本周研究问题**：Canary、NX、PIE/ASLR、RELRO、FORTIFY 分别防住了什么、漏掉了什么？怎样证明“修复有效”，而不是只证明“这次攻击脚本没成功”？
>
> **验证状态（2026-12-29 更新）**：Linux 全量验证已实际执行：`reports/evidence/linux/summary.txt` 记录 `RESULT: PASS (26 checks passed, 0 failed)`。保护矩阵（`04` 日志）与设计一致；两个 Exploit 均成功（`09`/`11`），两个修复版负向检查均 PASS（`10`/`12`），三个 GDB sentinel 均 PASS（`13`–`15`）。下文的矩阵是 Linux 实测结果，命令与完整输出以 `reports/evidence/linux/` 为准。

## 1. 两个层次：根因修复与缓解措施

第 3–6 周展示了两种漏洞：

- **栈溢出**：本质是“向固定大小缓冲区写入无界输入”，属于内存破坏（CWE-121 Stack-based Buffer Overflow）。
- **格式化字符串**：本质是“把不可信输入当格式串”，属于外部可控格式串（CWE-134 Use of Externally-Controlled Format String）。

对这两种漏洞，本项目的修复分两层：

| 层次 | 栈溢出 | 格式化字符串 | 作用 |
|---|---|---|---|
| 根因修复 | 用 `fgets(name, sizeof(name), stdin)` 做有界输入 | 用字面量格式串 `printf("%s", input)`，移除变参 helper 与授权指针 | 让漏洞路径不再成立 |
| 缓解措施（纵深防御） | PIE、Canary、NX、Full RELRO、FORTIFY_SOURCE | 同样的保护组合（漏洞版保留 PIE/Canary/NX/RELRO、仅关闭 FORTIFY） | 提高利用难度、限制影响面，但不能让错误代码变正确 |

**本周的核心结论**：缓解措施不是根因修复的替代品；反之，根因修复也不意味着可以放弃缓解措施。安全工程要两者都有。

## 2. 编译矩阵：每个选项在做什么

`Makefile` 的 5 个目标（`docs/architecture.md` 第 3 节为契约，Makefile 是唯一最终来源）：

| 目标 | 关键选项（意图） |
|---|---|
| `build/stack_overflow/vulnerable` | `-O0 -g -fno-stack-protector -fno-pie -no-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0`，链接 `-Wl,-z,execstack -Wl,-z,norelro`；**无 PIE、无 Canary、可执行栈、无 RELRO、无 FORTIFY** |
| `build/stack_overflow/fixed` | `-O2 -g -fstack-protector-strong -fPIE -fstack-clash-protection -D_FORTIFY_SOURCE=2 -Wformat=2 -Werror=format-security`，链接 `-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack` |
| `build/format_string/vulnerable` | `-O0 -g -fno-omit-frame-pointer -fstack-protector-strong -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0`，链接 `-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`；**PIE + Canary + NX + Full RELRO，仅关闭 FORTIFY** |
| `build/format_string/fixed` | 与 `stack_overflow/fixed` 相同 |
| `build/memory_layout/layout_demo` | `-O0 -g -fno-omit-frame-pointer -fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0`，链接 `-no-pie -Wl,-z,norelro -Wl,-z,noexecstack` |

每个选项的简写含义（详细分析见后文）：

| 选项 | 对应保护 | 一句话 |
|---|---|---|
| `-fstack-protector-strong` | Stack Canary | 在函数栈帧中放随机哨兵，返回前检查 |
| `-fPIE -pie` | PIE | 把主程序编译/链接成位置无关、加载基址随机 |
| `-Wl,-z,noexecstack` | NX | 栈不可执行；`execstack` 则相反 |
| `-Wl,-z,relro,-z,now` | Full RELRO | 启动时解析全部重定位，并把 RELRO 区域设为只读 |
| `-D_FORTIFY_SOURCE=2` | FORTIFY | 对常见库函数插入运行时检查（部分在编译期折叠） |
| `-Wformat=2 -Werror=format-security` | 编译期检查 | 发现不安全的格式串用法；`format-security` 升级为错误 |
| `-fstack-clash-protection` | 防御性 | 防止大栈分配跳过 guard page（本实验未专门测试） |
| `-O2` | 优化 | 使 FORTIFY 的检查更容易生效；也会改变栈布局，不能用它做“偏移必须 72”的推断 |
| `-g` | 调试信息 | 不改变运行行为，用于 GDB 与 ELF 符号 |
| `-O0 -fno-omit-frame-pointer` | 可调试性 | 便于观察栈帧；不提供安全保护 |
| `-no-pie`、`-z execstack`、`-z norelro`、`-D_FORTIFY_SOURCE=0` | 关闭保护 | **仅用于教学隔离变量，不是部署建议** |

## 3. 五种机制的深入分析

### 3.1 Stack Canary（栈保护）

**机制**：编译 `-fstack-protector-strong` 时，在含局部数组/地址被取用的函数里，编译器在栈上插入一个随机值（canary，常来自 TLS 的 `__stack_chk_guard`，x86-64 常见为 `fs:0x28`），放在局部变量与 saved RBP/RIP 之间；函数返回前比较该值，若被改写则调用 `__stack_chk_fail`，通常终止进程。`__stack_chk_fail` 是识别 Canary 的常见符号。

**在本项目中**：

- `stack_overflow/vulnerable` 关闭 Canary，因此 `A*72 + B*8` 可以直接改写返回地址。
- `stack_overflow/fixed` 开启 Canary，但根因修复（`fgets`）已经让溢出不可能发生；Canary 只是第二道防线。如果去掉 `fgets` 的有界性而保留 Canary，同样的 payload 可能被 Canary 拦截（在检测到哨兵破坏后终止），但应视为“更弱的修复”，而不是正确修复。
- 两个 `format_string` 目标都开启 Canary，但本攻击没有栈溢出，Canary 不参与。

**能防什么 / 不能防什么**：

- 能检测“覆盖局部缓冲区并继续覆盖到 canary/返回地址”的栈溢出；
- 不能防信息泄露、不能防堆/全局数据改写、不能防“不触碰 canary”的溢出（例如只覆盖函数指针/局部变量，或 canary 不在受保护函数中）；
- 若有信息泄露或其它原语，canary 可能被读出并原样写回；`-fstack-protector-strong` 也不是所有函数都有。

### 3.2 NX（`noexecstack`）

**机制**：通过页表权限让栈（以及通常的数据区）不可执行。ELF 层通过 `PT_GNU_STACK` 的 `PF_X` 位表达：`-Wl,-z,noexecstack` 清除该位；`-z execstack` 置位。硬件（NX/XD）与内核页权限共同生效。

**在本项目中**：

- `stack_overflow/vulnerable` 用 `-Wl,-z,execstack`，栈可执行，是为了方便后续 shellcode 扩展教学；本项目的交付部分是 ret2win，不依赖它。
- `stack_overflow/fixed`、`format_string/*`、`layout_demo` 均为 `noexecstack`。
- ret2win 不向栈写机器码，而是复用 `win`，所以 NX 不能阻止它——这点在第 5 周已经体现。如果 vulnerable 的 `win` 地址固定，即使 NX 开启也可能被 ret2win；本项目为了让入门实验可控，同时关闭了 PIE 和 Canary。
- `format_string/vulnerable` 的 NX 也不阻止数据改写（第 6 周）。

**能防什么 / 不能防什么**：阻止执行栈/数据页上的注入代码；不能阻止 ROP/JOP/ret2win 等复用已有代码，也不能阻止纯数据攻击（如修改授权变量）。NX 需要与 PIE/ASLR、Canary 等配合，但不是万能。

### 3.3 PIE 与 ASLR

**机制**：

- **PIE**（Position-Independent Executable）让主程序像共享库一样被编译为位置无关代码（`ET_DYN`，带 `PT_INTERP`）。加载时由内核/加载器在随机基址上映射，代码、全局变量、GOT 等的运行时地址 = 基址 + 文件内偏移。
- **ASLR** 是内核随机化布局的机制（`/proc/sys/kernel/randomize_va_space`）；随机化对象包括栈、堆、mmap/共享库，以及 PIE 主程序的基址。即使是非 PIE 程序，栈、堆、libc 仍可能被随机化。
- 二者常配合：PIE 提供“代码位置可变”，ASLR 决定“这次实际落在哪里”。

**在本项目中**：

- `stack_overflow/vulnerable` 是 `-no-pie`，`win` 的地址固定，Exploit 可以直接用 `elf.symbols["win"]`。
- `stack_overflow/fixed`、`format_string/*` 是 `-fPIE -pie`，`win`/`g_authorized` 都是“基址 + 符号偏移”。
- `format_string/vulnerable` 虽然有 PIE，但攻击通过程序传入的指针直接写 `g_authorized`，无需知道基址；`%1$p` 泄露用于验证基址推算。这说明 **PIE 不是“不能有信息泄露”的保证，也不是非控制流数据攻击的屏障**。
- `layout_demo` 故意 `-no-pie`，便于观察代码/数据与地址的固定关系；它的堆/栈仍随 ASLR 变化（第 2 周）。

**能防什么 / 不能防什么**：让写死的代码/数据地址失效，提高 ROP/ret2win 的难度；但信息泄露可以恢复地址，暴力/部分覆盖在某些场景下也可行；对“程序自己把地址交出来”的漏洞无效。PIE 也不能阻止数据写（如 `g_authorized`）。在 GDB 中，`set disable-randomization` 可能让地址固定，这只是调试便利，不应作为漏洞可利用性的依据；真实运行（不关 ASLR）才是最终验证环境。

### 3.4 RELRO

**机制**：

- **Partial RELRO**：链接器生成 `PT_GNU_RELRO`，加载后把 RELRO 区域设为只读；但为支持延迟绑定（lazy binding），`.got.plt` 往往仍保持可写。
- **Full RELRO**：在 Partial 基础上启用 `BIND_NOW`（`-Wl,-z,now`），启动时完成全部重定位，然后把 GOT/RELRO 区域整体设为只读。
- ELF 层判定：`PT_GNU_RELRO` 存在 + `BIND_NOW`（`DT_BIND_NOW`/`DT_FLAGS` 的 `DF_BIND_NOW`）→ Full；只有 `PT_GNU_RELRO` → Partial；都没有 → None。

**在本项目中**：

- `stack_overflow/vulnerable` 使用 `-Wl,-z,norelro`，无 RELRO。
- 其余加固目标（`stack_overflow/fixed`、`format_string/*`）使用 `-Wl,-z,relro,-z,now`；`04` 日志实测三者的 RELRO 均为 `full`。
- 第 6 周的写目标是 `.bss` 中的 `g_authorized`，不是 GOT；所以 **Full RELRO 不能阻止这次格式化字符串攻击**。如果攻击目标是 `printf` 的 GOT 项，Full RELRO 会提高难度，但“不能写 GOT”不等于“整个进程没有可写敏感数据”。
- `layout_demo` 无 RELRO，仅用于观察地址。

**能防什么 / 不能防什么**：保护 GOT/重定位相关区域，阻断一大类 GOT 覆盖攻击；不能保护普通可写全局变量、栈、堆，也不能修复逻辑缺陷。Partial 还留下 `.got.plt` 的可写窗口。

### 3.5 FORTIFY_SOURCE

**机制**：在 `-O1` 及以上（通常 `-O2`）配合 `-D_FORTIFY_SOURCE=2`（或 3）时，glibc 的许多字符串/内存/格式化函数会被替换为带 `_chk` 的版本（如 `__memcpy_chk`、`__fgets_chk`、`__printf_chk`）。编译器在对象大小已知时，可在编译期发现明显的越界，或在运行时用 `__builtin_object_size` 得到的目标大小做检查，一旦超限就 abort。

**在本项目中**：

- `stack_overflow/fixed` 与 `format_string/fixed` 启用 FORTIFY；`format_string/vulnerable` 必须关闭（源码中有 `#error` 守卫），否则 glibc 的 `__printf_chk` 在格式串位于可写内存时可能拒绝 `%n`，本实验要演示的 `%n` 写入会被阻断，无法说明“格式化字符串漏洞本身”。
- FORTIFY 对 `%n` 的限制只针对格式化函数在特定位宽/条件下；它不是“格式化字符串漏洞的修复”。`format_string/fixed` 的真正修复是把输入当数据。
- 观察 `_chk` 符号是 ELFScope 的 **启发式**；优化可能把不需要检查的调用折叠掉，因此“没有 `_chk` 符号”不等于编译时没开 FORTIFY，反之“有 `_chk` 符号”也不代表所有调用点都受保护。

**能防什么 / 不能防什么**：对已知大小缓冲区的越界写/读提供运行时检查，阻止一部分“明显”的越界；不能处理所有 API、所有输入路径、所有优化情形；不能修复输入验证/格式串使用错误；也不能阻止不经过这些 `_chk` 函数的访问。

### 3.6 编译期检查与其它选项

- `-Wformat=2 -Werror=format-security`：在编译期发现“格式串非常量/没有格式参数”等问题。本项目的修复版如果误写成 `printf(input)`，在 `-O2` 下会触发警告/错误；但本实验的 `show_banner(input, &g_authorized)` → `vprintf(fmt, ap)` 是跨函数传递，编译器未必能识别，这正是“为什么需要代码审查与运行时测试”的例子。
- `-fstack-clash-protection`：在函数栈分配很大时逐页探测，防止栈指针跳过 guard page；本实验未专门构造该攻击，仅作纵深防御配置。
- `-fno-omit-frame-pointer`（仅在 `-O0` 目标中）：方便调试，不是安全保护。
- 未纳入本轮交付、但值得在报告中讨论的机制：CET/Shadow Stack（控制流完整性）、CFI、`-D_FORTIFY_SOURCE=3`、seccomp、ASLR 之外的内核保护等。

## 4. 对照矩阵（Linux 实测）

下表为 `04-elfscope-security.log` 的实际结果（由 `01` 日志中的构建参数产生），与 `Makefile` 设计一致：

| 目标 | PIE | NX | Stack Canary | RELRO | FORTIFY | 可执行栈 |
|---|---|---|---|---|---|---|
| `build/stack_overflow/vulnerable` | disabled | disabled | disabled | none | disabled | yes |
| `build/stack_overflow/fixed` | enabled | enabled | enabled | full | enabled | no |
| `build/format_string/vulnerable` | enabled | enabled | enabled | full | disabled | no |
| `build/format_string/fixed` | enabled | enabled | enabled | full | enabled | no |
| `build/memory_layout/layout_demo` | disabled | enabled | disabled | none | disabled | no |

`compare` 的 Linux 实测“关键差异”（`05`/`06` 日志）：

- `stack_overflow/vulnerable` vs `fixed`：`Type`（ET_EXEC→ET_DYN）、`Entry`、Build ID、PIE、NX、Canary、RELRO、FORTIFY、BIND_NOW、可执行栈等多处不同；两者都有解释器（vulnerable 也是动态链接的 ET_EXEC），依赖库同为 `libc.so.6`。
- `format_string/vulnerable` vs `fixed`：PIE/NX/Canary/RELRO 相同（均为 enabled/full），**FORTIFY disabled→enabled**，依赖库相同；`Entry` 与 Build ID 不同。这是“保护机制不是格式化字符串修复”的直接对照。

> 表中的 `FORTIFY=enabled` 依赖 `_chk` 符号的启发式结果；本次实测 `stack_overflow/fixed` 与 `format_string/fixed` 均检测到 `__printf_chk`。若重新构建后某目标显示 disabled，请先看优化是否把调用折叠、源码是否真的需要 fortify 的调用，再在报告中解释；不要为了“全绿”改结论。

## 5. 攻击 × 保护的对应关系

| 攻击路径 | 本项目中受哪层影响 | 结果 |
|---|---|---|
| 栈溢出覆写返回地址（非 PIE、无 Canary 的 vulnerable） | 未启用 Canary/PIE | **实测成功**：ret2win（`09`） |
| 同一 payload 打到 `stack_overflow/fixed` | `fgets` 截断（根因）；PIE/Canary 为后备 | **实测无效**：`name length=63`，exit 0，无劫持（`10`） |
| 直接跳到固定 `win` 地址（若只有 NX 开启） | NX 不阻止 ret2win | 仍可能成功；NX 只阻止执行栈上代码 |
| 栈上注入 shellcode | NX（fixed/layout/format）；vulnerable 的 execstack 允许 | 本项目不交付 shellcode 利用；vulnerable 的可执行栈仅为扩展教学保留 |
| 读取/写入 `g_authorized` | Canary/NX/RELRO 不覆盖；FORTIFY 可能阻止 `%n`（若开启） | **实测成功**：`format_string/vulnerable` 走授权分支（`11`）；`fixed` 两个 probe 仅回显（`12`） |
| 覆盖 GOT | Full RELRO（fixed/format） | 本项目未实现 GOT 覆盖；完整 RELRO 是额外保护 |
| 依赖 `win` 是 PIE 地址 | PIE + ASLR（fixed） | 无泄露时写死地址不可行 |

注意“**format_string/vulnerable 的 PIE/Canary/NX/Full RELRO 全开但仍失败**”不是保护“失效”，而是攻击没有走它们保护的路径。写报告时用“保护范围/攻击面”解释，而不是“保护没用”。

## 6. 如何验证“修复有效”

修复验证不能只看“攻击脚本失败了”，要同时证明：

1. **攻击在漏洞版上确实成功**（否则修复版“没被打穿”可能只是因为攻击本身有问题）；
2. **同一个攻击在修复版上不成功**；
3. **修复版的行为符合预期**（正常退出、没有崩溃或被 abort；若有异常，说明修复可能不完整或引入新问题）；
4. **修复点在根因**（源码/编译选项审查）；
5. **证据可复现**（命令、日志、环境版本）。

本项目的实现方式：

| 验证项 | 命令/文件 | 判定标准与 Linux 实测 |
|---|---|---|
| 栈溢出 Exploit 成功 | `.venv/bin/python experiments/stack_overflow/exploit.py` | 判定：输出含 WIN 标记、`PWNED_BY_RET2WIN`、flag；返回 0。**实测（`09`）**：WIN、`PWNED_BY_RET2WIN`、`uid=1000(yzm)`、flag，exit 0 |
| 同一 payload 对修复版 | `.venv/bin/python experiments/stack_overflow/check_fixed.py` | 判定：退出码 0；不出现 `WIN`/`PWNED_BY_RET2WIN`/`flag.txt` 中的 flag；输出含 `Hello,`；若给出 `(name length: N bytes)` 则 N ≤ 63。**实测（`10`）**：`name length=63 bytes`，exit 0，PASS |
| 格式化字符串 Exploit 成功 | `.venv/bin/python experiments/format_string/exploit.py` | 判定：泄露验证成功；`[+] Access granted.` 从第 4920 字节开始；输出 flag；返回 0。**实测（`11`）**：泄露与 `/proc/maps` 一致、grant 起始 4920、flag、exit 0 |
| 两个 payload（`%1$p`、`%4919c%1$hn`）对格式化字符串修复版 | `.venv/bin/python experiments/format_string/check_fixed.py` | 判定：两个 payload 都只作为数据被逐字回显；输出含 `Access denied.`；不出现 `[+] Access granted.`/`Access granted`/`flag.txt` 中的 flag；进程正常退出；返回 0。**实测（`12`）**：`length=4` / `length=11`、仅 `Access denied`、exit 0、PASS |
| 保护机制对比 | `elfscope security/compare` | 判定：显示预期差异；与 `readelf` 交叉验证。**实测**：矩阵与设计一致（`04`）；compare 差异见第 4 节（`05`/`06`）。`readelf` 输出未单独留档 |
| 全流程 | `bash scripts/verify_linux.sh` | 判定：输出 `RESULT: PASS`，`reports/evidence/linux/summary.txt` 记录通过项。**实测**：`passed 26 / failed 0`，`RESULT: PASS (26 checks passed, 0 failed)` |

**“正常退出”很重要**：如果修复版虽然没被拿到 shell，却因为 Canary 检测失败而输出 `*** stack smashing detected ***` 并 abort，说明有界输入修复本身没有生效，不能算“修复成功”。`check_fixed.py` 的设计目标是确认“没有劫持”且“进程正常退出”；实际判定逻辑以脚本为准。

### 读 `check_fixed.py` 的结论时要注意

- “没有看到 `WIN` 标记”可能是好事，也可能是目标提前崩溃/没跑到 `win`。所以脚本需要同时检查进程退出状态/超时，并在成功时给出明确提示；`verify_linux.sh` 除了断言缺少成功标记外，还依赖脚本的退出码（步骤 10、12）。
- **负对照边界（栈）**：`stack_overflow/check_fixed.py` 的 `ret`/`win` 地址取自**非 PIE 的漏洞版**，而修复版是 PIE + Canary + FORTIFY；这些绝对地址并不对应修复版的映射布局。因此它证明的是“同一份溢出字节下，修复版仍走 `fgets` 路径、正常退出、没有获胜输出”，**不是**“修复版对所有针对它自己计算的 payload 都不可利用”的完整证明。真正阻止溢出的是有界 `fgets` 读入；报告中应这样限定结论。
- 修复版发送与漏洞版相同的 payload，能直接回答“同一攻击是否仍有效”。但“同一 payload 无效”不等于“不存在其它攻击”；修复版仍保留了 `win()`，理论上若有其他漏洞（如格式串）仍可能被利用。报告中应限定结论范围。
- `stack_overflow/check_fixed.py` 与 `format_string/check_fixed.py` 都需要读取对应实验的 `flag.txt`；若修复版真的输出该 flag 就会被判失败。格式化字符串的修复检查还会要求两个 probe 逐字回显并输出 `Access denied.`，而不仅是没有获胜输出。
- 若 `check_fixed.py` 因修复版输出被截断（`fgets` 读 63 字节后原样输出）而无法与预期匹配，应记录实际输出并调整断言，而不是伪造通过。

### 静态验证

```bash
# 源码：有界输入 / 字面量格式串
sed -n '30,55p' src/stack_overflow/fixed.c
sed -n '18,44p' src/format_string/fixed.c

# 编译选项：与 Makefile 对照
make -n build/stack_overflow/fixed build/format_string/fixed

# 保护矩阵：ELFScope + readelf 交叉验证
python3 tools/run_elfscope.py security build/stack_overflow/vulnerable build/stack_overflow/fixed \
  build/format_string/vulnerable build/format_string/fixed build/memory_layout/layout_demo --format markdown
readelf -lW build/stack_overflow/fixed | grep -E 'GNU_STACK|GNU_RELRO|INTERP'
readelf -dW build/stack_overflow/fixed | grep -E 'BIND_NOW|FLAGS'
readelf -sW build/stack_overflow/fixed | grep -E '__stack_chk|__printf_chk|__fgets_chk'
```

> 以上为静态复查/手动核对命令；`elfscope security` 与 `verify_linux.sh` 已在 Linux 上实际执行（`04`/`01` 日志），`readelf`/`sed`/`make -n` 的终端输出未在本轮证据中单独留档，可手动重跑。`sed` 行号以当前源码为准，若文件改动请用关键词检索（如 `fgets`、`printf("%s"`）。

### 变体实验（可选，报告中作为讨论）

如果想进一步区分“根因修复”和“保护机制”，可以设计对照（**仅本地、仅本仓库**，不是本轮必须交付）：

- 在临时构建中把 `fgets` 换回无界读取，但保留 Canary/PIE：观察同一 payload 是否被 Canary 拦截、是否还能通过泄漏绕过。结论应是“缓解措施提高门槛，但不构成正确性证明”。
- 在临时构建中开启 `format_string/vulnerable` 的 FORTIFY：观察 `%n` 是否被拒绝；再尝试只发送 `%1$p` 观察泄露是否仍存在。注意 glibc 版本差异；不要修改交付目标的 Makefile 来“凑结果”。

## 7. 残余风险与部署建议

本项目的修复版是**教学对照**，不是生产级修复：

- `stack_overflow/fixed.c` 仍保留 `win()`（调用 `execl("/bin/sh", ...)`）；真实程序应移除这类调试/后门功能，遵循最小权限。
- `format_string/fixed.c` 去掉了 `show_banner` 与授权变量，但仍应审查其它输入路径、格式串、字符串终止和边界；不要将“这个输入无效”推广为“程序无漏洞”。
- `-D_FORTIFY_SOURCE=2` 不是越界检查的万能药；现代 GCC/glibc 可考虑 `-D_FORTIFY_SOURCE=3`（取决于工具链支持），并结合 `-fstack-clash-protection`、CET/CFI、seccomp 等。
- 部署时应保持系统/编译器/glibc 更新；用 `checksec`/ELFScope 做发布前检查，但**不要以“保护全绿”作为无漏洞的证明**。
- 本项目的堆漏洞（UAF/Double Free）只作为扩展路线在报告中讨论，不交付利用代码；如果继续研究，仍应遵循“本地自建目标”的安全边界。

## 8. 安全边界与伦理

- 全部实验对象都在本仓库内，以本地进程运行；不针对真实服务、第三方软件或他人机器。
- `stack_overflow/vulnerable` 的可执行栈/无 PIE/无 Canary 是为教学刻意关闭的保护，不得用于生产。
- 本地 flag 是教学占位符；拿到 shell 只用于验证控制流，不含提权、持久化、横向移动或外传。
- 报告和笔记中不伪造运行结果；核心“预期”已由 2026-12-29 的 Linux 证据核对；未执行的扩展（多次 ASLR 对照、变体构建、PNG 截图）仍明确标注为未执行；GitHub Actions 已于 2026-12-29 实际运行通过。

## 9. 自测题

<details>
<summary>1. 为什么说“保护全绿”不等于程序安全？用本项目的例子说明。</summary>

`format_string/vulnerable` 有 PIE、Canary、NX、Full RELRO，但输入被当格式串，`%1$hn` 仍能改写 `g_authorized` 并触发授权。保护机制只覆盖特定区域/路径（返回地址、GOT、代码地址随机化等），不修复 API 误用和逻辑缺陷。FORTIFY 被关闭是为了演示 `%n`；即使开启，也不等于修复了格式化字符串问题。
</details>

<details>
<summary>2. 为什么栈溢出修复版用了 `fgets`，还要保留 Canary 和 PIE？</summary>

根因修复消除“这次输入路径”的溢出；缓解措施是纵深防御，防止未来代码改动/其它路径再引入溢出时直接变成可轻易利用漏洞。正确修复与缓解措施是互补关系，不是二选一。
</details>

<details>
<summary>3. ret2win 为什么能绕过 NX？</summary>

ret2win 不把新代码写入栈并执行，而是把返回地址改成既有函数（`win`）的地址，复用程序已有的代码段；NX 只禁止执行栈/数据页，不禁止跳转到可执行代码页。若 PIE/ASLR 开启且无信息泄露，则写死 `win` 地址可能失败。
</details>

<details>
<summary>4. Partial RELRO 和 Full RELRO 在验证时怎么区分？</summary>

ELF 层看 `PT_GNU_RELRO` 与 `BIND_NOW`：只有 `PT_GNU_RELRO` 是 Partial；同时有 `BIND_NOW` 是 Full；两者都没有是 None。`readelf -lW` 看 `GNU_RELRO`，`readelf -dW` 看 `BIND_NOW`/`FLAGS`；ELFScope 的 `security` 与 `compare` 会给出 status 和 evidence。`checksec` 的显示可作交叉参考。
</details>

<details>
<summary>5. 为什么 `format_string/vulnerable` 必须关闭 FORTIFY？这会不会让结论“失真”？</summary>

glibc 的 FORTIFY 化 `printf`/`vprintf` 在格式串可写时可能拒绝 `%n`，使本实验的写入不能演示；因此漏洞版关闭 FORTIFY，以便观察“输入作为格式串”的后果。这是有意的变量隔离；修复版仍开启 FORTIFY。报告中必须说明这一点，并指出“FORTIFY 对 `%n` 的限制不是格式化字符串漏洞的完整修复”，避免让人误以为开启 FORTIFY 就安全。
</details>

<details>
<summary>6. 修复验证为什么必须同时看“漏洞版成功”和“修复版失败”？</summary>

如果攻击脚本本身有问题（偏移错误、`ret` 对齐错误、环境缺 pwntools），它在两个版本上都会失败；只看修复版失败会得出“修复有效”的错误结论。只有先证明同一攻击在漏洞版上成功，再证明修复版上无效且进程正常退出，才能说明修复起了作用。
</details>

<details>
<summary>7. 如果修复版因为 Canary 检测失败而 abort，能不能算修复成功？</summary>

不能。那说明溢出仍发生（只是被检测并终止），根因修复没有生效；`check_fixed.py` 应要求进程正常退出。Canary 只是后备缓解，不应把“崩溃但没有 shell”当作“修好了”。
</details>

<details>
<summary>8. 若要继续研究堆漏洞，本项目已有哪些基础？边界是什么？</summary>

基础：ELF/内存布局、GDB、pwntools、修复验证方法。边界：本轮 8 周不交付堆漏洞利用；UAF/Double Free 只在报告中作为扩展路线讨论，且仍限定本地自建目标。可阅读 `reading-list.md` 中的 how2heap、CS:APP 分配器章节等，但不要将代码用于真实服务。
</details>

## 10. 最终交付清单与状态

| 类别 | 文件/路径 | 状态 |
|---|---|---|
| 栈溢出漏洞/修复 | `src/stack_overflow/{vulnerable,fixed}.c` | 已就绪 |
| 格式化字符串漏洞/修复 | `src/format_string/{vulnerable,fixed}.c` | 已就绪 |
| 内存布局演示 | `src/memory_layout/layout_demo.c` | 已就绪 |
| Exploit / 修复检查 | `experiments/{stack_overflow,format_string}/{exploit.py,check_fixed.py}` | Linux 实测：两个 Exploit 成功（`09`/`11`），两个修复版检查 PASS（`10`/`12`） |
| GDB 脚本与输入 | `experiments/{stack_overflow,format_string}/gdb/` | Linux 三个 sentinel 均 PASS（`13`–`15`）；Windows PE 干跑为补充（格式脚本因 ABI 差异无 sentinel） |
| ELF 分析工具 | `tools/elfscope/`、`tools/run_elfscope.py`、`tests/` | Linux 35 个 unittest OK（`02`）与真实目标输出（`03`–`07`）；Windows 结果另见证据文件 |
| 保护机制/修复矩阵 | 本笔记、`reports/evidence/linux/` | Linux 实测矩阵与设计一致（`04`） |
| 正式研究报告 | `reports/research-report.md`、`reports/stack-overflow-analysis.md`、`reports/format-string-analysis.md`、`reports/mitigation-analysis.md` | 均已落盘，并已按 2026-12-29 Linux 证据更新（含 26 项 PASS） |
| 环境与验证 | `scripts/env_check.sh`、`scripts/setup_linux.sh`、`scripts/verify_linux.sh`、`MANUAL_VERIFICATION.md` | 已在 WSL 实际执行；`env_check` 输出见 `00` 日志；`pwntools` 版本检查 bug 已修正 |
| 证据 | `reports/evidence/windows-tool-verification.txt`、`windows-gdb-pe-dryrun.txt`、`windows-c-syntax-check.txt`、`day01-environment.txt`、`linux/00`–`15` 日志与 `summary.txt` | Linux 证据已生成（`passed 26 / failed 0`）；Windows 证据为补充 |
| 截图 | `screenshots/` | 可选；**仍无真实 PNG**，不伪造 |

最终的 Linux 回归顺序（已在 2026-12-29 执行）：

```bash
# 1. 环境
bash scripts/env_check.sh
# 2. 可选：安装缺失依赖（本次环境已齐全；仅在需要时）
bash scripts/setup_linux.sh --apt   # 仅缺系统包时
bash scripts/setup_linux.sh
# 3. 一键验证（构建 + 工具测试 + 分析 + Exploit + 修复检查 + GDB）
bash scripts/verify_linux.sh
# 4. 查看结果
cat reports/evidence/linux/summary.txt
```

完成标准（见 `MANUAL_VERIFICATION.md` 第 8 节）：`RESULT: PASS`、`summary.txt` 与各步日志、两个 Exploit 出现预期标记、两个修复版未被劫持、GDB 证据齐全。**本次结果：`passed 26 / failed 0`，`RESULT: PASS (26 checks passed, 0 failed)`**；报告中的 Linux 状态已更新为真实结果。后续若重跑，仍以新的 `summary.txt` 与日志为准。

## 11. 结语

8 周的主线到这里闭环：

- 从 **ELF 静态结构**（第 1 周）到 **进程内存布局**（第 2 周）；
- 从 **栈帧/返回地址**（第 3 周）到 **GDB/反汇编验证**（第 4 周）；
- 从 **ret2win 利用**（第 5 周）到 **格式化字符串**（第 6 周）；
- 用 **ELFScope**（第 7 周）自动化保护分析，最终回到 **修复与验证**（第 8 周）。

最重要的不是记住某个偏移或 payload，而是形成一套可迁移的研究习惯：

1. 先提出可验证的问题；
2. 用结构化的观察（ELF、GDB、内存）建立证据；
3. 用最小实验隔离变量；
4. 用根因修复 + 纵深防御；
5. 用可复现的对照验证修复；
6. 清楚说明边界、局限和待验证项。

Linux 动态验证与证据回填已于 2026-12-29 完成：`RESULT: PASS (26 checks passed, 0 failed)`，保护矩阵、两个 Exploit、两个修复版负向检查与三个 GDB sentinel 均已实测。GitHub Actions 也已实际运行通过（run `52470602066`，两个 job success，CI artifact 内 summary 为 26/0；独立 `ubuntu-latest` runner，不替代本机 WSL 证据）。仍应保持的诚实边界是：**一次运行**的结果不等同于所有环境；负向检查只证明给定 payload 未成功；Windows PE 证据只是补充；截图 PNG 尚未完成。后续回归请用新的 `reports/evidence/linux/` 日志替换旧结果，不要用推测替代实测。
