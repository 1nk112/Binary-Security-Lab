# 阅读清单（Reading List）

本清单先收录 ChatGPT 原始分享会话《二进制漏洞项目建议》中推荐的学习资源，再补充本项目 8 周主线所需的经典书籍、论文、规范与手册。外链可能变化或需要登录，访问前请自行确认；**唯一硬性要求是：所有练习都在本地自建目标或明确授权的环境中进行**。

## 1. ChatGPT 原计划推荐（优先）

| 资源 | 原计划中的定位 | 适合阶段 | 用法建议 |
|---|---|---|---|
| **pwn.college — Binary Exploitation** | “重点推荐：免费的系统化二进制漏洞学习平台，包含栈溢出、控制流劫持、Shellcode 等内容” | 第 1 周之后持续使用，重点第 3–6 周 | 先完成 `intro-to-cybersecurity` 的 Binary Exploitation 模块（从 memory errors、first overflow 开始）；把每道题的利用思路写进研究日志，而不是只贴 flag |
| **TryHackMe — PWN101** | “适合具备一定 C、汇编和调试基础后练习，包含格式化字符串、ROP 等内容” | 第 5–6 周（基础打好后） | 当作复习与自测；遇到格式化字符串/ROP 房间时，与本项目第 5、6 周对照；注意房间环境与你本机的差异 |
| **pwn.college 学习路线** | 按 **Linux 基础 → 程序安全 → 系统安全 → 软件漏洞利用** 的顺序学习 | 全程 | 先把 Linux 基础与程序安全打牢；系统安全/软件漏洞利用作为后续进阶；不要跳过基础直接刷 exploit |

链接：

- pwn.college Binary Exploitation 课程：<https://pwn.college/intro-to-cybersecurity/binary-exploitation/>
- TryHackMe PWN101：<https://tryhackme.com/room/pwn101>
- pwn.college Dojos（课程体系入口）：<https://pwn.college/dojos>

> 说明：ChatGPT 原始分享中把 pwn.college 标为“重点推荐”，把 PWN101 放在“具备一定 C、汇编和调试基础后练习”。本项目的 8 周节奏是先在自建目标上把原理走通（第 1–6 周），再把 pwn.college/PWN101 当作练习场，而不是反过来照抄题解。

## 2. 项目内材料（必读）

这些不是“外部阅读”，但优先级最高——它们定义了本仓库的契约、证据与安全边界：

1. [`docs/architecture.md`](../docs/architecture.md)：范围、目录、编译矩阵、实验设计、ELFScope CLI 契约、证据规则。
2. [`MANUAL_VERIFICATION.md`](../MANUAL_VERIFICATION.md)：逐步验证、证据生成与验收清单（2026-12-29 已在 WSL/Linux 实际运行并通过；手册保留复现与回归步骤）。
3. [`notes/README.md`](README.md)：学习节奏与当前验证状态。
4. 8 周笔记（[`week01`](week01-elf-basics.md) … [`week08`](week08-mitigations.md)）：先读笔记，再按其中命令做。
5. 每个实验自己的说明：`experiments/stack_overflow/README.md`、`experiments/format_string/README.md`、`experiments/memory_layout/README.md`；工具说明：`tools/README.md`。
6. 源码本身：`src/`、`experiments/`、`tools/`、`tests/`、`scripts/`。**读源码是本周最重要的一手资料。**

## 3. 经典书籍

| 书名 | 作者 | 用来补什么 | 与本项目的对应 |
|---|---|---|---|
| **Computer Systems: A Programmer's Perspective (CS:APP)**，3e | Randal E. Bryant, David R. O'Hallaron | 机器级表示、调用约定、链接、虚拟内存、异常控制流 | 第 1–4 周；第 3 章（汇编/栈帧）、第 7 章（链接）、第 9 章（虚拟内存）重点读。中文版《深入理解计算机系统》 |
| **Practical Binary Analysis** | Dennis Andriesse | ELF 文件格式、二进制分析、反汇编/插桩、动态分析 | 第 1、4、7 周；补 ELF 结构与工具开发 |
| **Hacking: The Art of Exploitation**，2e | Jon Erickson | 栈溢出、格式化字符串、shellcode、调试思想 | 第 3、5、6 周；注意内容较老（32 位偏多），学原理，不要照搬 payload |
| **The Shellcoder's Handbook**，2e | Chris Anley 等 | 漏洞利用的系统方法、各平台细节 | 第 3–6 周选读；作为拓展，不要跳过本项目的受控实验 |
| **程序员的自我修养——链接、装载与库** | 俞甲子、石凡、潘爱民 | 编译、链接、ELF、装载与运行库 | 第 1 周非常好的中文补充；与 CS:APP 第 7 章配合 |
| **Linkers and Loaders** | John R. Levine | 链接器/加载器原理、目标文件格式 | 第 1 周选读；想深入 ELF/动态链接时读 |
| **Learning Linux Binary Analysis** | Ryan O'Neill | ELF 内部、`ptrace`、动态链接、二进制分析技巧 | 第 1、4、7 周选读；偏进阶 |
| **Reverse Engineering for Beginners**（免费） | Dennis Yurichev | x86/x86-64 汇编、逆向基础 | 第 4 周；配合 GDB 单步阅读 |
| **The Art of Software Security Assessment** | Mark Dowd, John McDonald, Justin Schuh | 源码审计、漏洞模式、边界条件 | 第 8 周/扩展；帮助从“利用”回到“审计” |

## 4. 论文与经典文章

| 文献 | 作者/出处 | 为什么读 |
|---|---|---|
| *Smashing The Stack For Fun And Profit* | Aleph One, Phrack 49 (1996) | 栈溢出的经典叙述；理解“覆盖返回地址”这一原始思想。注意其 32 位/老环境背景 |
| *Exploiting Format String Vulnerabilities* | scut / Team TESO (2001) | 格式化字符串的经典系统讲解：`%n`、泄露、任意写；与本项目第 6 周对照 |
| *The Geometry of Innocent Flesh on the Bone: Return-into-libc without Function Calls (on the x86)* | Hovav Shacham, CCS 2007 | ROP 的奠基性论文；理解“复用已有代码”如何绕过 NX |
| *On the Effectiveness of Address-Space Randomization* | Hovav Shacham 等, CCS 2004 | ASLR 的局限（信息泄露、暴力、部分覆盖等）；第 8 周讨论 PIE/ASLR 时读 |
| *StackGuard: Automatic Adaptive Detection and Prevention of Buffer-Overflow Attacks* | Crispan Cowan 等, USENIX Security 1998 | Canary 的原始论文；理解设计目标与边界 |
| *Bypassing StackGuard and StackShield* | Bulba & Kil3r, Phrack 56 (2000) | Canary 的历史绕过思路；读概念即可，本项目未执行 |

> 读老文章时带着两个问题：它假设的防护环境是什么？哪些结论在现代 64 位 + PIE + Canary + NX + RELRO 下仍然成立、哪些只是历史？把答案写进研究日志。

## 5. 规范、手册与官方文档

| 文档 | 用途 |
|---|---|
| **ELF Specification**（TIS/System V ELF） | ELF 结构、`e_ident`、Program/Section Header、符号、动态段的权威定义；配合第 1 周 |
| **System V Application Binary Interface — AMD64 Architecture Processor Supplement** | x86-64 调用约定、栈对齐、参数传递；第 3–5 周 |
| **GNU GDB Manual** | 断点、批处理、栈帧、`x` 命令、`info proc`；第 4 周 |
| **GNU C Library Manual**（printf/格式化、动态链接） | `printf` 家族、格式串语义、`%n` 等；第 6 周 |
| **Linux man-pages**：`man 2 read`、`man 3 printf`、`man 3 fgets`、`man 5 elf`、`man 1 readelf`、`man 1 objdump`、`man 1 nm` | 查行为细节与边界情况 |
| **pwntools 官方文档** | `ELF`、`ROP`、`process`、`recvuntil`、`sendline`；第 5、6 周 |
| **Intel 64 and IA-32 Architectures Software Developer's Manual** | 指令语义与异常（需要查具体指令时使用，不必通读） |
| **CWE 条目**：CWE-121、CWE-122、CWE-134 | 写报告时用标准分类描述漏洞：栈溢出、堆溢出、外部可控格式串 |

常用链接：

- GDB 文档：<https://sourceware.org/gdb/current/onlinedocs/gdb/>
- glibc 手册：<https://www.gnu.org/software/libc/manual/>
- pwntools 文档：<https://docs.pwntools.com/>
- Linux man-pages：<https://man7.org/linux/man-pages/>
- ELF 规范（TIS）：<https://refspecs.linuxfoundation.org/elf/elf.pdf>
- x86-64 ABI：<https://gitlab.com/x86-psABIs/x86-64-ABI>
- Reverse Engineering for Beginners：<https://beginners.re/>
- CS:APP 官网：<https://csapp.cs.cmu.edu/>

## 6. 实践平台与进阶资源

| 资源 | 说明 | 注意 |
|---|---|---|
| [pwn.college](https://pwn.college/) | 系统化课程与 Dojo；从 linux basics 到 binary exploitation | 已完成本项目第 1–3 周后再做 binary exploitation 模块效果更好 |
| [TryHackMe PWN101](https://tryhackme.com/room/pwn101) | 格式化字符串、ROP 等练习 | 需要一定 C/汇编/调试基础 |
| [pwnable.kr](https://pwnable.kr/) / [pwnable.tw](https://pwnable.tw/) | 经典 pwn 练习站 | 从最简单的题开始；不要一开始就做高难度题 |
| [how2heap](https://github.com/shellphish/how2heap) | glibc 堆利用技术合集 | 本项目只把堆漏洞作为扩展方向，不交付利用代码 |
| [Nightmare](https://github.com/guyinatuxedo/nightmare) | CTF pwn 系统教程 | 与 pwn.college 互补 |
| [RPISEC Modern Binary Exploitation](https://github.com/RPISEC/MBE) | 经典大学课程实验（较老但体系完整） | 注意课程年代与本地环境差异 |
| [LiveOverflow](https://liveoverflow.com/) | 二进制漏洞/逆向视频 | 适合作为概念补充，不是一手规范 |
| [Project Zero Blog](https://googleprojectzero.blogspot.com/) | 真实漏洞研究文章 | 进阶阅读；学习研究问题与方法，不要复现未授权目标 |
| [CTF Wiki](https://ctf-wiki.org/) | 中文 CTF/安全知识库 | 速查概念；以官方文档/源码为准 |
| [看雪](https://bbs.kanxue.com/) | 中文逆向/安全社区 | 进阶与讨论；注意甄别过时信息 |

> 平台使用边界：优先使用本项目自建目标（`src/` + `experiments/`）建立概念，再在 pwn.college/TryHackMe/CTF 等**明确授权的练习环境**中做题。不要对真实网站、他人服务器或生产系统发起测试。

## 7. 按周阅读路线

| 周次 | 必读/核心 | 选读 | 实践 |
|---|---|---|---|
| Day 01 | `day01-environment.md`、`docs/architecture.md` 第 1–3 节、`MANUAL_VERIFICATION.md` | pwn.college 的 Linux 基础 | 目录/环境检查、`env_check.sh`、研究日志 |
| 第 1 周 | `week01-elf-basics.md`；CS:APP 第 3、7 章；ELF 规范（Header/Phdr/Shdr/符号/动态段）；`readelf`/`objdump`/`nm` man | Practical Binary Analysis 第 1–2 章；《程序员的自我修养》相应章节；Linkers and Loaders | 用 `readelf` + ELFScope 对照 5 个目标 |
| 第 2 周 | `week02-memory-layout.md`；CS:APP 第 3、9 章；`man 2 brk`/`man 3 malloc` | 进程地址空间/ASLR 文章；`/proc/<pid>/maps` 用法 | 运行 `layout_demo` 多次；记录地址与 ASLR |
| 第 3 周 | `week03-stack-overflow.md`；CS:APP 3.7 节；*Smashing The Stack For Fun And Profit* | Hacking: The Art of Exploitation 第 2–3 章 | 编译、正常输入/崩溃输入、GDB 确认偏移 |
| 第 4 周 | `week04-gdb-reverse.md`；GDB 手册（断点/栈/内存）；反向工程入门（汇编） | Practical Binary Analysis 的反汇编/插桩章节 | 三个 GDB 脚本 + 交互式复现 |
| 第 5 周 | `week05-exploit-pwntools.md`；pwntools 文档；ROP 论文（选读概念） | pwn.college control hijack；PWN101 对应房间 | `exploit.py`、`check_fixed.py` |
| 第 6 周 | `week06-format-string.md`；*Exploiting Format String Vulnerabilities*；`man 3 printf`；glibc 手册 | PWN101 format string；glibc 源码（进阶） | 泄露/PIE 验证、`%4919c%1$hn`、修复检查 |
| 第 7 周 | `week07-elfscope.md`；ELFScope 源码/测试；ELF 规范；`readelf`/`checksec` 输出对照 | Practical Binary Analysis 的分析工具章节 | 运行 CLI、读测试、核对保护矩阵 |
| 第 8 周 | `week08-mitigations.md`；StackGuard、ASLR 论文；CWE-121/134；GCC/glibc FORTIFY 文档 | The Art of Software Security Assessment；Project Zero 案例 | 保护矩阵、修复验证、总结报告 |

## 8. 怎么做有效的阅读

1. **先问题，后资料**：每周从研究问题出发，读完能回答“为什么/怎么验证”即可，不追求把书从头读到尾。
2. **一手资料优先**：规范、源码、官方文档 > 教程 > 博客/视频。遇到冲突时，以 ELF 原始字段、实际运行结果和源码行为为准。
3. **读一点，做一点**：每读一个概念，就在本仓库目标上找对应证据（`readelf` 字段、GDB 寄存器、ELFScope 输出）；本项目的 Linux 结果已保存到 `reports/evidence/linux/` 与 `reports/evidence/day01-environment.txt`。尚不能本地复现的内容，明确标为“未验证/待手动复现”，不把设计值当成结果。
4. **写下来**：用 `research-log.md` 的模板记录“问题 → 方法 → 产出 → 状态 → 下一步”；把“我原以为”“实际是”“为什么”写清楚。
5. **警惕过时内容**：老文章/题解常假设 32 位、无 PIE、无 Canary、无 NX、可执行栈。读原理时问：在现代编译选项下还成立吗？本项目为什么还要保留这些弱化选项？
6. **边界意识**：阅读的是利用技术，实践只在本项目/授权靶场。不要将 payload 或攻击方法用于未授权的系统。

## 9. 外部链接与更新说明

- 本清单中的 pwn.college 与 TryHackMe 资源来自 ChatGPT 原始分享会话；链接与课程结构可能随平台更新而变化。
- 书籍版本：CS:APP 以第 3 版为准；*Hacking: The Art of Exploitation* 以第 2 版为准；*The Shellcoder's Handbook* 以第 2 版为准。中英文版章节编号可能不同，按标题查找。
- 若某个链接失效，用“标题 + 作者”重新检索即可；不要用来源不明的“题解”替代规范与源码。
- 更新本清单时，请同时注明新增资源对应的周次和阅读目的；与项目无关的链接不要堆进来。
