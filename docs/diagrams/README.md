# 图示目录

本目录用于放置可选的示意图/架构图。主报告和笔记以文字与 ASCII 图为主，以下为两个核心机制的速览；更详细的逐字节说明见：

- [`reports/stack-overflow-analysis.md`](../../reports/stack-overflow-analysis.md)
- [`reports/format-string-analysis.md`](../../reports/format-string-analysis.md)
- [`reports/mitigation-analysis.md`](../../reports/mitigation-analysis.md)

## 栈帧与 ret2win（Linux 实测布局）

```text
高地址
        +--------------------------------------+
        | caller 栈帧                          |
        +--------------------------------------+
        | saved RIP (返回地址)                 |  <- rbp + 0x08 ; name + 72 (0x48)
        +--------------------------------------+
        | saved RBP                            |  <- rbp + 0x00 ; name + 64 (0x40)
        +--------------------------------------+
        | name[64]                             |  <- rbp - 0x40 = &name
        +--------------------------------------+
低地址
```

覆盖路径：`read(0, name, 256)` 依次写 `name[64]`、saved RBP、saved RIP。
Payload（默认）：`A*72 + p64(ret) + p64(win)`；额外的 `ret` 用于满足 `win()` 入口的 16 字节栈对齐要求。

## 格式化字符串（受控写路径）

```text
show_banner(input, &g_authorized)
   fmt = input (可写栈缓冲区)
   va_list 的第 1 个 variadic 参数 = &g_authorized
        |
        +-- input = "%1$p"          -> 泄露 &g_authorized -> 计算 PIE base
        |
        +-- input = "%4919c%1$hn"   -> 输出 4919 字节
                                     -> 将 0x1337 写入 g_authorized
                                     -> 打印 "[+] Access granted." 与 lab flag
```

> **实测（2026-12-29，WSL2 Ubuntu 24.04.5 / GCC 13.3.0）**：上述两条路径均已在 Linux 上成功运行——栈实验 offset 72、ret `0x40101a`、win `0x401216`，GDB sentinel 通过；格式串泄露 `%1$p`（示例 `0x63249763b030`）与 `/proc/<pid>/maps` 基址一致，`%4919c%1$hn` 后 `[+] Access granted.` 从字节 4920 开始并读出 flag。详见 [`reports/evidence/linux/`](../../reports/evidence/linux/)、[`09`](../../reports/evidence/linux/09-stack-exploit.log)、[`11`](../../reports/evidence/linux/11-format-exploit.log)、[`13`](../../reports/evidence/linux/13-gdb-stack-overflow.log)–[`15`](../../reports/evidence/linux/15-gdb-format.log)。
>
> Windows 上的 ELFScope 工具测试与临时 PE GDB 烟雾测试保留为补充证据，均不是 Linux 验证。地址会随 ASLR 变化。
