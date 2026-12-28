# 图示目录

本目录用于放置可选的示意图/架构图。主报告和笔记以文字与 ASCII 图为主，以下为两个核心机制的速览；更详细的逐字节说明见：

- [`reports/stack-overflow-analysis.md`](../../reports/stack-overflow-analysis.md)
- [`reports/format-string-analysis.md`](../../reports/format-string-analysis.md)
- [`reports/mitigation-analysis.md`](../../reports/mitigation-analysis.md)

## 栈帧与 ret2win（设计布局）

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

> 以上为设计与预期路径；Linux 动态运行结果尚未产生，详见各实验 README 与 `reports/evidence/`。
> Windows 上只完成了 ELFScope 工具测试和临时 PE 的 GDB 烟雾测试，均不是 Linux 验证。
