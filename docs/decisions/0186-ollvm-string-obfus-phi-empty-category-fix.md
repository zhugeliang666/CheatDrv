# ADR-0186: 根除 OLLVM/Goron `--string-obfus` 合并 PHI 节点漏解密导致上报标题与类型为空

- **状态**: 已采纳
- **日期**: 2026-11-21
- **关联模块**: `Diagnostics/ExceptionReporter.cpp`
- **关联 ADR**: ADR-0037, ADR-0113, ADR-0182

---

## 1. 故障现象与反汇编根因

在 `ReleaseLLVM|x64`（启用 `-mllvm --string-obfus`）线上构建中，Telegram 异常上报消息出现两处空值：
- 顶部告警标题 `title` 为空行；
- `🔔 上报类型：` 后为空字符串。

对旧版 `x64\ReleaseLLVM\ExceptionReporter.obj` 中 `PerformHttp` 反汇编取证发现：
- 原 `GetReportCategoryTitle` / `GetReportCategoryName` / `GetReportCategoryTag` 三个函数均以多分支 `if (...) return "字面量";` 返回 `const char*`，内联至 `PerformHttp` 后被 LLVM 优化为跨分支合并的 `PHINode`；
- Goron `--string-obfus` Pass 对经 `PHINode` 合并的字符串常量存在漏插解密调用缺陷：仅生成 `lea rdi, [.bss+1664h]` 将未初始化的全零 `.bss` 缓冲地址汇入 PHI，缺失 `call goron_decrypt_string_XX`，导致运行时读取到空串 `""`。

---

## 2. 解决方案

1. **消除跨分支 `const char*` PHI 合并**：合并三个分类函数为单一 `ResolveReportCategory(..., outTitle, cbTitle, outName, cbName, outTag, cbTag)`，在每个匹配分支内直接调用 `SafeStrncpy` 拷贝字面量至输出缓冲，使每个字面量直接作为当前基本块内的操作数，强制 Goron 在读取前插入 `call goron_decrypt_string_XX`。
2. **调整上报排版**：将 `🔔 上报类型：%s` 上移至第一条 `------------------------------------` 分隔线上方（紧随告警标题行）。

---

## 3. 演进红线

- 在启用 `-mllvm --string-obfus` 的编译单元中，严禁通过多分支 `if/else` 直接 `return "中文/字符串字面量"` 再交由调用方拼接；必须改为在分支内就地 `SafeStrncpy` / `memcpy` 到目标缓冲，并通过 `ReleaseLLVM` `.obj` 反汇编核验 `call goron_decrypt_string` 存在。
