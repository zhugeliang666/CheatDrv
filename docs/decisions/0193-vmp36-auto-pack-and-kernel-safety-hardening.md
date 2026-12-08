# ADR-0193: VMP 3.6.0 全链路自动加壳签名流水线与内核栈/IRQL/SEH 安全加固

- **状态**: 已采纳
- **日期**: 2026-12-01
- **关联组件**: `Core/Common.h`, `VMProtectSDK.h`, `Machenike.vcxproj`, `i225v.sys.vmp`, `bin/i225v_llvm.sys.vmp`, `Core/DriverCore.cpp`, `Security/DrvSecurity.cpp`, `Security/PayloadDecryptor.cpp`, `Stealth/*Monitor.cpp`, `vt/VtBootstrapDriver/vt/vmx.asm`

---

## 一、 上下文与问题根因
1. **未启用 VMP 保护与手工加壳断链**：`Core/Common.h` 原关闭了 `ENABLE_VMP_PROTECTION`，且 `Machenike.vcxproj` 的 `AutoSignDriver` 仅执行 `CSignTool.exe` 签名而未串联 `VMProtect_Con.exe` 自动加壳，同时 `bin/i225v_llvm.sys.vmp` 残留 `VMCodeSectionName="PAGE"`（可分页代码节在 `DISPATCH_LEVEL` 执行会引发 `0xD1`/`0x50` 蓝屏）。
2. **三层 VM 嵌套与内核 24KB 栈溢出风险**：`ExecuteDeepSecurityScans` 外层嵌套了 `ApiMonitor` / `EtwMonitor` / `NetMonitor` / `UsbMonitor` 各自的 `VMProtectBeginUltra`，叠加 `__try/__except`、`KeStackAttachProcess` 与 12.6MB VMP 膨胀，极易触发 24KB 内核工作线程栈溢出（BugCheck `0x7F`）。
3. **孤立标记与编译警告**：`DriverCore.cpp` 存在孤立 `VMProtectEnd()`，`PayloadDecryptor.cpp` 在 VMP 内使用 `__try/__except`，`vmx.asm` `vm segment` 触发 `LNK4254`，`VMProtectSDK.h` `__nop` pragma 在 `clang-cl` (`ReleaseLLVM`) 下触发 `-Wignored-pragma-intrinsic` 警告。

---

## 二、 架构决策与工程规范
1. **统一开关与自动加壳签名流水线**：
   - `Core/Common.h` 在 `Release`/`ReleaseLLVM` 下开启 `ENABLE_VMP_PROTECTION = 1`（`Debug` 保持 `0`），并定义别名 `ENABLE_VMP_PROTECT`；
   - `i225v.sys.vmp` 与 `bin/i225v_llvm.sys.vmp` 统一设定 `Options="0"`、`VMCodeSectionName=".ksec"`（输出 `.ksec0` 非分页可执行节 `68000020`）；
   - `Machenike.vcxproj` 的 `AutoSignDriver` (`AfterTargets="Build"`) 按 **`编译 -> VMProtect_Con.exe (v3.6.0) 加壳 -> 同步 bin\Machenike\ -> CSignTool.exe 签名`** 顺序自动执行。
2. **内核 VMP 安全红线与单出口加固**：
   - 彻底剥离 `ExecuteDeepSecurityScans` 及 `ApiMonitor`/`EtwMonitor`/`NetMonitor`/`UsbMonitor` 的 VMP 标记，消除多层 VM 嵌套与膨胀，将 VMP 聚焦于 `DrvSecurity::*` 9 个核心鉴权例程（含 `VerifyTextIntegrity` 与 `VerifyHeartbeatAlive`）；
   - `DrvSecurity.cpp` 提取非 VMP 辅助例程 `CalcTokenRaw` 与 `ComputeChallengeResponseRaw`，`VerifyAndApplyLeaseTicket`、`VerifyTextIntegrity`、`VerifyHeartbeatAlive` 均收敛为严格单出口；
   - `PayloadDecryptor.cpp` 提取 `__declspec(noinline)` 纯栈副本解密校验函数 `DecryptAndVerifyAnchorPayload`，将 `__try/__except` 隔离在 VMP 之外。
3. **零警告收口**：
   - `VMProtectSDK.h` 在非 `__clang__` 分支保留 `#pragma intrinsic(__nop)` 与 `VMProtectEnd(); __nop();`，在 `clang-cl` 下避免 `-Wignored-pragma-intrinsic`；
   - `vt/VtBootstrapDriver/vt/vmx.asm` 修正为 `vm segment align(16) 'CODE'` 消除 `LNK4254`。
