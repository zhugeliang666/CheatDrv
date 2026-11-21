# ADR-0189: SingleMode 集成 `LeechCoreEngine` 虚拟内存读写与 CR3 查询 IOCTL 契约

- **状态**: 已采纳（`SingleMode|x64` 0 警告 0 错误编译通过）
- **日期**: 2026-11-19
- **相关文件**:
  - `Machenike.vcxproj`
  - `SingleMode/SingleMain.h`, `SingleMode/SingleMain.cpp`
  - `Memory/LeechCoreEngine.h`, `Memory/LeechCoreEngine.cpp`

---

## 1. 背景与决策
`SingleMode|x64` 此前仅提供输入注入与置顶控制（`0x910~0x913`），未编译 `Memory/LeechCoreEngine.cpp`，无法脱离调试器直接执行目标进程虚拟内存读写。本次将 `LeechCoreEngine`（`LcReadVirtualMemory` / `LcWriteVirtualMemory`）直接集成至 `SingleMode`，对外暴露标准 `METHOD_BUFFERED` IOCTL，支撑 R3 直接通过驱动进行进程 CR3 查询及虚拟内存读写。

---

## 2. 技术方案与契约

1. **构建与生命周期接入**：
   - 在 `Machenike.vcxproj` 中移除 `Memory/LeechCoreEngine.cpp` 的 `SingleMode|x64` 排除标志；
   - 在 `SingleMain.cpp` 中补齐 `LeechCoreEngine.cpp` 引用的 `MachenikeReadMsrSafe` 与 `MachenikeGetCpuid`（`__try/__except` 保护），避免引入 `DriverCore.cpp`；
   - 在 `SingleMain::Initialize` 接入 `LeechCoreEngine::Initialize(UserVar)`，并在 `DriverUnload`（`UserVar` 释放前）成对调用 `LeechCoreEngine::Cleanup()` 回收 System PTE 驻留窗口。

2. **新增 IOCTL 契约（`SingleMode/SingleMain.h`）**：
   - `IOCTL_MK_QUERY_CR3 (0x914)`：`MK_QUERY_CR3_REQ { Pid }` -> `MK_QUERY_CR3_RSP { Cr3, SectionBase }`（优先走 `VtEngine::QueryProcessCr3`，未激活 VT 时回退 `PsLookupProcessByProcessId` 读 `EPROCESS + 0x28` 并解引用，同时返回 `PsGetProcessSectionBaseAddress`）。
   - `IOCTL_MK_READ_VIRTUAL_MEM (0x915)`：`MK_VIRT_MEM_REQ { Cr3, Pid, Va, Size, Reserved }`（`Cr3 == 0` 时按 `Pid` 自动解析 CR3），栈上先拷贝请求结构体防 `METHOD_BUFFERED` 同缓冲区覆写，调用 `LeechCoreEngine::ReadVirtualMemory` 输出至 `SystemBuffer`。
   - `IOCTL_MK_WRITE_VIRTUAL_MEM (0x916)`：输入载荷为 `MK_VIRT_MEM_REQ` 紧跟 `Size` 字节写入数据，校验长度后调用 `LeechCoreEngine::WriteVirtualMemory`。
   - **硬性边界**：读写 `Size` 限定 `(0, 0x1000000]`（16MB），`METHOD_BUFFERED` 下读取前必须先将 `MK_VIRT_MEM_REQ` 拷贝到局部栈变量。
