# ADR-0199: 零 IOCTL 4-Lane SHM 架构下基于 CallerTid KernelMode Normal APC 的纯驱动窗口置顶与激活

- **状态**: 已采纳 (Accepted，编译与 `dumpbin /imports` Zero-IAT 验证通过，待实机触发置顶核验)
- **日期**: 2026-11-28
- **关联模块**: `Core/ShmAbi.h`, `Core/MachenikeString.h`, `Core/Common.h`, `Core/DriverCore.cpp`, `Main.cpp`, `Core/Shm.cpp`, `Input/KeyboardInput.{h,cpp}`, `loader/{shm_client.h,main.cpp}`

## 1. 背景与可行性约束
- [ADR-0196](ADR-0196-zero-ioctl-named-mailbox-and-shm-threads.md) 消除 `DeviceIoControl` 后，窗口置顶与前台激活暂时迁移至 R3（`SetWindowPos` / `AttachThreadInput` / `SetForegroundWindow`），在反作弊检测下存在 R3 窗口注入特征暴露；
- 4-Lane SHM 工作线程由 `PsCreateSystemThread` 创建在 `System` 进程（Session 0、无 `Win32Thread`）；经 `ntoskrnl.exe` 导出表实测 `PsConvertToGuiThread` 未导出（`False`），且 Session 0 线程无法直接操作交互会话句柄表。

## 2. 决策内容与实现
1. **跨环 SHM 协议扩展 (`MK_SHM_OP_SET_WINDOW_TOPMOST = 12`)**：
   - 在 `Core/ShmAbi.h` 新增 `MK_SHM_OP_SET_WINDOW_TOPMOST (12)`、`MK_WND_FLAG_*` 标志及 32 字节 `MK_SET_WINDOW_TOPMOST_REQ`（嵌入 `MK_SHM_LANE_REQ::Inline[64]`，携带 `hWnd`、`Flags`、`CallerTid` 与 win32k 系统调用号/子功能号）。
2. **100% Zero-IAT 动态解析扩张**：
   - 在 `Core/MachenikeString.h`、`Core/Common.h`（`MACHENIKE_PFN` 置于 `WskRegister` 之前对齐 `Main.cpp` 偏移 `static_assert`）、`Main.cpp` 与 `Core/DriverCore.cpp` 新增 8 项 `ntoskrnl.exe` 导出哈希：`PsGetCurrentThreadWin32Thread`、`PsGetThreadWin32Thread`、`PsGetProcessPeb`、`PsLookupThreadByThreadId`、`IoThreadToProcess`、`KeInitializeApc`、`KeInsertQueueApc`、`PsGetCurrentThreadId`；
   - `KeyboardInput::SetWindowTopmost` 全程使用 `g_pGlobalUserVar->Func.*` 与 `Utils::GetModuleExport` + `Utils::GetModuleTextSection` 扫描定位 `KeServiceDescriptorTableShadow`（实测本机 `ntoskrnl.exe` `.text` RVA `0x411384` -> `0xCFCA40`），不引入任何新增 IAT 导入。
3. **CallerTid `KernelMode` Normal APC 安全调度与卸载防蓝屏闭环 (`Core/Shm.cpp`)**：
   - Lane 2 收到 `MK_SHM_OP_SET_WINDOW_TOPMOST` 后通过 `PsLookupThreadByThreadId(CallerTid)` 获取调用线程，强校验 `IoThreadToProcess(pThread) == ch->OwnerProc` 且 `PsGetThreadWin32Thread(pThread) != NULL`（禁止向非会话/非 GUI 线程投递）；
   - 使用静态常驻 `s_TopmostCtx` + `s_TopmostBusy` 原子保护（严禁栈分配 `KAPC`/`KEVENT` 防止超时后栈帧销毁踩坏内核 APC 链）投递 `KernelMode` Normal APC；
   - `TopmostApcNormal` 在调用线程交互会话上下文 `PASSIVE_LEVEL` 下执行 `KeyboardInput::SetWindowTopmost`（`NtUserSetWindowPos`、`NtUserGetWindowPlacement`、`NtUserShowWindow`、`NtUserAttachThreadInput`、`NtUserCallHwndLock`），完成后通过 `FinishTopmostApc` 释放线程引用、置位 `DoneEvt` 并清除 `s_TopmostBusy`；`TopmostApcRundown` 兜底处理线程提前终止；
   - `Shm::Shutdown()` 与会话替换路径等待 `s_TopmostBusy == 0`，杜绝 `DriverUnload` 悬空 APC 触发 `BugCheck 0xCE`/`0x50`。
4. **`loader` 同步改造 (`loader/shm_client.h`, `loader/main.cpp`)**：
   - `ShmClient::Commit` 对 `MK_SHM_OP_SET_WINDOW_TOPMOST` 使用 5ms `WaitForSingleObjectEx(..., TRUE)` Alertable 等待，新增 `ShmClient::SetWindowTopmost` 经 Lane 2 调用内核 APC 置顶；
   - `ShmClient::Open` 派生 `SessionCryptKey` 后自动完成首轮双向 `AuthHeartbeat`，`AuthHeartbeat` 升级为完整 SipHash24 (`'C2D!'`/`'D2C!'`) 挑战应答并保存 `LastDriverChallenge`，`Commit` 每隔 25s 自动续期心跳，确保 `ENABLE_AUTH=1` 下所有交互测试均可通过四重鉴权；
   - `loader/main.cpp` 移除 `ApplyWindowTopmostR3` 全部用户态置顶/焦点 API，将 `RunKeyboardInputTest` `UnitId` 恢复为 `0`，并新增可选 `--card-key <key>` 参数注入卡密与派生会话密钥。

## 3. 验证结果
- `MSBuild` `Machenike.sln` (`Release|x64` 与 `Debug|x64`)、`i225v.sys` 与 `loader.exe` 均 0 错误编译并签名通过；
- `dumpbin /imports bin\Release\i225v.sys` 确认新增 8 项 API 均 0 IAT 导入；
- `python convert_bom.py` BOM 规范化通过。
