# ADR-0197: 修复未建连直接卸载触发 `s_LaneStopEvent` 未初始化 `BugCheck 0xA` 蓝屏

- **状态**: 已采纳 (Accepted)
- **日期**: 2026-11-28
- **关联模块**: `Core/Shm.cpp`, `bin/Release/112826-10515-01.dmp`

## 1. 故障现象与 `.dmp` 实证根因
- **转储取证** (`112826-10515-01.dmp`):
  - `BUGCHECK_CODE`: `0xA` (`IRQL_NOT_LESS_OR_EQUAL`), `Arg1=0x0`, `Arg2=0x2` (`DISPATCH_LEVEL`), `Arg3=0x0` (Read), `Arg4=nt!KeSetEvent+0x173`；
  - 调用栈：`i225v!DriverUnload+0x12` → `i225v!Shm::Shutdown+0xeb` → `i225v!StopAndDestroyActiveChannel+0x6c` → `nt!KeSetEvent+0x173`；
  - `dq fffff803b364a860 L3` (`i225v!s_LaneStopEvent`) 实测 `Header.WaitListHead.Flink` (`+0x08`) 与 `Blink` (`+0x10`) 全零，导致 `nt!KeSetEvent+0x173` (`mov r13, qword ptr [r13]`) 读取 `r13=0` 蓝屏。
- **根因**：`s_LaneStopEvent` 原先仅在客户端建立共享内存通道执行 `StartLaneWorkers()` 时才调用 `KeInitializeEvent`；驱动加载后若从未有客户端连接即直接卸载，`Shm::Shutdown` -> `StopAndDestroyActiveChannel` 未经初始化检查便无条件调用 `KeSetEvent(&s_LaneStopEvent, ...)`。

## 2. 核心决策与修复方案
1. **入口预初始化双重兜底** ([Shm::Initialize](file:///E:/Project/Drv/MainDrv/Core/Shm.cpp#L1320-L1321))：
   - 在 `Shm::Initialize` 校验 `UserVar->Func.KeInitializeEvent` 有效后，立即调用 `KeInitializeEvent(&s_CtrlStopEvent, NotificationEvent, FALSE)` 与 `KeInitializeEvent(&s_LaneStopEvent, NotificationEvent, FALSE)`，杜绝静态 `KEVENT` 结构体处于全零未初始化自环状态；
2. **卸载通道安全门禁** ([StopAndDestroyActiveChannel](file:///E:/Project/Drv/MainDrv/Core/Shm.cpp#L828-L831))：
   - 仅当 `s_ActiveLaneThreadCount > 0 && s_LaneStopEvent.Header.WaitListHead.Flink != NULL` 时才调用 `KeSetEvent(&s_LaneStopEvent, IO_NO_INCREMENT, FALSE)`。

## 3. 验证结果
- `MSBuild` 编译 `Machenike.sln` (`Release|x64` 与 `Debug|x64`)：**0 警告 0 错误** 通过，并完成 `signtool` / `CSignTool.exe` 签名。
