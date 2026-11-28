# ADR-0196: 零 DeviceObject / 零 IOCTL 命名控制信箱与 Per-Lane 内核工作线程共享内存架构

- **状态**: 已采纳 (Accepted)
- **日期**: 2026-11-28
- **关联模块**: `Main.cpp`, `Core/Common.h`, `Core/MachenikeString.h`, `Core/ShmAbi.h`, `Core/Shm.{h,cpp}`, `Input/KeyboardInput.{h,cpp}`, `Security/Auth.{h,cpp}`, `loader/{loader_common.h,shm_client.h,scm_loader.h,vt_loader.h,main.cpp}`

## 1. 背景与决策驱动
- 彻底消除内核驱动 `\Device\MsNetEndpoint`、`IoCreateDevice`/`IoCreateSymbolicLink`、`IRP_MJ_DEVICE_CONTROL`/`FastIoDeviceControl` 与全部 `IOCTL_MK_*` 通信暴露面，改为全链路零设备对象、零 IRP、零 `DeviceIoControl` 架构；
- 解决原先带设备对象/未释放键盘鼠目标句柄时驱动卸载受阻的问题，保证驱动在任意停机节点均可瞬时无阻塞卸载。

## 2. 核心架构方案
1. **4KB 命名引导控制信箱（Zero-Device Bootstrap）**：
   - `Shm::Initialize` 基于 `ZwCreateSection` + `MmMapViewInSystemSpace` + `ZwCreateEvent` 创建 `\BaseNamedObjects\MsNetEpCtl_7F2A`、`MsNetEpReq_7F2A`、`MsNetEpAck_7F2A`（均配置 `OBJ_OPENIF` 及 `SeExports` Admins+System DACL 防止重载 `STATUS_OBJECT_NAME_COLLISION`），由 `CtrlWorkerThreadRoutine` 响应 `MK_CTRL_CMD_CONNECT / DISCONNECT / PING` 并自动回收异常退出 R3 进程残留会话；
   - R3 在 `Global\MsNetEpMux_7F2A` Mutex 下写入动态 SipHash24 Token、`DRV_USER_PAYLOAD_ANCHOR`、`VirtualAlloc` 地址与 4 组匿名自复位 `Wake/Done` `PKEVENT` 句柄完成跨环建连，内核通过 `KeStackAttachProcess` MDL 锁定与 `ObReferenceObjectByHandle(*ExEventObjectType)` 绑定后立即擦除 R3 锚点；
   - `MainDrv` 删除全部 `DeviceObject`/符号链接/分发例程及 Shadow Win32 SSDT 窗口置顶扫描，新增 10 项 `MachenikeString.h` Zero-IAT API 哈希。`dumpbin /imports` 实证 `Release|x64` 与 `Debug|x64` `i225v.sys` 均为 **0 IAT 导入**。
2. **4-Lane 独立内核 Worker 线程 + Spin/Event 混合门铃**：
   - 为每条 Lane 启动独立 `LaneWorkerThreadRoutine`（与 `LeechCoreEngine` SeqLock L1/L2 页表缓存天然并发安全），4 缓存行隔离 `MK_SHM_LANE_CTRL`（新增 `WorkerState`/`WaiterState` 与全局头 `DriverState`/`DriverBootId`）；
   - R3 对微延迟读/发键先短期自旋，跨窗时置位 `WaiterState` 等待内核触发 `DoneEvent`，且周期检查 `DriverState == MK_DRV_STATE_STOPPED` 自动退避。
3. **Lane2 阻塞/长按兼容与输入设备秒级释放**：
   - `SendKey(HoldMs)` 与 `SendMouse(CLICK)` 全量迁移至 Lane2 SHM（通过 `MK_SHM_FLAG_NEED_DONE_EVT` 同步等待完成）；
   - 新增 `MK_SHM_OP_CLOSE_INPUT_DEVICE (11)` 与 `KeyboardInput::AbortPendingWaits()`（`KeSetEvent(&s_InputAbortEvent)` 秒级唤醒睡眠等待），释放 `s_KbdTargets`/`s_MouTargets` 引用确保 `DriverUnload` 无阻。
4. **R3+SHM 置顶迁回与 Loader 同步**：
   - 窗口置顶与激活迁移至 R3（`SetWindowPos` + `AttachThreadInput` + SHM 非注入 `VK_MENU` ALT 解锁）；`loader`、`VtLoader`、`ScmLoader` 全面切换至 `ShmClient` 无 IOCTL 链路。

## 3. 验证与红线
- `MSBuild` 编译 `Machenike.sln` (`Debug|x64` 与 `Release|x64`)：`i225v.sys` 与 `loader.exe` 0 警告 0 错误通过并完成测试签名；
- `dumpbin /imports` 验证 `bin\Release\i225v.sys` 与 `bin\Debug\i225v.sys` 导入表均完全为空；
- 活跃代码中严禁重建 `\Device\MsNetEndpoint` 或调用 `DeviceIoControl` 与驱动通信。
