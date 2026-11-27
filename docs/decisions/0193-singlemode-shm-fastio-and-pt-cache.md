# ADR-0193: SingleMode 高性能共享内存 (`FastIo` + `Worker` 双模) 与双级无锁页表缓存架构

- **状态**: 已采纳（`SingleMode|x64` 与 `Release|x64` `Machenike.vcxproj` 零警告编译+`CSignTool` 签名通过，Zero-New-IAT 审计通过，已移除旧 `0x914~0x917` 兼容与冗余 `ReadVirtualMemory`）
- **日期**: 2026-11-26
- **相关文件**:
  - `Core/MachenikeString.h`
  - `Memory/LeechCoreEngine.h`, `Memory/LeechCoreEngine.cpp`
  - `SingleMode/SingleShmAbi.h`, `SingleMode/SingleShm.h`, `SingleMode/SingleShm.cpp`
  - `SingleMode/SingleMain.h`, `SingleMode/SingleMain.cpp`, `Machenike.vcxproj`
  - `../DBG_WORK/targets/MapleStory/r3_core/drv/SingleShmAbi.h`, `DrvBridge.h`, `DrvBridge.cpp`, `sensor/SceneReader.cpp`

---

## 1. 背景与痛点
此前 `SingleMode` 通过 `0x910~0x917` `METHOD_BUFFERED` IOCTL 通信存在三大性能与并发瓶颈：
1. **每次 `DeviceIoControl` 的重型 IRP / 系统缓冲池双拷贝开销**；
2. **`IOCTL_MK_READ_BATCH (0x917)` 受限于 1KB 内核栈仅能单次读取 64 项**，`SceneReader` 每帧需拆成数十次往返，且链表节点仍须逐一 `ReadMem` 串行爬行；
3. **`LcVirtToPhys` 无页表缓存**，即便单次 `ReadMem` 也要做 `4` 次 `LcPte_CopyPhysical`（PML4→PDPT→PD→PT）查表，加上 R3 `csMem_` 单锁导致 `T1 SensorLoop` 与 `T2 AsyncCollector` 相互阻塞。

---

## 2. 技术决策与架构规范

### 2.1 双级无锁 CR3 分页翻译缓存 (`LeechCoreEngine.cpp`)
- **零池化 `.bss` 2-Way 组相联表**：新增 `g_VaL1Cache`（`512×2 = 1024` 槽，32KB，**`2ms` 软 TLB 仅限只读**）与 `g_VaL2Cache`（`256×2 = 512` 槽，16KB，**`100ms` 2MB PT 基址缓存**）。
- **无锁并发与安全性**：
  - 采用与 `g_PteEngine` 同源的 **Sequence Lock + 非阻塞 `TryLock`**，读路径 0 原子写、0 自旋等待；
  - 计时读取内核只读固定页 `KUSER_SHARED_DATA->InterruptTime`（`0xFFFFF78000000008ULL`），全核单调一致且 0 Syscall；
  - **写安全闭环**：`LcWriteVirtualMemory` **严格绕过 L1**，强制实时读 PTE 校验最新物理映射（防 COW 误写旧页），并在写后立即失效对应 VPN 的 L1 槽；
  - L2 命中读 `PTE` 发现 `(pte & 1) == 0` 时立刻作废 L2/L1 槽位并重走 4 级 Walk 复核；`1GB`/`2MB` 大页按 2MB 粒度以 `Bit 63` 标识缓存在 L2；提供 `LcInvalidateCr3Cache` 应对进程切换。

### 2.2 共享内存多优先道 (`4 Lanes`) 与 `FastIoDeviceControl` 多核直通门铃
- **载体**：R3 `VirtualAlloc`（默认 `2.504MB`：`4KB` 全局头 + `Lane 0(1MB T1)` + `Lane 1(1MB T2)` + `Lane 2(256KB Ctrl)` + `Lane 3(256KB Reserve)`），驱动通过 `IOCTL_MK_SHM_REGISTER (0x918)` 用 `ProbeForWrite` + `IoAllocateMdl` + `MmProbeAndLockPages` + `MmMapLockedPagesSpecifyCache(..., MdlMappingNoExecute)` 锁定映射为不可执行内核视图；R3/R0 控制字段按 `64B` 缓存行隔离消除伪共享。
- **双模无缓冲执行引擎**：
  - **默认 `FastIoDeviceControl`（0-IRP / 0-Pool / 多核并行 / 0 额外系统线程）**：主句柄注册后，多线程各自用独立设备句柄调用 `IOCTL_MK_SHM_BIND (0x91A)` 绑定同一 `ChannelCookie`，绕过同一 `FILE_OBJECT` 的 `IopAcquireFileObjectLock` 串行锁，使 `T1` 和 `T2` 通过空负载 `IOCTL_MK_SHM_COMMIT_LANE0..3 (0x920..0x923, METHOD_NEITHER)` 在双核上真正硬件并行直入 `SingleShm_ExecuteLane`；
  - **可选 `MK_SHM_REG_FLAG_WORKER` 模式**：按需启动单系统线程（基于 `str_ExEventObjectType = 0x80B86FC0` 强校验句柄类型、`LAST_IN_BURST` 免空转自旋、并由 `PsTerminateSystemThread` 安全退出），为后续无设备/ManualMap 模式预留同源协议通道。
- **批处理与瀑布合并原语**：
  - `MK_SHM_OP_READ_BATCH` 上限扩至 **`1024`** 项（内核侧 `64` 项/窗 1KB 栈拷贝防 TOCTOU 且不超 1.5KB 内核栈红线）；
  - 新增 `MK_SHM_OP_WALK_LIST_READ`（一步爬完最多 `256` 个链表节点并顺读对象体）、`MK_SHM_OP_READ_CHAIN_BATCH`（最多 `512` 项 `1..4` 跳指针追踪读）与 `MK_SHM_OP_EXEC_VM`（激活 `LcExecBytecode`）。

---

## 3. 硬性约束与负向避坑
1. **GUI/阻塞边界与零兼容降级**：`SetWindowTopmost (0x911)` 硬依赖调用方 GUI 线程（`PsGetCurrentThreadWin32Thread() != NULL`），带 `HoldMs > 0` / `CLICK` 睡眠的输入动作保留 `0x910`/`0x912` 同步 IOCTL 通道，避免阻塞 SHM Lane 锁；**已彻底删除 `SingleMain` 旧内存读写 `IOCTL_MK_QUERY_CR3/READ_VIRTUAL_MEM/WRITE_VIRTUAL_MEM/READ_BATCH (0x914~0x917)` 及冗余静态封装 `LeechCoreEngine::ReadVirtualMemory`**，所有驱动内读内存统一收口至 `LeechCoreEngine::ReadVirtualMemoryEx(..., BypassCache = FALSE)`，`SingleShm` 与 R3 `DrvBridge` 不允许任何旧驱动兼容降级。
2. **`IRP_MJ_CLEANUP` 必须早于页表销毁解锁 MDL**：在 `IRP_MJ_CLEANUP` 立即设通道 `SHM_CH_CLOSING`、自旋等待 `InFlight == 0` 后依次 `MmUnmapLockedPages -> MmUnlockPages -> IoFreeMdl`，防止进程强杀触发 `0x76` / `0xCB` / `0x50` 蓝屏；`DriverUnload` 必须先 `SingleShm::Shutdown()` 停机排空后再调用 `LeechCoreEngine::Cleanup()`。
3. **`MACHENIKE_PFN` 偏移保护**：新增的 `str_ExEventObjectType` / `str_PsTerminateSystemThread` 通过 `UserVar->KernelBase` 动态导出解析，不插改 `Common.h` 中 `MACHENIKE_PFN` 既定顺序，确保 `DriverCore.cpp` 偏移 100% 兼容。
