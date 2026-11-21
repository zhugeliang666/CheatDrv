# ADR-0185: 传输层全模式（ETH / USB / TCP-WSK）微架构性能优化闭环

- **状态**: 已采纳
- **日期**: 2026-11-21
- **关联模块**: `Transport/eth_server.h`, `Transport/eth_server.cpp`, `Transport/usb_hub.h`, `Transport/usb_hub.c`, `Transport/usb_server.h`, `Transport/usb_server.c`, `Transport/wsk_server.h`, `Transport/wsk_server.c`
- **关联 ADR**: ADR-0009, ADR-0010, ADR-0020, ADR-0021, ADR-0026, ADR-0095, ADR-0154, ADR-0183

---

## 1. 背景与问题

在既有零线程、零链表与 DirectOut 架构下，三种传输通道在高频散列读（如 256 页 1MB 读取与小包连续轮询）场景仍存在以下微架构瓶颈：

1. **ETH (NDIS 6.30 Direct Miniport)**：
   - `MK_ETH_SERVER_MAX_PACKET_SIZE` 仅为 `1024*1024`（1MB），导致 256 页（1MB 载荷 + ~10.3KB 描述符头）散列读溢出 DirectOut 退化为大池分配与二次拷贝；
   - 发送热路径每个 1480B 分片动态调用 `NdisAllocateNetBufferAndNetBufferList` / `NdisFreeNetBufferList`，且每批发送间硬插入 `KeStallExecutionProcessor(2)` 死等并引入 HAL 开销；
   - 接收端单槽 `fProcessing` 导致 Worker 执行 `DispatchCommandEx` 期间 DPC 丢弃新到达请求；
   - Worker 固定 `2500000` 次空转在 `LOW_REALTIME_PRIORITY` 下抢占游戏渲染核 CPU。
2. **USB (USBHUB3 / xHCI 穿透)**：
   - 接收端为单槽同步阻塞读（`UsbHub_BulkReadFast`），CPU 执行 `MkRpc_DispatchCommandEx` 期间 xHCI IN 端点无在飞 IRP，产生收发气泡；
   - 出现半包残片（`cbRemain > 0`）时回退至动态 `IoAllocateMdl` + `IoAllocateIrp`；
   - 每次收发对 136B URB 执行 `RtlZeroMemory` 全量重建；完成例程 `IO_NO_INCREMENT` 与默认线程优先级导致调度尾延迟抖动。
3. **TCP (WSK)**：
   - 完成例程使用 `IO_NO_INCREMENT`，且 `WskSyncReceiveTimed` 遇 `STATUS_PENDING` 立即陷入 `KeWaitForSingleObject` 睡眠与上下文切换；
   - `WskNngFastCrypt` 为标量单路 64 位 XOR；`WskServerThread` 运行在普通优先级。

---

## 2. 架构决策

### 2.1 ETH 模式（`eth_server.h` / `eth_server.cpp`）
- **100% DirectOut 对齐**：`MK_ETH_SERVER_MAX_PACKET_SIZE` 扩容至 `0x110000`（1MB + 64KB，与 ADR-0021 对齐）。
- **零 NBL 分配常驻发送池**：`MK_ETH_TX_POOL_COUNT` 扩至 `1024`，`MK_ETH_SEND_BATCH_SIZE` 扩至 `32`；初始化时为每个 `MK_ETH_TX_SLOT` 预分配绑定 `pMdl` 的常驻 `pNbl`，发送热路径仅重置 NBL/NB 长度与偏移字段，完成回调仅原子归还 `fInUse = 0`，不再调用 `NdisFreeNetBufferList`；移除批间 `KeStallExecutionProcessor(2)`。
- **8 槽分级并发接收队列**：`MK_ETH_RX_SLOTS` 扩至 `8`（`RxSlots[0..1]` 为 `0x110000` 大包槽，`RxSlots[2..7]` 为 `64KB` 请求槽），小请求优先落小槽，仅在存在 `>50ms` 僵尸槽时才淘汰，彻底根除 8 线程并发散射读下的接收槽踩踏与重传超时。
- **RDTSC 有界自适应自旋**：废除固定 `2500000` 次自旋，改为基于 RDTSC 周期的有界自旋（活跃窗口 ~120µs / 空闲 ~15µs），兼顾极低尾延迟与避免饿死游戏线程。

### 2.4 离散物理页直读与 XPRESS 压缩热路径（`LeechCoreEngine.cpp` / `RpcDispatcher.cpp`）
- **PTE 缓存扩容 4 倍 + 慢路径原子锁减半**：`LC_PTE_SLOT_COUNT` 由 `1024` 扩至 `4096`（0 额外物理内存开销），大幅降低多核离散页与页表页哈希碰撞；慢路径在持有 `slot->Lock` 且 `Sequence` 变奇数后以普通写 + `_ReadWriteBarrier()` 替代 4 条冗余 `LOCK` 总线锁指令。
- **高熵离散页 XPRESS 快速采样跳过**：`LeechRPC_CompressMsg` 对 `>= 64KB` 大响应先采样压缩数据区 `8KB`，若压缩率 `< 10%` 立即跳过全包压缩原文直发，避免不可压缩离散页阻塞单线程压缩管线，同时完整保留连续低熵内存的高压缩比带宽优势。

### 2.2 USB 模式（`usb_hub.h/.c` / `usb_server.h/.c`）
- **双缓冲异步预挂接接收**：将单接收 IRP 升级为 `g_HubRecvSlots[2]`（`HUB_IO_SLOT`），新增 `UsbHub_BulkReadAsync` / `UsbHub_WaitReadSlot` / `UsbHub_CancelReadSlots`；`UsbServer_WorkerThread` 等待当前槽位完成后立即将对侧槽位预挂接至 USBHUB3 IN 端点，实现 xHCI DMA 与 CPU RPC 100% 重叠。
- **独立残片拼接缓冲（严守 ADR-0020）**：分配两个无头物理页接收槽 `pRecvBufSlot[0..1]`（恒从偏移 0 投递静态 MDL）与独立 `pRecvStitchBuf`，99.9% 无残片路径零拷贝直通，跨包残片统一在 `pRecvStitchBuf` 拼接，彻底消除半包动态 MDL/IRP 分配。
- **URB 模板预初始化与调度提优**：`UsbHub_Init` 一次性填充 4 个槽位（2 读 + 2 写）的 URB 不变字段，热路径仅刷新 `Status/UsbdFlags/Length/MDL/Buf/UrbLink`；`UsbHub_SyncCompletionRoutine` 升级为 `IO_NETWORK_INCREMENT`；`UsbServer_WorkerThread` 入口通过 `UserVar->Func.KeSetPriorityThread` 提升至 `LOW_REALTIME_PRIORITY`。

### 2.3 TCP / WSK 模式（`wsk_server.h` / `wsk_server.c`）
- **唤醒提优与自适应有界短自旋**：`WskSyncCompletionRoutine` 升级为 `IO_NETWORK_INCREMENT`，并在 `KeSetEvent` 之后最后执行 `InterlockedExchange(&pSync->Completed, 1)`（Release 语义，彻底杜绝栈上 `WSK_SYNC_CONTEXT` UAF）；`WskSyncReceiveTimed` 在活跃突发窗口（~10ms）内先执行 ~20µs RDTSC 有界自旋，命中则免睡眠直返；`WskWaitForIrp` 与 `WskSyncReceiveTimed` 睡眠分支返回前均同步等待 `Completed != 0`。
- **4 路展开纯整数加密与线程提优**：`WskNngFastCrypt` 升级为纯整数 4 路 64 位展开 XOR（32B/轮，零 FPU/XMM 依赖）；`WskServerThread` 提升至 `LOW_REALTIME_PRIORITY`。

---

## 3. 约束与演进红线

1. **Zero IAT 铁律**：所有新增内核调用（如 `KeSetPriorityThread`）必须经由 `UserVar->Func.*` 动态表调用，编译产物 `mswsk.sys` 导入表必须为空（`Imports: []`）。
2. **ADR-0020 铁律**：`UsbHub_BulkReadAsync` 强制校验 `pBuf == MmGetMdlVirtualAddress(pMdl)`，严禁向静态 MDL 传入非零偏移。
3. **WSK 栈上 `Sync` 生命周期铁律**：`WskSyncCompletionRoutine` 必须先 `KeSetEvent` 再 `InterlockedExchange(&pSync->Completed, 1)`，且所有栈上 `WSK_SYNC_CONTEXT` 等待方在退出栈帧前必须确认 `Completed != 0`。
4. **USB 槽位清理铁律**：瞬态错误重置管道、热插拔断开及线程退出前，必须调用 `UsbHub_CancelReadSlots` 与 `UsbHub_WaitWriteSlot` 排空所有在飞 IRP。
