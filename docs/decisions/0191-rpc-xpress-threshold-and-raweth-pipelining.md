# ADR-0191: RPC XPRESS 压缩阈值提升、早期采样门禁与全协议（RawEth/TCP/USB）并发流水线分层

- **状态**: 已采纳
- **日期**: 2026-11-21
- **相关文件**:
  - `Memory/RpcDispatcher.cpp`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechraweth_client.c`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechrpcclient.c`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechnng.c`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechusb_client.c`

---

## 1. 问题根因与性能实证
1. **小载荷与中等离散页 XPRESS 负收益**：`MkRpc_HandleReadScatter` 原先对 `cb >= 0x1000` (4KB) 即强制调用 `LeechRPC_CompressMsg`，且 `0x10000` (64KB) 以下跳过了高熵预采样。在 1Gbps RawEth/WSK 上，4KB~12KB 数据包压缩几乎不能减少以太网物理帧数，却在双端引入大量 XPRESS 编解码 CPU 开销。
2. **RawEth 同地址合批退化 (`328.69 MB/s -> 69.07 MB/s`) 与小包 8 线程串行化 (`2464 ms / 8000`)**：
   - 将 RawEth 盲目纳入 `bEarlyHandoff = TRUE` 撕裂了 `CombineNng` 对 8 线程同地址大块读（`Mode 1`, 100 页）的 `bSameBatch` 8 合 1 去重，把单 Worker 驱动和千兆网塞爆成 8 倍冗余回包；
   - `leechraweth_client.c` 使用 `pcap_sendqueue_transmit` 引发多次堆分配，Follower 线程调用 `WaitForSingleObject(hEvent, 2)` 在无 `timeBeginPeriod(1)` 进程中触发 15.6ms 内核时钟睡死，且每次收到 1400B 切片均加解 `RxLock`；
   - 8 线程读取互异单页 (`cValidMEMs == 1`) 落入 `CombineNng` 后被同步栅栏与 `220,000` 周期自旋串行化。

## 2. 核心决策与约束
1. **驱动端 XPRESS 阈值与快速采样收敛 (`RpcDispatcher.cpp`)**：
   - `LeechRPC_CompressMsg` 及 `MkRpc_HandleReadScatter` 最小压缩阈值统一由 `0x1000` 提升至 `0x4000` (16KB)，`< 16KB` 零锁定直传；
   - 高熵预采样门槛由 `0x10000` 下探至 `0x4000`，对 4KB 样本预压缩收益 `< 15%`（非全零状态 `0x00000117`）时直接跳过整包压缩。
2. **客户端并发分层与 Zero-Stall 多协议引擎 (`leechrpcclient.c`, `leechraweth_client.c`)**：
   - `leechrpcclient.c`（RawEth 与 TCP/NNG 对齐）：
     - `bEarlyHandoff = (ctx->fIsProtoNng && g_ScatterCombine.cQueued > 0)`：TCP 仅在队列仍有溢出待发波次时提前唤醒下一 Leader 走全双工，队列已抽空时保持当前 Leader 护栏与 `bSameBatch` 8 合 1 去重（防止多线程同页大块读裂变成多个并发重复 Leader）；RawEth 始终禁用 `bEarlyHandoff`；
     - `bTrackSmallScatter` 统一将 `ctx->fIsProtoNng` 与 `ctx->fIsProtoRawEth` 仅限于 `cValidMEMs > 2 && cValidMEMs <= SCATTER_COMBINE_MAX_VALID_MEMS` 进入 `CombineNng`，对 `<= 2` 页多线程高频并发读直接绕过上层 `QueueLock` + `220,000` 周期自旋闸门，直入底层 64 槽 (`leechnng.c`) / 16 槽 (`leechraweth_client.c`) 全双工流水线；
     - **USB (`ctx->fIsProtoUsb`) 契约保持不变（遵循 ADR-0026）**：保持全范围 (`cValidMEMs <= SCATTER_COMBINE_MAX_VALID_MEMS`) 进入 `CombineNng` 将多页小读合并为单次 32KB Bulk 传输，维持单管线完成后 `UsbClient_HandoffLeader` 与 `RAW_IO` 关闭策略（审计确认 `leechnng.c` 与 `leechusb_client.c` 均无 `Sleep`/`2ms` 等待陷阱，TCP 已配 `TCP_NODELAY` + 4MB 窗口）。
   - `leechraweth_client.c`：移除 `pcap_sendqueue_*`，恢复栈缓冲直连 `pcap_sendpacket`；`EthClient_DispatchRxPacket` 通过单消费者 `g_EthRxReaderBusy` 与 `CAS(State: 1 -> 4 DISPATCHING)` 消除逐包 `RxLock` 及超时 UAF；Reader 完成自身槽位后排空缓冲最多 64 帧并用 `EthClient_WakeNextPendingWaiter` 交棒；Follower 先做 400 次 `_mm_pause` 自旋，未果后按真实剩余超时 `WaitForSingleObject(hEvent, rem)`，彻底禁绝 `2ms` 假超时触发 15.6ms 时钟睡死与 `Sleep(1)`。
3. **关联未改动边界 (`vmm.dll`)**：
   - 全模块离散读 (`VMMDLL_Scatter_ExecuteRead(..., VMMDLL_FLAG_NOCACHE)`) 若命中 DLL 冷区 Prototype PTE，`vmm/mm/mm_win.c:1403` (`MmWinX64_Prototype`) 与 `mm_vad.c` 默认仍透传 `VMM_FLAG_NOCACHE` 引发 `vmm.dll` 内部串行逐页 RPC。该部分位于 `vmm` 模块，独立评估。
