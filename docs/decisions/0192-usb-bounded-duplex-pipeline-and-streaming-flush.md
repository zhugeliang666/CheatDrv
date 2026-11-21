# ADR-0192: USB 有界全双工流水线、小包直通跳过 XPRESS 与驱动端流式早发冲刷

- **状态**: 已采纳（Phase 1 + Phase 2 落地，Phase 3 `RAW_IO`/环形异步 IN 视实测评估）
- **日期**: 2026-11-21
- **关联 ADR**: [ADR-0020](0020-usb-transport-full-duplex-pipeline-and-micro-coalescing.md), [ADR-0026](0026-usb-single-pipeline-and-zlp-avoidance-trailer.md), [ADR-0154](0154-usb-readpipe-1024b-alignment-and-stall-recovery.md), [ADR-0185](0185-transport-layer-eth-usb-wsk-performance-overhaul.md), [ADR-0191](0191-rpc-xpress-threshold-and-raweth-pipelining.md)
- **相关文件**:
  - `Transport/usb_server.h`, `Transport/usb_server.c`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechrpcclient.c`
  - `../FrameWork/LeechFrameWork/leech_vmm/leechCore/leechcore/leechusb_client.c`

---

## 1. 背景与性能瓶颈实证

在完成 ETH 与 TCP 并发链路重构后，USB 3.0 SuperSpeed 模式基准测试（`161.85 Ops/s` / `63.22 MB/s` @ 400KB 100-page 散射，`1898 ms / 8000` @ 8 线程 `WorkerThread`）明显落后于 TCP/ETH，原因如下：

1. **客户端半双工停等 + `896KB` 单批上限将 8 线程切成 4 轮串行往返**：
   - `MAX_BATCH_EST_RSP = 0xE0000` (896 KB) 每次最多仅容 2 个 100 页请求（`~826 KB`），且 `leechusb_client.c` 严禁在 `WinUsb_ReadPipe` 收包前调用 `UsbClient_HandoffLeader`，8 线程被迫串行停等 4 个往返（`4 * ~12.3 ms ≈ 49.32 ms` 均值延迟），驱动双槽 `g_HubRecvSlots[2]` / `g_HubSendSlots[2]`（合计 `2.125 MB`）无任何波次重叠。
2. **小包（`WorkerThread`）二次串行门控与 32KB 误入 XPRESS 压缩负优化**：
   - TCP 与 RawEth 已对 `cValidMEMs <= 2` 旁路 `CombineNng`，唯独 USB 仍强行合并 8 线程单页读：既白白承受 `CombineNng` 锁与 `220,000` 周期自旋，又将 8 笔 `4KB` 响应合并成 `32KB (> 0x4000 门槛)` 触发驱动端 XPRESS 采样与加解压开销。
3. **驱动端攒满 1MB 才启动发送**：
   - `usb_server.c` 仅在整槽 `USB_SERVER_SLOT_SIZE` (`0x110000`) 溢出或批次循环彻底结束时才调用 `UsbHub_BulkWriteAsync`，多请求批次在计算后半批物理页读取期间 USB 发送通道空等。

---

## 2. 核心架构决策

### 2.1 Phase 1：客户端有界全双工信用流水线与小包直通（不动 `vmm.dll`）
1. **有界双波次全双工流控（物理免疫 ADR-0026 双槽死锁）**：
   - 保持严格单轨 `g_usb_group.Slots[0..63]`（严禁恢复曾引发吞包的 `fLargeReq` 独立旁路），在 `USB_GROUP_COMMIT` 新增原子计数器 `cInFlightWaves`（上限 `USB_MAX_INFLIGHT_WAVES = 2`）与 `cbInFlightEstRsp`（上限 `USB_MAX_INFLIGHT_EST_RSP = 0x1E0000` / 1.875 MB < 驱动双槽容积 `0x220000`）；
   - 将单批 `MAX_BATCH_EST_RSP` 调整为 `0xF0000` (960 KB < 单槽 `0x110000`)，`MAX_BATCH_SEND_BYTES` 放宽至 `65536`；
   - Leader 在 `SendRaw` 离开 `SendLock` 后，若当前 `cInFlightWaves < 2 && cbInFlightEstRsp < 0x1E0000` 则立即提前 `UsbClient_HandoffLeader` 送出 Wave B，使 Host OUT 发包、驱动计算与 Host IN 回包全双工重叠；超水位时保留持棒权直至 `RecvLock` 退出并释放信用（先减 `cbInFlightEstRsp` 再减 `cInFlightWaves`）后再交棒；
   - 新增 `UsbClient_CompleteInFlightSlot` 统一原子维护 `cInFlightCount`，微聚拢自旋中断判据修正为 `(cQueuedCount + cInFlightCount) >= target`，并去除 `bAlreadyCombinedWave` 的 `<= 64` 上限拦截。
2. **多协议统一旁路与 `CombineNng` 受控早交棒 (`leechrpcclient.c`)**：
   - `bTrackSmallScatter` 统一 `Nng` / `RawEth` / `Usb` 仅在 `cValidMEMs > 2 && cValidMEMs <= 256` 时进入 `CombineNng`；`<= 2` 页高频读直通 `leechusb_client.c` 64 槽打包，保持单次 OUT Bulk 发送的同时使驱动每帧 `< 16KB` 彻底跳过 XPRESS；
   - `bEarlyHandoff` 扩展为 `((ctx->fIsProtoNng || ctx->fIsProtoUsb) && g_ScatterCombine.cQueued > 0)`，防止多页异址并发波次在 `CombineNng` 上层再度串行卡死，同时保留同址波次的 `bSameBatch` 8 合 1 去重。

### 2.2 Phase 2：驱动端流式早发异步切槽冲刷 (`usb_server.h`, `usb_server.c`)
- 新增 `#define USB_SERVER_PIPELINE_FLUSH_BYTES (256 * 1024)`；
- 在 `UsbServer_WorkerThread` 帧解析循环进入下一合法帧的 `MkRpc_DispatchCommandEx` 前，当 `(g_UsbServer.fHubMode && pCurSendMdl != NULL && cbSendTotal >= USB_SERVER_PIPELINE_FLUSH_BYTES)` 时主动追加 12B ZLP-Avoidance 尾标（若 `& 0x1FF == 0`）、触发 `UsbHub_BulkWriteAsync` 并立即切至对侧发送槽 `1 - curSlot`（严格执行 `UsbHub_WaitWriteSlot` 先等后写），实现后续物理页采集与前半批 USB DMA 回传重叠。

---

## 3. 约束与红线保持
1. **ADR-0026 / ADR-0154 铁律完全保留**：单轨 `Slots[64]`、`12B` ZLP 哑元尾标、`& ~0x3FFU` 读取长度对齐及 `RAW_IO = FALSE`（当前仍存在同步变长读路径）保持不变；
2. **有界信用不变式**：任何时刻在飞波次 `<= 2` 且总预估回包 `<= 1.875MB < 2.125MB`，从容积上限杜绝双端阻塞死锁；
3. **Zero-IAT 铁律**：`usb_server.c` 改动零新增导入符号，`mswsk.sys` 导入表保持洁净。
