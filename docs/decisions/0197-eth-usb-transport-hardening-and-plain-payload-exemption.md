# ADR-0197: ETH/USB 跨端稳定性加固、并发性能优化与明文载荷显式豁免规范

- **状态**: 已采纳
- **日期**: 2026-12-09
- **关联模块**:
  - `MainDrv`: `Transport/eth_server.h/.cpp`, `Transport/TransportManager.h/.cpp`, `Transport/usb_hub.h/.c`, `Transport/usb_server.h/.c`, `Memory/RpcDispatcher.h/.cpp`
  - `LeechCore`: `leechcore/leechrpc.h`, `leechcore/leechrpcclient.c`, `leechcore/leechrpcshared.c`, `leechcore/leechcore.c`, `leechcore/leechraweth_client.c`, `leechcore/leechusb_client.c`

## 一、 背景与问题根因

在 RawEth 与 USB 两条跨机高吞吐传输链路及共享 RPC 调度层中，全链路审计暴露出多类稳定性缺陷与性能瓶颈：
1. **生命周期与并发 UAF 风险**：
   - 服务端 ETH 缺少适配器绑定引用计数、`EthServer_Stop` 与异步 `FatalTeardown` 停机排空屏障、全局 TX 在途发送排空屏障，且 `eth_server.cpp` 残留裸 `ExFreePool(pbOut)` 违背 `ADR-0034`。
   - 服务端 USB 缺少 `CancelActiveIrps` 锁保护、专用线程退出等待与 `StopEvent` 唤醒；`usb_hub.c` 存在无上限 `while(TRUE)` 等待、对象解引用顺序隐患及内核 SEH 误用（违背 `ADR-0046`）。
   - 客户端 `leechraweth_client.c` 复用全局槽位且缺关闭排空屏障；`leechusb_client.c` 缺槽位状态机与关闭排空引用计数；`leechrpcclient.c` 的 `CombineNng` 存在超时 ABA/UAF 与 `Housekeeper` 线程退出竞态。
2. **协议健壮性与流控失配**：
   - ETH 分片重组缺 `(ClientMac, dwSequence)` 联合键、重放窗口与不变量强校验；并发在飞槽与 `dwMaxChunk` 未跨端对齐；`EthSetPacketFilter` 未置 `RequestId` 导致超时取消失效。
   - USB 布尔 Pipe/Power Policy 传入 4B `ULONG` 而非 1B `UCHAR`；`UsbClient_RecvExact` 非对齐读叠加 2000 次重试放大 20s 延迟；驱动端 USB 写槽返回值未全量校验且大帧缺 12B ZLP 尾标预留；RPC `HandleReadScatter` / `BIN` 缺少逐项页大小与防 32 位回绕强校验。
3. **架构约束与边界争议**：
   - 需明确 ETH/USB 是否叠加 `ADR-0031` 载荷流加密，以及 `leechusb_client.c` 是否立即启用 `RAW_IO = TRUE` 与异步 `OVERLAPPED` 环形预读。

## 二、 架构决策与修复规范

1. **ETH/USB 显式豁免 `ADR-0031` 载荷流加密（明文载荷契约）**：
   - **决策**：ETH（Raw L2）与 USB（Bulk 直通）传输层**显式豁免 `ADR-0031` 的载荷流加密要求**，继续保持无流加密明文载荷传输，仅保留心跳强认证（`LeechRPC_VerifyHeartbeatResponseEx`，`qwKey != 0` 拒绝 24B 降级响应）与驱动级鉴权门禁（`ADR-0196`）。
   - **理由**：ETH/USB 面向点对点高吞吐物理内存读写场景，避免在 L2/Bulk 热路径引入额外密码学 CPU 开销与分片/流状态耦合风险。
2. **USB `RAW_IO` 与异步 `OVERLAPPED` 环形预读延后启用**：
   - **决策**：`leechusb_client.c` **维持 `RAW_IO = FALSE` 与同步 `WinUsb_ReadPipe`**，不在此轮切换为 `RAW_IO = TRUE` 或异步 `OVERLAPPED` 环形预读；该激进优化明确延后至当前全量稳定性修复在真机实测全通过后再分阶段评估启用。
3. **MainDrv 服务端 ETH + TransportManager 加固 (`eth_server.*`, `TransportManager.*`)**：
   - 引入 `MK_ETH_ADAPTER_BINDING` 原子引用计数 + `ReleaseEvent`、`g_StopDoneEvent`/`g_FatalTeardownDoneEvent` 停机排空屏障、全局 `cTxInFlight` + `TxDrainEvent` 发送排空屏障；`FatalTeardown` 经无锁原子 `TransportManager::NotifyModeStopped` 同步状态规避 AB-BA 死锁。
   - `ExFreePool(pbOut)` 改为 `ExFreePoolWithTag(pbOut, LC_POOL_TAG)` 恢复 Zero-IAT（`ADR-0034`）；`EthSetPacketFilter` 填充 `OidReq.RequestId`；函数指针调用采用 `(pUv->Func.KeInitializeEvent)(...)` 抑制 `Common.h` 函数式宏展开碰撞。
   - 分片重组改为 `(ClientMac, dwSequence)` 联合键 + 不可变 `cbSliceStride` + 16 项 500ms `ReplayCache`；16×64b `TxFreeBitmap` CAS 抢占全 1024 常驻槽；DPC 慢路径线性化 `FrameBuffer[1600]` 下沉 `__declspec(noinline)` 遵守 `ADR-0039` 栈深红线；`TransportManager` 补齐 `MK_SERVER_MODE_RAW_ETH` 状态与三态原子锁初始化。
4. **MainDrv 服务端 USB + 共享 RpcDispatcher 加固 (`usb_hub.*`, `usb_server.*`, `RpcDispatcher.*`)**：
   - `usb_hub.c` 移除内核 `__try/__except`（严守 `ADR-0046`），改为逐页 `IsValidKernelRange`（含 `< 0xFFFFFF0000000000ULL`）与 `Wdf01000` 基址缓存；引入 `SpinLock` 保护 `UsbHub_CancelActiveIrps`（函数指针调用加括号抑制宏展开）；为控制/写路径设置总超时与非 `SUCCESS`/`TIMEOUT` 立即取消退出；升级至 4 发送槽与 ~20µs RDTSC 有界自旋。
   - `usb_server.c` 启用 `StopEvent` + 专用线程 `ObReferenceObjectByHandle` 退出等待；预留 `USB_SERVER_SLOT_USABLE_SIZE = SLOT_SIZE - 12` 及 ZLP 尾标；检全写槽返回值并做排空/重连自愈；双槽齐挂 IN + 4 发送槽 + 256KB 流式早发。
   - `RpcDispatcher.cpp` 强化 `BIN` 与 `HandleReadScatter` 逐项 `<= PAGE_SIZE` 及防 32 位回绕校验；XPRESS 采样从真实数据区起采；`MK_TRANSPORT_CONTEXT` 常驻 `CachedScatterPtrs[256]` 零池复用。
5. **LeechCore 客户端传输层与共享 RPC 加固 (`leechusb_client.c`, `leechraweth_client.c`, `leechrpc*`, `leechcore.c`)**：
   - `leechusb_client.c` 布尔 Pipe/Power Policy 改传 1B `UCHAR` 并检返回值；废除 `UsbClient_RecvExact` 非对齐读与 2000 次重试，严格 1024B 对齐流式补齐与 Magic Resync；引入 `USB_SLOT_PACKING`/`COPYING`/`ABANDONED` 状态机与 `SRWLOCK` + 线程计数排空关闭。
   - `leechraweth_client.c` 状态由全局下沉至实例 `ctx->raweth.pClientState` 并加 `fClosing` + `cInFlight` 停靠屏障；`g_dwSeqCounter` 混入 PID/随机前缀；强验 `DstMac`/`ClientMac` 与 `ether dst` BPF；对齐并发在飞槽（总 `<=8`、`>64KB <=2`）；改短退避自旋 + `pcap_getevent` 混合等待与 60ms 片间停滞早停。
   - `leechrpcclient.c` / `leechrpcshared.c` / `leechcore.c`：`CombineNng` 增加 64 位 `qwGen` 代际号与 `ABANDONED` 状态根除 UAF/ABA；`Housekeeper` 线程同步等待退出；实例级心跳验签防 24B 降级；压缩对齐 `ADR-0191`（阈值 `0x4000`、4KB 采样、复用缓冲）；`LcWrite` 失败 `goto fail`；`LcClose` 补 `g_LcFlight` 停靠屏障；统一 `dwMaxChunk`（USB 256，RawEth 读 256 / 写 128）。

## 三、 约束与红线

- **严禁触碰底层直通与偏移表**：本轮及后续 ETH 调优不得擅改 `miniport_direct.*` 与 `NdisOffsets.h`。
- **ETH/USB 明文豁免红线**：ETH/USB 传输层严禁擅自叠加 `ADR-0031` 载荷流加密包装。
- **USB 同步读红线**：在当前改动真机实测全通过前，`leechusb_client.c` 严禁开启 `RAW_IO = TRUE` 或改写为异步 `OVERLAPPED` 环形预读。
- **内核安全红线**：`usb_hub.c` 严禁使用内核 `__try/__except`（`ADR-0046`）；`eth_server.cpp` 严禁出现裸 `ExFreePool(` 静态导入（`ADR-0034`）；所有 `->Func.Ke*` 函数指针调用若与 `Common.h` 函数式宏同名，必须使用 `(ptr->Func.KeXxx)(...)` 形式抑制宏展开。
