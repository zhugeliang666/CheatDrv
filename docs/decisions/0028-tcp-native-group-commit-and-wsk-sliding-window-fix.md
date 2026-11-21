# ADR-0028: TCP 传输层原生 WinSock2 组提交重构、WSK 滑动窗口尾部枯竭根治与常驻 IRP 超时重用

- **状态**: 已采纳 (2026-11-14 方案 A 重构：彻底废除客户端 `MicroSets` 微缓存与 Piggyback，加固同波次合批与驱动端压缩槽独占锁)
- **日期**: 2026-10-16 (更新于 2026-11-14)
- **上下文与痛点**:
  在 TCP (`nng://`) 传输模式下，运行多线程高频物理/虚拟内存读取（如 `DeltaForceVMMInterface.exe` 8 线程并发散列读）时，偶发出现线程帧数骤降 2~3 倍的周期性抖动。经全栈深度排查，定位出三大核心瓶颈：
  1. **驱动端 `FastRecvBuf` 双指针滑动窗口尾部空间枯竭与常驻 IRP 旁路风暴 (`wsk_server.c`)**：
     - 当 TCP 流出现粘包/拆包导致单轮批处理结束后仍有未消费残片（`cbRecvHead < cbRecvTail`）时，双游标不会归零而是持续向 1MB `FastRecvBuf` 尾部推进；
     - 一旦残留的半包长度 $\ge 12$ 字节（已包含 NNG 帧头但帧体尚未收全），将直接跳过 Step 1 的 `< 12` 字节循环及其内部的 `< 64KB` 归一化检查，进入 Step 2；
     - Step 2 仅当尾部可用空间 `cbAvail < FrameSize - cbValid` 时才执行 `memmove`，导致 `cbAvail` 在接近 1MB 缓冲区末端时萎缩至几 KB，引发单次大批量粘包被切碎为数十次微型 `WskReceive`；
     - 更致命的是，`WskSyncReceiveTimed` 原本限制 `if (!pTimeout && pClient->pRecvIrp)` 才使用常驻 IRP，而 Step 2 传入了 `&BodyTimeout` (`pTimeout != NULL`)，导致每次分片补齐都退化为 `WskAllocateSyncIrp`（高频动态调用 `IoAllocateIrp` + `IoFreeIrp`），引发内核池锁争用与调度抖动。
  2. **客户端 `leechnng.c` 依赖 `nng.lib` 逐包串行状态机与高频堆分配**：
     - 不同于 USB/UDP 的 64 槽位 Flat-Combining 组提交，原 `leechnng.c` 依赖第三方 `nng.lib` 的 `nng_ctx_sendmsg` / `nng_ctx_recvmsg`，每个线程请求必须经过 NNG 内部 `nni_taskq` 异步工作线程切换并逐包调用 `WSASend`，导致驱动端 `wsk_server.c` 无法在单次 `WskReceive` 中批量收割多帧，且每笔请求伴随 3~4 次动态堆分配（`nng_msg_alloc` × 2 + `LocalAlloc` × 1~2）。
  3. **单页散列读快路径漏压缩与内核压缩槽冗余锁开销 (`RpcDispatcher.cpp`)**：
     - `ReadEx<ULONG>(..., VMMDLL_FLAG_NOCACHE)` 底层转化为 `cMEMs = 1`（4096 字节整页）散列读请求，原 `cMEMs == 1` 快路径完全跳过 `LeechRPC_CompressMsg`，导致 8000 次请求在千兆网上传输 `33.76 MB` 裸数据（纯物理线耗时 ~300ms），而 R3 `leechagent` 对 `> 0x600` 响应均执行 XPRESS 压缩（降至 ~8.5 MB）；同时 `LeechRPC_CompressMsg` 内部在单通信线程架构下仍冗余调用 `ExAcquireFastMutex` / `ExReleaseFastMutex`。

- **技术决策与规范**:
  1. **驱动端 `WskSyncReceiveTimed` 全量常驻 IRP 复用 (`WskServer.cpp`)**：
     - 移除 `!pTimeout` 限制，无论是否指定超时参数，100% 复用预分配的 `pClient->pRecvIrp` 与 `pClient->pFastRecvMdl`；
     - 当 `pTimeout != NULL` 且 `KeWaitForSingleObject` 返回 `STATUS_TIMEOUT` 时，执行 `IoCancelIrp(Irp)` 并二次无限期等待 `Sync.pEvent` 完成信号，确保底层 WSK 完成例程安全退出并完全归还常驻 IRP 所有权，彻底消灭分片接收时的动态 IRP 分配。
  2. **驱动端 `FastRecvBuf` 循环首部无条件前置归一化 (`WskServer.cpp`)**：
     - 在 `while (g_WskServer.fRunning && pClient->fActive)` 的 `fIsNng` 分支首部（Step 0）以及 Step 1 / Step 2 循环内部，只要检测到 `cbRecvHead == cbRecvTail` 立即归零游标；只要尾部剩余空间 `sizeof(FastRecvBuf) - cbRecvTail < 256KB`，无论当前残片是否 $\ge 12$ 字节，无条件执行 `memmove` 将残片归一化至偏移 0，确保每次 `WskReceive` 始终拥有 $\ge 768\text{KB}$ 的充裕接收窗口。
  3. **驱动端无锁 XPRESS 压缩与单页快路径全覆盖 (`RpcDispatcher.cpp`)**：
     - 移除 `LeechRPC_CompressMsg` 内部多余的 `ExAcquireFastMutex` / `ExReleaseFastMutex`（驱动端为单传输线程串行调用）；
     - 在 `cMEMs == 1` 快路径与多页路径统一对 `pRspBin->cb >= 0x1000` (4KB) 启用无锁 XPRESS 压缩，将 4KB 单页响应压缩至 ~1KB，使 8 线程 8000 次小包压测网络载荷降低 75%。
  4. **客户端 `leechnng.c` 原生 WinSock2 + `leechrpcclient.c` 双波次跨线程散列读 RPC 合并重构，彻底剥离 `nng.lib` / `mbedtls`**：
     - 在 `leechnng.c` 中基于 `lc_winapi.h` 无导入表 WinSock2 原语直接实现 NNG SP `REQ0/REP0` 线协议（8 字节握手 `\x00SP\x00\x00\x30\x00\x00` $\leftrightarrow$ `\x00SP\x00\x00\x31\x00\x00`，以及 20 字节帧头 `[8B Big-Endian TotalLen][4B RequestId (0x80000000 | slotIdx)][8B Nonce]`）；
     - **跨线程散列读 RPC 合并器与 8 路组相联微缓存 (`LeechRPC_ReadScatter_CombineNng` & `SCATTER_MICRO_SET`)**：针对 `cValidMEMs <= 8` 的多线程小包散列读，在 `leechrpcclient.c` 层通过 16 槽位线程时间戳窗口 (`ScatterCombine_RecordThreadActivity`) 精确感知活跃并发度，结合 `128 Sets × 8 Ways` 组相联页微缓存 (`MicroSets`) 消除随机物理页 PFN 生日悖论冲突；在缓存未命中时，Leader 在栈上对波次内 `MEM_SCATTER` 执行跨线程 `qwA` 去重合并 (`uniqueMEMs`) 并通过调用方预置栈缓冲 (`pbCallerBuf`) 零 `LocalAlloc` 接收响应，解压后先批量预填 `MicroSets` 再原位分发唤醒 Follower；TCP 模式切分为两个半波全双工重叠，USB 模式保持满波 (`targetWave = peakNow`) 聚拢以对齐内核单线程半双工循环；
     - 引入 **64 槽位单轨 Flat-Combining Group Commit + 全双工 `SendLock`/`RecvLock` 流水线**：
       * **滑动窗口并发峰值水位 (`g_nng_cPeakThreads`)**：追踪 4.5ms 时间窗内的真实并发线程峰值，根除每轮结束时 `g_nng_cActiveThreads` 瞬时归零导致下一轮首个到达的 Leader 误判为单线程（`activeNow == 1`）零自旋发单包的问题；
       * **Follower `~400µs` TSC 用户态无锁自旋**：在小包低延迟场景下 100% 在用户态命中完成状态，消除 `SetEvent` / `WaitForSingleObject` 内核态上下文切换开销；
       * **单锁批收割与 Leader 平滑交接 + `NngClient_FlushReadySlots` 原子批量扣减 `cInFlightCount`**：合并收割与交接至单次 `QueueLock` 临界区内，并将已合并波次标记 (`0x40000000U`) 透传至传输层跳过二次重复自旋；
     - 从 `leechcore.vcxproj` 中彻底移除 `nng.lib;mbedcrypto.lib;mbedtls.lib;mbedx509.lib` 静态库依赖。

- **已知约束与避坑**:
  - 常驻 IRP 在带超时等待触发 `STATUS_TIMEOUT` 后，**严禁**不经 `IoCancelIrp` + `KeWaitForSingleObject(..., NULL)` 同步回收就进入下一轮 `IoReuseIrp`，否则底层异步完成时必引发 BugCheck 蓝屏；
  - 严禁仅依赖瞬时 `cActiveThreads` 判断波次聚拢目标水位，必须通过线程 ID 活跃时间窗 (`ScatterCombine_RecordThreadActivity`) 统计真实并发线程数；
  - 保持 `LeechRPC_NngThreadCleanup()` 空桩函数导出以兼容 `DllMain` (`DLL_THREAD_DETACH`) 既有调用链。

- **2026-11-14 架构纠偏：废除客户端 `MicroSets` 页微缓存与驱动端热帧压缩记忆化 (方案 A)**:
  - **根因**：长时运行后读内存返回旧缓存数据由以下四处叠加引起：
    1. `leechrpcclient.c` 中的 `SCATTER_MICRO_SET` (`MicroSets[128]`) 在长达 ~600ms (`SCATTER_MICRO_TTL_TSC = 1.8e9`) 内拦截上层实时读请求直接返回旧页数据，无视 `VMMDLL_FLAG_NOCACHE` 语义；
    2. `cPeakThreads` 超时或回落至单线程时仅修改局部变量 `peakNow` 未写回全局，导致一旦出现过多线程并发峰值便永久锁定在慢路径写入缓存的状态；
    3. `Piggyback` 热页捎带预刷新在发送 RPC 前提前将 `cReused` 重置为 1，使热页在后台被持续续期；
    4. `LeechRPC_ReadScatter_CombineNng` 中 `bSameBatch` 仅校验 `ppMEMs[0]->qwA`，导致第 0 页相同但后续页不同的批量请求跳过 `SCATTER_COMBINE_MAX_VALID_MEMS (128)` 限制并截断丢页；同时驱动端 `RpcDispatcher.cpp` 中 `LeechRPC_CompressMsg` 存在无锁热帧压缩记忆化缓冲共享竞态。
  - **修复**：
    1. **彻底移除客户端跨请求微缓存**：删除 `SCATTER_MICRO_SET`、`MicroSets`、`ScatterMicro_*` 及 Piggyback 逻辑，底层 `leechcore` 不再跨请求缓存物理页（缓存职责完全回归上层 `vmm.dll`）；
    2. **保留并加固同波次实时合批去重**：`LeechRPC_ReadScatter_CombineNng` 中 `bSameBatch` 改为遍历比对全部 `0..cMEMs-1` 的 `qwA` 与 `cb`；超时回落时同步通过 `InterlockedExchange` 更新全局 `cPeakThreads`；
    3. **加固驱动端压缩槽**：废除 `LeechRPC_CompressMsg` 的热帧记忆化缓存 (`pbMemoRaw` / `pbMemoComp`)，在 `LEECHRPC_COMPRESS_SLOT` 引入 `BusyLock` 原子占用锁保护实时 XPRESS 压缩。

- **2026-11-14 二次深度加固：消除 Nonce 短路 ABA 串包、超时退栈竞态与合并缓冲踩踏 (方案 B)**:
  - **根因**：
    1. 首轮仅以 `releaseDllNoObfus|x64` 子工程配置编译，`front_loader_ui` 等实际运行目录仍驻留带旧 `MicroSets` 的 `releaseDll|x64` (ClangCL) 副本；
    2. `leechnng.c` 接收匹配条件 `(s->qwNonce == qwRspNonce || (dwRspReqId & 0x80000000U))` 因发包恒置高位 `0x80000000U` 而恒真短路，超时复用槽位后迟到旧帧合法解密冒充新包；
    3. `leechnng.c` / `leechusb_client.c` / `leechrpcclient.c` Follower 等待超时退出未与 `QueueLock` / `RecvLock` 同步，存在 `pbCallerBuf` / `ppMEMs` 悬垂写入与计数泄漏；
    4. `LeechRPC_ReadScatter_CombineNng` 在 `bEarlyHandoff` 多波次并发下无锁轮转 4 槽静态缓冲导致覆盖污染，且失败时静默 `return TRUE` 阻断 `LeechRPC_ReadScatter_Impl` 单发兜底。
  - **修复**：
    1. `leechnng.c` 彻底移除 `|| (dwRspReqId & 0x80000000U)` 短路，强制 64 位 `qwNonce` 严格匹配；
    2. `leechnng.c` 与 `leechusb_client.c` Follower 超时退出时通过 `QueueLock`/`RecvLock` 同步清零 `pbCallerBuf` 与 `qwNonce` 并正确回收状态/计数；
    3. `leechrpcclient.c` 将合并缓冲扩展为带 `fBufInUse[8]` CAS 独占锁的 8 槽池（满载动态堆兜底），构建与回填 `ppMEMs` 通过 `slotReqStart[]` 与 `QueueLock` 防悬垂对齐，失败时正确返回 `FALSE` 触发单发重试；
    4. 以 `LeechServer.sln` (`releaseDll|x64` ClangCL) 重新编译并全量覆盖 `front_loader_ui`、`leech_vmm`、`MainDrv\bin`、`ConsoleApplication3`、`DeltaForceVMMInterface` 等 14 处运行副本（SHA-256 全部一致）。
