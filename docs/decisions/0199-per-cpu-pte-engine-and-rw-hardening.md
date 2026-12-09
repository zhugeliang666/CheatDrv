# ADR-0199: Per-CPU 零锁 PTE 窗口、物理 RAM 白名单校验与驱动读写链路加固

- **状态**: 已采纳（`Machenike.sln` Release|x64 全方案 0 错误 0 警告编译通过，Zero-IAT 核查通过）
- **日期**: 2026-12-09
- **替代/演进**: 演进自 [ADR-0004](0004-pte-cache-and-cr3-hierarchical-caching.md)
- **影响范围**: `Memory/LeechCoreEngine.cpp`、`Memory/RpcDispatcher.cpp`、`Stealth/VtEngine.cpp`、`vt/VtHypervisor/vt/hypercalls.cpp`

---

## 一、 上下文与核心痛点

针对 `MainDrv` 内存读写引擎实施全链路审计，发现原有“全局 4096 槽共享 `SeqLock + TlbValidMask`”架构与 RPC/Hypercall 读写路径存在以下核心隐患与瓶颈：
1. **跨核 TLB 脏读/写脏页（P0）**：`LcPte_CopyPhysical` 慢路径处于 `PASSIVE_LEVEL` 未防切核，写路径 `__invlpg` 后若跨核迁移会覆写错误物理页；`TlbValidMask` 位图仅支持 64 核且在换核间隙可能置错核位；快路径读途中 A→B→A 迁移存在撕裂风险。
2. **缺少物理 RAM 白名单与动态 `MAXPHYADDR` 校验（P0）**：高位掩码 `0x7FFF000000000000ULL` 漏检 Bit 63；未校验目标 PA 是否属于物理 RAM 区间与真实 CPUID `0x80000008` `MAXPHYADDR`，WB 映射 MMIO/空洞可触发 `0x1A`/`0x124` 硬件蓝屏且内核 SEH 无法捕获（违背 `ADR-0046`）。
3. **句柄并发 UAF 与卸载倒序（P0）**：`RpcDispatcher.cpp` 中 `ClientList[i].cActiveRequests` 从未递增，`LeechRPC_LcHandle_Close` 排空形同虚设；`LcPteEngine_Cleanup` 在末尾才置 `fInitialized = FALSE`；`LcClose` 非原子抹除 `version` 存在 Double-Free (`0xC2`)。
4. **越界与死循环缺陷（P0/P1）**：`LC_CMD_AGENT_EXEC_BYTECODE` 32 位乘法溢出越界读；`DeviceKernel_ReadScatter` 连续突发读末页失败回退引发 $O(N^2)$ 雪崩（256 页放大 128 倍）；`MkRpc_HandleWriteScatter` 未清零 `pMEM->f` 导致静默丢写；`LcCreateEx` 每次调用 `MmGetPhysicalMemoryRanges()` 从未释放；`CR3` 未屏蔽低 12 位 PCID 且写路径未绕过 L2 大页缓存；`LC_CMD_BENCHMARK_READ_1S` 失败路径永久死循环；`BUILD_MODE_VT` 下 `VtEngine::ReadPhysicalMemory` 参数反转且 `hypercalls.cpp` 缺页分支未 `skip_instruction()` 致 vCPU 死循环。
5. **微架构瓶颈（P2/P3）**：56B `LC_PTE_SLOT` 跨缓存行伪共享、斐波那契散列 `& (N-1)` 取低位高冲突、8B 页表 Walk 走 `__movsb` + 无效 SEH 帧、全局 `LOCK XADD` 统计热点。

---

## 二、 核心技术决策与规范

1. **Per-CPU 独立零锁 System PTE 窗口（极致性能版）**：
   - 废除全局共享槽的 `Lock`、`Sequence` 与 `TlbValidMask`；保留 4096 槽（16MB System PTE）总预算，按逻辑核数（上限 `LC_PTE_MAX_CPUS = 128`，`__readgsdword(0x184)` 索引支持 >64 核）向下取 2 的幂均分每核专属窗口（每核 `>= 32` 槽，如 16 核 = 256 槽/核）。
   - `LC_PTE_SLOT` 精简后加 `DECLSPEC_CACHEALIGN`（64B 对齐）彻底消除伪共享。
   - 物理读写在 `DISPATCH_LEVEL`（`KfRaiseIrql`/`KeLowerIrql` 或 `__writecr8`，零新静态导入）下执行，禁止切核与 DPC 抢占；散列改取 Knuth 斐波那契乘法最高位 `>> (64 - SlotShift)`；连续读/写按 `LC_PTE_IRQL_BATCH_PAGES = 16` 页批量升降 IRQL 并做 `_mm_prefetch` 预取。
   - 写操作后立即降回只读属性 `LC_PTE_FLAGS_READ` 并 `__invlpg`，保持 `ADR-0004` 读写权限分离与 `NX=1`、无 Global 位红线。
2. **物理 RAM 二分白名单 + 动态 `MAXPHYADDR` + 定长小块读写**：
   - 初始化通过 `__cpuid(0x80000008)` 计算真实 `MaxPhyAddrMask`/`ReservedPhyMask`，并从 `UserVar->MmPhysicalMemoryRange`（或临时 `MmGetPhysicalMemoryRanges` 用后即释）构建合并排序后的 `LC_RAM_RANGE` 表，在热路径以 $O(\log N)$ 二分拦截非 RAM/MMIO/空洞，安全移除无效 `__try/__except` 并对 `1/2/4/8` 字节（含 4 级 Walk `LcPte_ReadQword`）采用定长寄存器直接读写。
3. **虚拟内存、Scatter 与句柄全链路加固**：
   - `LcVirtToPhysEx` 入口先 `Cr3 &= 0x0000FFFFFFFFF000ULL` 再判空，输出 `pageSpan`（4KB/2MB/1GB）加速连续大页读取；`LcWriteVirtualMemory` 强制 `BypassCache = TRUE` 实时 4 级 Walk；校验 x64 Canonical Address 与 `Va + Size` 64 位回绕；失效锁改有界自旋确保必失效；统计下沉至 Per-CPU 缓存行数组。
   - `DeviceKernel_ReadScatter` 按实际 `nRead` 推进游标根除 $O(N^2)$；`DeviceKernel_WriteScatter` 支持连续突发合并写；`MkRpc_HandleWriteScatter` 强制清零 `pMEM->f = FALSE` 并复用 `CachedScatterPtrs[256]`；激活 `cActiveRequests` 原子引用计数并排空关闭。
   - `LcClose` 改原子 `InterlockedCompareExchange` 抹除 `version`；`LcCreateEx` 消除内存池泄漏与 100 段截断；全文件 `NonPagedPool` 迁至 `NonPagedPoolNx`；`MkRpc_HandleOpen` 消除裸 `ExFreePool`。
   - `VtEngine::ReadPhysicalMemory` 修正 `Buffer/PhysAddr` 参数顺序，`hypercalls.cpp` 补齐 `host_physical_range_mapped` 校验与失败 `skip_instruction()`。

---

## 三、 已知约束与验证基线

- **缓冲区 IRQL 约束**：`LcPte_ReadPhysicalContiguous` / `WritePhysicalContiguous` / `CopyPhysical` 在内部会短时升至 `DISPATCH_LEVEL`（16 页/批），调用方传入的内核接收/发送缓冲区必须为非分页内存（`NonPagedPoolNx` / `Rx/Tx` 槽位 / 栈缓冲均满足）。
- **编译与 Zero-IAT 实证**：`Machenike.sln`（Release|x64）0 错误 0 警告全绿通过并签名；`i225v.sys` 导入表仅含 `VMProtectDDK64.sys`（`VMProtectBeginUltra`/`VMProtectEnd`），零新增 `ntoskrnl.exe` 静态导入。
