# ADR-0196: 驱动鉴权租约硬化、扩展配置边界校验与生命周期原子门禁规范

- **状态**: 已采纳
- **日期**: 2026-12-08
- **关联模块**: `Core/Common.h`, `Security/DrvSecurity.h/.cpp`, `Security/PayloadDecryptor.cpp`, `Core/DriverCore.cpp`, `Memory/RpcDispatcher.cpp`, `Transport/wsk_server.c`, `Transport/udp_server.c`, `Transport/usb_server.c`

## 一、 背景与问题根因

在全链路开启 `ENABLE_AUTH` 与非 DMA 租约鉴权后，驱动端仍存在多处可被绕过或触发竞态崩溃的安全缺口：
1. **租约与时间窗宽松/可绕过**：`VerifyAndApplyLeaseTicket` 仅在 `nowUnix > 1700000000ULL` 时才检查时间窗且容差高达 `+1800s/-600s`；未记录内核不可篡改单调时钟起点（`KeQueryInterruptTime`），且 `ApplyBootConfigAndStart` 仅在 `Magic == DRV_LEASE_MAGIC` 时才验签，未携带票据即可跳过；ManualMap 分支未校验扩展配置标志位即强转为 `DRV_BOOT_CONFIG_EX`（980B），存在越界读与租约绕过风险。
2. **挑战应答与密钥/状态并发漏洞**：`VerifyAndRefreshChallenge` 允许 `qwClientResponse == 0` 直接重置握手；失败无熔断计数；`SetAuthStateInvariant`/`VerifyAuthStateInvariant` 无版本号同步存在并发读撕裂；`InitTextIntegrity` 使用非原子布尔量。
3. **用户态指针与传输/RPC 降级风险**：`PayloadDecryptor.cpp` 缺少严格 `IsValidUserRange` 边界与 `e_lfanew`/节表/PEB 校验；`wsk_server.c` 非 `\0SP\0` 握手未拒绝、`FastCrypt` 前未校验零密钥；`RpcDispatcher.cpp` 与 `usb_server.c` 异常上报日志泄露完整 `SessionCryptKey`；`DispatchCreate`/`DriverUnload` 存在设备对象/符号链接 Double-Delete 竞态。

## 二、 架构决策与修复规范

1. **启动配置与扩展边界强校验 (`Core/Common.h`, `Core/DriverCore.cpp`)**：
   - 在 `DRV_BOOT_FLAG_*` 新增 `DRV_BOOT_FLAG_EXTENDED_CONFIG (0x00000004)`，保持 `DRV_BOOT_CONFIG` (36B) 与 `DRV_BOOT_CONFIG_EX` (980B) 结构体偏移完全不变。
   - ManualMap 分支仅当 `(Flags & DRV_BOOT_FLAG_EXTENDED_CONFIG) != 0` 时才强转为 `PDRV_BOOT_CONFIG_EX` 读取扩展字段；`ENABLE_AUTH=1` 下未携带合法扩展配置或租约验签失败立即拒绝启动并卸载；上线后补齐 `StartBackgroundEngines`。
   - `ApplyBootConfigAndStart` 在 `ENABLE_AUTH=1` 下无条件执行 `VerifyAndApplyLeaseTicket`；`IOCTL_MK_START_TRANSPORT` 在 `ENABLE_AUTH=1` 下直接返回 `STATUS_ACCESS_DENIED`。
   - 密钥派生优先取 `SessionToken[0..7]`（保持与预编译 `leechcore` 客户端 `NngFastCrypt` 100% 互通），仅当全 16 字节非零且前 8 字节为 0 时以 `Utils::SipHash24` 兜底；`ENABLE_AUTH=1` 下 `dynamicKey == 0` 拒绝激活；所有扩展字符串拷贝后强制末字节置 `'\0'`。
2. **原子租约、挑战熔断与 Seqlock/单次初始化 (`Security/DrvSecurity.h/.cpp`)**：
   - 新增 `s_LeaseVerified`、`s_LeaseStartInterruptTime` (`KeQueryInterruptTime()`)、`s_LeaseDurationSec` 与 `IsLeaseVerified()`/`IsLeaseAlive()`；`ValidateToken` 前置校验租约未过期（已建立的 RPC 会话仅检查 `IsLeaseVerified()`，不在运行满 300s 后踢掉会话）。
   - `VerifyAndApplyLeaseTicket` 强制拒绝 `sysSec <= kNtToUnixDiffSec` 或 `nowUnix < 1700000000ULL`，防溢出差值比较收紧至 `120ULL`，验签通过后原子记录单调启动时间并置位 `s_LeaseVerified=1`。
   - `VerifyAndRefreshChallenge` 移除 `qwClientResponse == 0` 旁路，新增 `s_ChallengeFailCount`（>=3 次熔断 `SetSessionCryptKey(0)` 并重置状态）；`SetAuthStateInvariant`/`VerifyAuthStateInvariant` 引入 `s_AuthInvariantSeq` seqlock；`InitTextIntegrity` 改为 `s_IntegrityState (0->1->2)` 原子单次初始化。
3. **用户态扫描边界与生命周期防重入 (`Security/PayloadDecryptor.cpp`, `Core/DriverCore.cpp`)**：
   - 新增 `IsValidUserRange(ptr, len)`，在 `ScanModuleSectionsForAnchor` 与 `PEB->Ldr` 遍历中对 DOS/NT/Section 头、节区范围与链表节点严格校验后解引用。
   - `DispatchCreate`/`DriverUnload` 引入 `s_DeviceActivated` 单次激活闸门与 `s_SymbolicLinkCreatedFlag`，通过 `InterlockedExchange` / `InterlockedExchangePointer` 原子领取后删除设备与符号链接，根除 Double-Delete。
4. **RPC/传输层门禁与密钥脱敏 (`Memory/RpcDispatcher.cpp`, `Transport/*.c`)**：
   - `ENABLE_AUTH=1` 下：`MkRpc_DispatchCommandEx` 前置校验 `GetSessionCryptKey() != 0 && IsLeaseVerified()`；`MkRpc_HandleHeartbeat` 禁止非 `LEECHRPC_MSG_HEARTBEAT`；`wsk_server.c` 非 `\0SP\0` 握手直接拒绝，`wsk_server.c`/`udp_server.c` 调用 `FastCrypt` 前检查零密钥。
   - 移除 `DrvSecurity.cpp`、`RpcDispatcher.cpp`、`usb_server.c` 日志与异常上报中的完整 64 位会话密钥明文输出。

## 三、 约束与红线

- **Zero IAT**：严禁引入静态导入或 `ksecdd.lib`/`cng.lib`（`KeQueryInterruptTime` 为 WDK 内联读取 `SharedUserData`）。
- **客户端互通红线**：`SessionCryptKey` 必须保持与客户端 `SessionToken[0..7]` 一致，且不得在运行期因 300s 租约到期中断已建立的 RPC 会话。
- **VMP/OLLVM 约束**：单入口单出口、零嵌套 VMP、不新增超大栈帧。
