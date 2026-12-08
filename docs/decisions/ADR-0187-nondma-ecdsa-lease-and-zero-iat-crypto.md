# ADR-0187: 非 DMA 模式主机驱动 ECDSA-P256 租约票据校验与纯 C 零 IAT 密码原语

- **状态**: 已采纳
- **日期**: 2026-12-01
- **涉及组件**: `Core/Common.h`, `Security/Utils.h`, `Security/CryptoPrimitives.cpp`, `Security/DrvSecurity.h/.cpp`, `Core/DriverCore.cpp`

---

## 一、 背景与问题

在 USB / ETH / TCP / UDP 等非 DMA 传输模式下，宿主加载器与客户端会通过 `DRV_BOOT_CONFIG_EX` 启动主机驱动并下发会话密钥。若主机驱动仅校验本地派生 Token 或静态密钥，攻击者在获取一次合法鉴权载荷后可能通过伪造/重放旧启动参数长期免鉴权复用主机驱动（DMA 模式不启动主机驱动，仅非 DMA 模式涉及此风险）。

同时受限于 **ADR-0001** 零新增 IAT 铁律，主机驱动严禁静态链接 `ksecdd.lib` / `cng.lib` 等外部密码库。

---

## 二、 架构决策

1. **零 IAT 纯 C 密码原语 (`Security/CryptoPrimitives.cpp` + `Security/Utils.h`)**
   - 实现无任何外部依赖的纯 C `Utils::Sha256` 与 NIST P-256 `Utils::VerifyServerEcdsaP256`。
   - 内置与服务端 `keySaleSystem` (`EncryptUtilsService.php`) 及 `AntiCrackDrv` 加载器一致的 ECDSA-P256 公钥。

2. **非 DMA 租约票据结构 (`Core/Common.h`)**
   - 定义 `DRV_LEASE_MAGIC` 与 `DRV_LEASE_TICKET_DATA`（包含 `Magic`、`DurationSec`、`SessionDrvKey[16]`、`EcdsaSig[64]` 等），并嵌入 `DRV_BOOT_CONFIG_EX::LeaseTicket`。

3. **签发校验与单调时钟租约门禁 (`Security/DrvSecurity.cpp` + `Core/DriverCore.cpp`)**
   - `DriverCore::ApplyBootConfigAndStart` 在 `pCfgEx->LeaseTicket.Magic == DRV_LEASE_MAGIC` 时调用 `DrvSecurity::VerifyAndApplyLeaseTicket(UserVar, &pCfgEx->LeaseTicket, pCfgEx->CardKey)`；验签或绑定校验失败立即上报异常并返回 `STATUS_ACCESS_DENIED`。
   - **2026-12 强化（防跨卡与重放攻击）**：`VerifyAndApplyLeaseTicket` 强制校验 `Version == 2`、`0 < DurationSec <= 3600`、比对 `Utils::Sha256(CardKey)[0..15] == Ticket->CardKeyHash`、并结合 `KeQuerySystemTime()` 验证 `IssueTs` 在有效 Unix 时间窗内 (`[IssueTs - 600s, IssueTs + DurationSec + 1800s]`)；同步清理 `CryptoPrimitives.cpp` 中的无效死常量 `_unused_p256_marker`。
   - 验签通过后覆盖 `UserVar->SipHashKey` 为票据携带的 `SessionDrvKey`，并记录 `KeQueryInterruptTime()` 单调起始时间与 `DurationSec`。
   - `DrvSecurity::ValidateToken` 每次校验均前置检查 `DrvSecurity::IsLeaseAlive()`（基于 `KeQueryInterruptTime()` 计算流逝秒数 <= `DurationSec + 120`），运行期存活判断免疫系统墙上时间回拨篡改。

---

## 三、 强制约束与负向红线

1. 严禁在 `MainDrv` 中引入 `BCrypt*` 或 `ksecdd.lib` 静态导入，密码校验必须保持零 IAT 纯 C 实现。
2. 租约过期判定严禁使用 `KeQuerySystemTime`，必须使用 `KeQueryInterruptTime()` 单调中断时钟。
3. 严禁修改 `DRV_BOOT_CONFIG` 基础头部大小（保持 `DRV_BOOT_CONFIG_EX` 尾部追加契约）。
