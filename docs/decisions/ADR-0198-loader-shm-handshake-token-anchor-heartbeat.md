# ADR-0198: 修复 `loader.exe` 零 IOCTL 4-Lane SHM 握手失败（Token 公式、Anchor 防消除与首轮心跳）

- **状态**: 已采纳
- **日期**: 2026-11-28
- **涉及模块**: `MainDrv/loader/loader_common.h` / `MainDrv/loader/shm_client.h` / `MainDrv/loader/main.cpp`

---

## 1. 根因分析

1. **`CalcToken` 截断公式不一致导致 `STATUS_ACCESS_DENIED (0xC0000022)`**：
   - 内核 [Auth.cpp](file:///E:/Project/Drv/MainDrv/Security/Auth.cpp) `Auth::CalcToken` 使用 `SipHash24(...) & 0xFFFFFFFFULL`，而 [loader_common.h](file:///E:/Project/Drv/MainDrv/loader/loader_common.h) 误写为 `h ^ (h >> 32)`，导致 `Auth::ValidateDynamicToken` 必然失败。
2. **`g_UserAnchor` 缺少 `volatile` 约束**：
   - [loader_common.h](file:///E:/Project/Drv/MainDrv/loader/loader_common.h) 中 `static DRV_USER_PAYLOAD_ANCHOR g_UserAnchor` 仅写不读，Release `/O2` 下存在被死存储消除风险。
3. **缺少建连后首轮 `MK_SHM_OP_AUTH_HEARTBEAT`**：
   - 内核建连后会复位 `s_HeartbeatOk = 0`，未先发 `MK_SHM_OP_AUTH_HEARTBEAT` 直接调 `QueryCr3` 会被拒绝。

---

## 2. 修复方案

1. [loader_common.h](file:///E:/Project/Drv/MainDrv/loader/loader_common.h)：`CalcToken` 统一改为 `(uint32_t)(h & 0xFFFFFFFFULL)`；`g_UserAnchor` 改为 `volatile` 并通过 `volatile uint8_t*` + `MemoryBarrier()` 写入。
2. [shm_client.h](file:///E:/Project/Drv/MainDrv/loader/shm_client.h)：新增 `ShmClient::AuthHeartbeat`（`MK_SHM_OP_AUTH_HEARTBEAT`）与详细 `CONNECT` 失败诊断日志。
3. [main.cpp](file:///E:/Project/Drv/MainDrv/loader/main.cpp)：在 `VerifyShmHandshake` 与 `RunShmDiagnosticsTest` 调用 `QueryCr3` 前先执行 `ShmClient::AuthHeartbeat`。

---

## 3. 实测验证

- `loader.exe --non-interactive`：`Kernel service 'i225v' successfully started via SCM!`，`Zero-IOCTL 4-Lane handshake verified (PID=24224, CR3=0x53F80000, Base=0x7FF71ACA0000, MZ=0x5A4D, Walk=21us)`。
- `loader.exe --unload`：正常停止并移除 `i225v` 服务。
