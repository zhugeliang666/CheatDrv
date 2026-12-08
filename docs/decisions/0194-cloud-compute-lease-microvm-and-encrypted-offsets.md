# ADR-0194: 三层抗 Dump 云端函数计算、MicroVM 动态字节码与全量内存加密偏移表架构

- **状态**: 已采纳
- **日期**: 2026-12-01
- **关联模块**: `AntiCrackDrv` (`BuildConfig.h`, `CommonProtocol.h`, `LoaderMain.c`, `SharedMemoryBus.c`, `Watchdog.c`), `MainDrv` (`DrvSecurity.cpp`), `VerifyUtils` (`CloudCompute`, `MicroVm`, `KeyVault`, `KernelSecurityChannel`, `dllmain`), `DeltaForceVMMInterface` (`BuildConfig.h`, `OffsetVault`, `Common.h`, `Dx11Render.cpp`, `DeltaForceVMMInterface.cpp`, `VerifyExportDll.cpp`), `MapleCore` (`CoreConfig.h`, `CMakeLists.txt`, `AuthManager`, `AssetLoader`, `SdkOffsets`), `keySaleSystem` (`CloudComputeController`, `CloudComputeService`, `CloudOffsetProfileModel`, `CloudComputeFunctionModel`, `assist-settings`)

---

## 一、 背景与问题

传统本地鉴权 + 明文偏移表方案存在两个致命抗 Dump 缺口：
1. 若核心函数与偏移仅在启动时一次性解密，攻击者在进程稳定后全量 Dump 内存即可直接提取所有偏移并离线 Patch 鉴权；
2. 若驱动租约上限过长（3600s）或与云端计算密钥未绑定内核随机 Challenge，则难以防止会话重放与离线伪造。

同时，内部开发/离线调试（如 `MapleStory`、`DeltaForceVMMInterface`、`AntiCrackDrv` 免鉴权模式）需要单点 `ENABLE_AUTH` 编译开关隔离鉴权与云计算逻辑；偏移表与云计算函数也必须在 `keySaleSystem` 后台数据库可视化管理，严禁写死在服务端文件中。

---

## 二、 架构决策

1. **第一层：云端盲签短期租约闭环（300s TTL / 180s 自动续租）**
   - `AntiCrackDrv` 新增 `CMD_PULL_LEASE_NONCE` (`0x100E`)、`CMD_COMMIT_CLOUD_LEASE` (`0x100F`)、`CMD_QUERY_LEASE_STATE` (`0x1010`)；
   - `CMD_COMMIT_CLOUD_LEASE` 强制校验 `bundle->Epoch > g_CloudLeaseEpoch` 单调递增；`Watchdog.c` 每 1 秒巡检租约超时；`MainDrv` 同步将 `DurationSec` 上限收紧至 `300s`；
   - 驱动安全策略拉取迁移至 R3 `VerifyUtils/security/DriverLoader.cpp`（由 `SetBackendIP()` 注入动态后端地址，请求 `/api/driver/security/policy` 后经 `LOADER_SHARED_BOOTSTRAP` 传给 `drv_loader`），内核 `drv_loader` 零联网仅执行纯 ECDSA-P256 强验签与 Nonce 校验，彻底消除 `ALLOW_UNPINNED_DEV_TLS` / TLS 证书指纹依赖。

2. **第二层：低频敏感逻辑云端 RPC (`/api/compute/eval`)**
   - `Verify_CloudEval` 经 `login_url` + `application/x-www-form-urlencoded` + ECDH-P256 + HMAC-SHA256 + `dynamicEncrypt` 通道请求云端算子；已正式接入 `OffsetVault::SyncFromCloud()` 启动会话盐门禁（失败即静默毒化）。

3. **第三层：高频核心逻辑动态 MicroVM (`/api/compute/bytecode`)**
   - `VerifyUtils/security/MicroVm` 实现 20 指令（`0..19`）变长 64 位寄存器虚拟机，每次租约轮换通过 `s_RegisteredFuncIds` 自动同步随机置换的 32 字节 `opcodeMap` 及 `rolling_key` AES-256-GCM 加密字节码；`LoadProgram` 位于 `VMP_BEGIN_ULTRA`，热路径 `Execute()` 保持无 VMP 零开销；已正式接入 `OffsetVault::SyncFromCloud()` 与 `RotateEncryption()` 派生双缓冲偏移解码密钥。

4. **`DeltaForceVMMInterface` 全量内存加密偏移表 (`OffsetVault` + 双缓冲 `EncOff<FieldId>`)**
   - **零业务侵入**：保持 `Decrypt.cpp` 0 修改，通过 `EncOff<FieldId>` 模板运算符重载无缝替代 `DELTAFORCE_OFFSET` 与 `_Dynamic::_Offset`；
   - **双缓冲无竞态轮换**：`OffsetVault` 采用双 Bank (`g_EncOffsetTables[2]` + `g_ActiveBank` 原子切换 + `SRWLOCK` 写锁) 彻底消除 180s 轮换重加密与渲染/解密读线程之间的并发撕裂；
   - **全量拉取，禁用分阶段懒加载**：`DeltaForce_OffsetInit()` 启动时一次性拉取全量 177 槽位（150 静态 + 15 动态 + 12 诱饵 `DF_HONEYPOT_0..11`）。

5. **统一 `ENABLE_AUTH` 总控开关与硬编码离线回退**
   - `MainDrv/Core/Common.h`（原 `NO_AUTH`/`ENABLE_NO_AUTH`/`NOAUTH` 统一重构为正向开关 `ENABLE_AUTH`，`BUILD_MODE_VT` 自动置 `0`；`DrvSecurity::VerifyAndApplyLeaseTicket` 与 `IsLeaseAlive` 同步支持 `!ENABLE_AUTH` 放行）、`AntiCrackDrv/BuildConfig.h`、`DeltaForceVMMInterface/BuildConfig.h` 统一使用 `#ifndef ENABLE_AUTH / #define ENABLE_AUTH 1`；
   - 当 `ENABLE_AUTH == 0` 时：跳过云端鉴权、跳过 `VerifySecurityDriverPipeline`、`frontend_init_kernel_security` 与 `GetEffectiveSessionCryptKey` 远程密钥依赖、跳过心跳/租约熔断、`OffsetVault::LoadHardcodedDefaults()` 直接写入完整硬编码偏移明文数组；
   - `MapleStory` (`CoreConfig.h`) 设为 **`#define ENABLE_AUTH 0`**，`CMakeLists.txt` 条件剥离 `verify.lib` 与 VMP 依赖；同步修复 `AssetLoader.cpp` 早退分支漏调用 `VMProtectEnd()` 的问题。

6. **`keySaleSystem` 后台数据库化与辅助设置管理界面**
   - 新增迁移 `2026_12_01_000001_create_cloud_compute_tables.php`（`cloud_offset_profiles`、`cloud_compute_functions`）；
   - `CloudComputeService` 实现严格对齐客户端的 MicroVM 变长字节码编译器/模拟试跑器（16-bit 分块 `add64`/`sub64`/`mul64`/`neg64` 精确模 $2^{64}$ 整数运算，零 `float` 精度退化；`getOffsetArray` 按显式 `slot` 索引映射）与安全 Eval 算子引擎；
   - `CloudComputeController` 校验 `136` 字节 `DRV_LEASE_TICKET` 与 `252` 字节 `CLOUD_LEASE_BUNDLE`，在 `validateCardAndHwid()` 严格拒绝已封禁/已删除卡密并兼容 `DateTimeInterface`/时间戳过期字段，保存偏移方案强制查重 `slot`；
   - 修复 `EncryptUtilsService::verifyAntiReplayAndSign`（30s -> 120s）、`dynamicEncrypt`（`random_bytes(4)` 消除前导零短截断）与 `CheatService::issueDriverLeaseTicketHex`（900s -> 300s）；
   - `frontend/src/pages/admin/assist-settings/` 新增 `CloudOffsetsTab.tsx`（含 C++ 偏移批量导入）与 `CloudFunctionsTab.tsx`（含在线编译试跑），全部敏感写/测操作前置调用 `useSecurityStore().requireSecurityPwd()`。

7. **深度复查并发与 VMP 嵌套加固**
   - `VerifyUtils/security/CloudCompute.cpp`：`RenewCloudLease()` 新增 `s_LeaseRenewMu` 互斥锁与 10 秒防抖窗口，彻底消除并发拉取 `CMD_PULL_LEASE_NONCE` 覆盖 `g_CloudLeaseNonce` 引发内核自毒化；静态断言锁死 `DRV_LEASE_TICKET == 136B`、`CLOUD_LEASE_BUNDLE == 252B`；
   - 消除 `OffsetVault::SyncFromCloud()` 与 `CloudCompute::FetchEncryptedOffsets()` / `KeyVault::GetRuntimeMasterKey32()` 的双层 Ultra VMP 嵌套（`FetchEncryptedOffsets` 降级为 `VMP_BEGIN_MUTATION`，`SyncFromCloud` 仅包裹本地双缓冲加密提交）。

---

## 三、 工程红线与约束

1. 严禁修改 `DeltaForceVMMInterface/Decrypt.cpp` 业务逻辑；
2. 严禁对偏移表使用分阶段懒加载；
3. 严禁在热路径（`EncOff::operator ULONG()`、`MicroVm::Execute()`）添加 Ultra VMP，且 VMP 标记必须单入口单出口、零嵌套。
