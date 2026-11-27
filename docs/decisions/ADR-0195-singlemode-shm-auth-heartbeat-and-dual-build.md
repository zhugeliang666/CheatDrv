# ADR-0195: SingleMode 零新增 IOCTL 共享内存双向挑战心跳与句柄鉴权架构

- **状态**: 已采纳 (Accepted)
- **日期**: 2026-11-28
- **关联模块**: `SingleMode/SingleAuth.{h,cpp}`, `SingleMode/SingleMain.cpp`, `SingleMode/SingleShm.cpp`, `SingleMode/SingleShmAbi.h`, `Machenike.vcxproj`

## 1. 背景与决策驱动
- `SingleMode` 驱动此前在 `Machenike.vcxproj` 下排除 `DrvSecurity.cpp`（因强依赖 `DriverCore`/`TransportManager`/`ExceptionReporter`），导致 `SingleMain::DispatchCreate` 与 `SingleShm` 缺少强句柄鉴权与周期性活体心跳校验；
- 按要求：**双向密码学挑战应答心跳严禁新增 IOCTL**，必须完全通过 `SingleShm` 共享内存通道复用既有 4-Lane 门铃完成。

## 2. 核心架构方案
1. **双端 ABI 扩展（零新增 IOCTL）**：
   - 在 `SingleShmAbi.h`（驱动与 `r3_core` 1:1 同步）`MK_SHM_OP` 新增 `MK_SHM_OP_AUTH_HEARTBEAT = 10`；
   - 新增 `MK_SHM_AUTH_HEARTBEAT_REQ { MK_U64 ClientChallenge; MK_U64 ClientResponse; }` 放入 `Req.Inline[64]`，响应复用 `Rsp.Val0 (DriverChallenge)`、`Rsp.Val1 (DriverResponse)`、`Rsp.OutBytes (AuthFlags)`。
2. **纯静态零耦合内核鉴权模块 `SingleAuth`（ADR-0030 / ADR-0034 合规）**：
   - **动态 Token + 内存锚点**：`NO_AUTH == 0` 时，`DispatchCreate` 强制校验 30 秒时间步 SipHash-2-4 动态 Token 与同 PID；主控制句柄通过 `DrvSecurity::ScanAndDecryptUserPayload` 解密 `DRV_BOOT_CONFIG_EX` 派生 64-bit `s_SessionCryptKey` 并立即 `RtlSecureZeroMemory` 阅后即焚清零用户态锚点；同进程后续 4 条 Lane 辅助句柄通过 `AuthorizeAuxHandle` 验证主控会话已激活且同 PID 后放行；
   - **FsContext2 凭据隔离**：授权混淆凭据写入 `FileObject->FsContext2`，绝不冲突 `SingleShm` 使用的 `FileObject->FsContext`；
   - **FastIo 零退化热路径**：`FastIoDeviceControl` 入口仅做 `< 5ns` 无锁 `FastCheckAuthorized`（`FsContext2` 凭据 + 代数同余不变量）；`ExecuteLaneRequest` 在业务 Op 前置检验 `FastVerifySession()`（60 秒超时熔断 + 首轮未心跳阻断业务 Op）；
   - **SHM 双向挑战与防篡改**：`HandleShmHeartbeat` 校验 SipHash-2-4 双向角色应答（`C2D!` / `D2C!`）、`(__readdr(7) & 0xFF) == 0` 硬件断点自检与自身 64B `Adler32` 代码完整性；异常即原子置零并销毁会话密钥；
   - **ChannelCookie 与 Bind 跨进程防窃取**：`HandleRegisterIoctl` 使用 SipHash-2-4 生成高熵不可预测 `Cookie`；`HandleBindIoctl` 强校验 `matched->OwnerProc == IoGetCurrentProcess()`。
3. **双态编译隔离 (`Machenike.vcxproj`)**：
   - 默认 `SingleMode|x64`（`NO_AUTH=0`）输出至 `bin\SingleMode\i225v.sys`，强制开启全部五重鉴权；
   - 传 `/p:SingleNoAuth=1`（`NO_AUTH=1`）输出至 `bin\SingleModeDebug\i225v.sys`，用于开发免鉴权调试。

## 3. 验证与红线
- `dumpbin /imports` 验证 `SingleMode`（`NO_AUTH=0`）与 `SingleModeDebug`（`NO_AUTH=1`）均 0 新增 `ntoskrnl.exe` 静态导入，0 编译警告；
- 严禁覆盖 `FileObject->FsContext`，鉴权标签必须存于 `FileObject->FsContext2`。
