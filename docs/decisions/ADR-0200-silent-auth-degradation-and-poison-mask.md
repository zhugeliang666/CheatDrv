# ADR-0200: 鉴权失效/心跳超时静默降级与无分支毒化掩码架构

- **状态**: 已采纳 (Accepted，编译与 Zero-IAT 核验通过)
- **日期**: 2026-11-28
- **关联模块**: `Security/Auth.h`, `Core/Shm.cpp`

## 1. 背景与反逆向驱动
- 此前 `ExecuteLaneRequest` 在 `Auth::FastVerifySession` 失败（含 60s 心跳超时、未过首轮心跳、Cookie/PID 异常）时显式返回 `STATUS_ACCESS_DENIED (0xC0000022)`，逆向者可直观看到拦截点并通过单点跳转 Patch 绕过。

## 2. 决策内容与实现
1. **无分支动态毒化掩码 (`Auth::GetSilentPoisonMask`)**:
   - 废除返回布尔值的 `FastVerifySession`，改为纯位运算汇总 4 项会话不变量（`s_AuthInvariantA ^ s_AuthInvariantB`、`OwnerPid`、`ChannelCookie`、`s_HeartbeatOk`、60s 心跳时间窗），正常时返回 `0ULL`，任一失效时无分支返回非零动态 64 位熵字（`maskAll & entropy`）。
2. **业务 Op 静默假成功 (`STATUS_SUCCESS`) 降级矩阵**:
   - **`QUERY_CR3`**: 返回被 `(authPoison & ~0xFFFULL)` 异或污染的页目录基址且 `STATUS_SUCCESS`，不更新会话目标缓存；
   - **`READ_VIRT`**: 照常回填 `outBytes = localReq.Size` 与 `STATUS_SUCCESS`，载荷填充 `FillPoisonNoise` 伪随机字节流；
   - **`READ_BATCH` / `READ_CHAIN_BATCH`**: **`okArr[i]` 全置 `1` 伪装全部命中**，数据区填充动态噪声，`outBytes`/`val0` 对齐返回 `STATUS_SUCCESS`；
   - **`WALK_LIST_READ`**: 返回 `nodeCount = 0, outBytes = 0, STATUS_SUCCESS`；
   - **`WRITE_VIRT` / `EXEC_VM`**: 跳过实际写内存与字节码执行，直接返回 `STATUS_SUCCESS`（`val0=0, val1=0`）；
   - **`SEND_KEY_NOWAIT` / `SEND_MOUSE_NOWAIT` / `SET_WINDOW_TOPMOST`**: 跳过内核回调注入与 Win32k APC 置顶，直接返回 `STATUS_SUCCESS`（功能空转无效）。
3. **心跳自愈与合法告警保留**:
   - `MK_SHM_OP_AUTH_HEARTBEAT` 仍保留严格 `STATUS_ACCESS_DENIED` 校验；休眠等偶发超时在合法客户端下轮携带正确 `'C2D!'` 心跳刷新 `s_LastHeartbeat100ns` 后，`authPoison` 自动归 `0ULL` 恢复。

## 3. 验证结果
- `MSBuild` `Machenike.sln` (`Release|x64` 与 `Debug|x64`) 0 错误编译并签名通过；
- `dumpbin /imports bin\Release\i225v.sys` 保持 Zero-IAT（除日志宏 `_vsnprintf`/`DbgPrintEx` 外无新增导入）；
- `python convert_bom.py` BOM 规范化通过。
