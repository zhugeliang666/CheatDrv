# ADR-0194: `loader` 项目接入 `SingleMode` 编译配置与 4-Lane SHM / `FastIo` 通信同步

- **状态**: 已采纳（全配置编译与 `/W4` 零新增警告验证通过）
- **日期**: 2026-11-26
- **相关文件**:
  - `loader/single_shm_client.h`, `loader/loader_common.h`, `loader/main.cpp`
  - `loader/loader.vcxproj`, `loader/loader.vcxproj.filters`, `loader/loader.sln`, `loader/build.bat`
  - `Machenike.sln`, `SingleMode/SingleShmAbi.h`

## 1. 背景与决策
为使 `loader` 与 `SingleMode` 驱动在 [ADR-0193](0193-singlemode-shm-fastio-and-pt-cache.md) 确立的 **4-Lane 共享内存 + 多句柄 `FastIo` + 双级页表缓存** 协议彻底对齐（驱动侧已移除旧 `0x900` 传输启动与 `0x914~0x917` 内存 IOCTL），为 `loader` 增加独立的 `SingleMode|x64` 编译与运行模式，并同步重构设备打开、加载握手及输入/诊断测试通信路径。

## 2. 架构与通信契约变更
1. **构建配置与方案联动**:
   - `loader.vcxproj` 新增 `SingleMode|x64` 配置：输出目录 `$(ProjectDir)..\bin\SingleMode\`，预处理器定义 `SINGLE_MODE=1`，保留 `/W4` 警告级别；全部配置（`Debug|x64`、`Release|x64`、`SingleMode|x64`）纳入 `$(ProjectDir)..\SingleMode` 以共享 `SingleShmAbi.h`。
   - `Machenike.sln` 将 `SingleMode|{x64,ARM64}` 映射至 `loader` 的 `SingleMode|x64`；`loader/build.bat` 新增 `singlemode` / `single` 构建参数。
   - `loader_common.h` 在 `SINGLE_MODE` 宏激活时默认关闭 `ENABLE_TRANSPORT_MODES=0` 与 `ENABLE_VT_FRAMEWORK=0`，并修正 `ENABLE_VT_FRAMEWORK` 预处理分支嵌套闭合边界。
2. **R3 纯静态 SHM 客户端（`SingleShmClient` + POD `MK_LOADER_SHM_CTX`）**:
   - 遵循纯静态类零虚表/零动态容器约束，封装 `OpenRawDevice()`、`Open()`（`VirtualAlloc` 申请 4-Lane 连续页并发送 `IOCTL_MK_SHM_REGISTER (0x920)` + 对全部 4 个通道逐一 `CreateFileW` 后发送 `IOCTL_MK_SHM_BIND (0x923)` 绑定每核独立的 `FastIo` 门铃句柄，任一通道绑定失败立即反注册并清理退出）、`Close()`、`Commit()`（`IOCTL_MK_SHM_COMMIT_LANE (0x922)`）、`QueryCr3()`、`ReadVirt()`、`WriteVirt()`、`ReadBatch()`、`ReadChainBatch()`、`SendKeyNoWait()`、`SendMouseNoWait()` 与 `QueryStats()`。
3. **`loader` 业务流程与零降级约束**:
   - **设备打开分流（`OpenTargetDriverDevice`）**: `SingleMode` 下跳过旧锚点拼接与 `Token` 前置逻辑，直接打开 `MK_LOADER_DEVICE_NAME`；`Release` 非单驱动模式保留既有兼容分支以服务标准/VT 形态。
   - **SCM 加载与强握手门禁**: 启用 `SingleMode`（`SINGLE_MODE=1` 编译或 `--single` / `-s` 参数 / 交互菜单选择）时，向 `LoadDrvWskViaSCM(..., nullptr, nullptr)` 传空引导配置以跳过 `ActivateDriverTransport`，并在驱动启动后立即执行 `VerifySingleModeShmHandshake`（验证 4-Lane SHM + `QueryCr3` + `ReadVirt` 旁路缓存校源自签名 `MZ=0x5A4D`）；握手失败即停止并移除 `i225v` 服务，严禁回退旧协议。
   - **无等待输入与诊断自检**: `RunKeyboardInputTest` 对即时无阻塞按键（`HoldMs == 0 && !(Flags & MK_KEY_FLAG_CLICK)`）直走 `SingleShmClient::SendKeyNoWait`（`Lane2 FastIo`），保留 `CLICK`/`HoldMs > 0` 走 `IOCTL_MK_SEND_KEY (0x910)`；`RunShmDiagnosticsTest`（`--test-shm [pid]` / 交互菜单）覆盖 `QueryCr3`、旁路与 L1/L2 缓存读写校验、写后 L1 失效检测、`ReadBatch`、3 跳 `ReadChainBatch` 及 `SendMouseNoWait`。

## 3. 后置校验结论
- 全量执行 `convert_bom.py`（UTF-8 BOM + CRLF）及 `MSBuild` 5 套编译目标（`loader.sln` 的 `SingleMode|x64` / `Release|x64` / `Debug|x64`，以及 `Machenike.sln` 的 `SingleMode|x64` / `Release|x64`），均以 exit code 0 编译打包签名成功。
