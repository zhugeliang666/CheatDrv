# ADR-0195: 全栈 (R0/R3) VMProtect 3.6 加密标记、防嵌套与构建验收工程规范

- **状态**: 已采纳
- **日期**: 2026-12-01
- **关联 ADR**: [ADR-0193](0193-vmp36-auto-pack-and-kernel-safety-hardening.md), [ADR-0194](0194-cloud-compute-lease-microvm-and-encrypted-offsets.md)
- **适用范围**: `MainDrv` (R0)、`AntiCrackDrv` (R0)、`VerifyUtils` (R3 静态库)、`DeltaForceVMMInterface` / `MapleCore` (R3)

---

## 一、 背景与根因总结

在全栈引入 VMProtect 3.6.0 保护过程中，暴露出六类典型工程隐患：
1. **跨函数/跨库双层 Ultra VM 嵌套**：如 `OffsetVault::SyncFromCloud` (`Ultra`) 调用 `CloudCompute::FetchEncryptedOffsets` (`Ultra`) 及 `KeyVault::GetRuntimeMasterKey32` (`Ultra`)，触发体积指数膨胀、栈帧爆表（内核 24KB 栈溢出 `0x7F`）与极高延迟。
2. **早退漏掉 `VMProtectEnd()`**：如 `AssetLoader.cpp` 在 `VMProtectBegin*` 后直接 `return`，造成虚拟化栈状态泄漏或崩溃。
3. **MSVC `/O2` `/GL` 内联与尾复制导致 Marker 冲突**：函数被跨 TU 内联或内部存在分支拆块时，同一 `VMProtectMarker "Name"` 生成多份地址，触发 `VMProtect_Con.exe` 报错「地址已由进程使用」。
4. **VMP 块内使用 `__try/__except` 或分页节 `PAGE`**：块内 SEH 破坏异常表；R0 驱动若将 VMP 节设为 `PAGE`，在 `DISPATCH_LEVEL` 执行会引发 `0xD1`/`0x50` 蓝屏。
5. **热路径滥用 Ultra VMP**：在每帧/高频读取路径（如 `EncOff::operator ULONG()`、`MicroVm::Execute()`）挂载 `Ultra` 会导致帧率雪崩。
6. **未加壳残留导入与幽灵 Marker**：关闭加壳开关或条件编译剥离逻辑后若未同步剥离 SDK 头文件与 `.vmp` 幽灵条目，会导致目标依赖缺失的 `VMProtectSDK64.dll` / `VMProtectDDK64.sys` 无法加载或产生大量告警。

---

## 二、 架构决策与工程规范

### 1. 标记分级选型规范
| 级别 | 宏 / API | 适用场景 | 禁止场景 |
| :--- | :--- | :--- | :--- |
| **Ultra** | `VMProtectBeginUltra` | 核心鉴权、ECDSA-P256 验签、密钥分片装配、MicroVM 装载 | 热路径、含内部调用链的外层函数、含 SEH 的函数 |
| **Mutation** | `VMProtectBeginMutation` | 中低频控制面逻辑（如 `RenewCloudLease`、`FetchEncryptedOffsets`） | 每帧高频热路径 |
| **Virtualization** | `VMProtectBeginVirtualization` | 结构简单、仅需防静态反编译的例程 | 复杂循环、热路径 |
| **无标记** | 不插桩 | 每帧/微秒级热路径（`EncOff::operator ULONG()`、`MicroVm::Execute()`） | — |

### 2. 六大硬性红线
1. **严禁多层 / 跨库 Ultra 嵌套**：凡内部会调用其他带 `Ultra` 函数的例程（如 `Verify_*` 导出函数），外层不得使用 `Ultra`（必须降级为 `Mutation` 或将外部调用移到 `VMProtectBeginUltra` 之前）。
2. **严格单入口单出口**：`VMProtectBegin*` 与 `VMProtectEnd()` 之间**严禁 `return` / `goto` 提前跳出**，必须采用 `do { ... } while (false);` 收敛后再调用 `VMProtectEnd()`。
3. **防 `/O2` `/GL` 内联与块拆冲突**：带 `VMProtectBeginUltra` 的关键函数必须同时标记 **`__declspec(noinline)`**，且所有条件早退判断（如 `if (!fetched) return false;`）一律前置到 `VMProtectBeginUltra` 之前，确保保护块内为无分支直线逻辑。
4. **严禁在 VMP 块内写 `__try/__except`**：SEH 异常捕获必须外提到独立的 `__declspec(noinline)` 非 VMP 包装函数中。
5. **内核驱动非分页节铁律**：R0 驱动 `.vmp` 配置中 `VMCodeSectionName` 严禁为 `PAGE`，必须指定为非分页可执行节（如 `.ksec`）。
6. **编译开关与 `.vmp` 清洁约束**：
   - `ENABLE_AUTH == 0` 或 `ENABLE_VMP_PROTECT == 0` 时，必须同步剥离 `VMProtectSDK.h`/`VMProtectDDK.h` 宏为空操作且不链接 VMP 库；
   - 不得在 `.vmp` 工程文件保留已被源码删除或宏裁剪掉的幽灵 `VMProtectMarker`；
   - R0 驱动 `clang-cl` (`ReleaseLLVM`) 构建下，对 `__nop` pragma 做 `!defined(__clang__)` 隔离以保持 0 警告。

### 3. 自动化构建顺序与出厂验收门禁
- **流水线顺序**：`编译链接 -> VMProtect_Con.exe 加壳 -> (R0 驱动) CSignTool.exe 签名`（严禁先签名后加壳）。
- **强制验收门禁**：
  1. `dumpbin /IMPORTS <target>` 检索 `VMProtect` 必须为 **`VmpResidual = 0`**；
  2. 所有 `.sys` 驱动 `Get-AuthenticodeSignature` 必须为 **`Valid`**。
