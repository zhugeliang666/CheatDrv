# ADR-0190: SingleMode 批量分散虚拟内存读取 `IOCTL_MK_READ_BATCH (0x917)` 契约

- **状态**: 已采纳（`SingleMode|x64` 0 警告 0 错误编译通过）
- **日期**: 2026-11-19
- **相关文件**:
  - `SingleMode/SingleMain.h`, `SingleMode/SingleMain.cpp`
  - `../DBG_WORK/targets/MapleStory/r3_core/DrvBridge.h`, `DrvBridge.cpp`, `MapleCore.cpp`

---

## 1. 背景与决策
每帧采集角色/怪物/掉落状态包含大量离散指针（`BoxedInt`、`BoxedDouble`、`CVecCtrl` 等），若逐字段调用 `0x915` 会产生数百次 R3↔R0 切换。为此在 `SingleMode` 新增 `IOCTL_MK_READ_BATCH (0x917)` 批量分散读原语，一次系统调用最多合并读取 64 段虚拟内存。

## 2. 技术契约与安全红线
1. **内核栈严禁溢出**：限制 `MK_MAX_BATCH_ITEMS = 64`（`64 * 16B = 1KB`），严格控制在 `1.5KB` 内核栈安全阈值内，且零内核池分配。
2. **缓冲区布局 (`METHOD_BUFFERED`)**：
   - 输入：`MK_READ_BATCH_REQ { Cr3, Pid, Count, Reserved }` 紧跟 `Count` 个 `MK_BATCH_ITEM { Va, Size, Reserved }`（单项 `Size` 限定 `1..4096`，总和 `<= 1MB`）。
   - 输出：先拷贝请求头与条目数组至栈上后，前 `Count * 4` 字节写入每项状态（`1=成功, 0=失败`），紧跟按顺序平铺的 `Size` 字节读取结果（失败项清零占位）。
3. **R3 自动分片与向下兼容**：`DrvBridge::ReadBatch` 自动按 64 项分片发送，并在旧版驱动不支持 `0x917` 时平滑回退逐项 `ReadMem`。
