# ADR-0188: `MouClass` 驱动级鼠标注入 IOCTL 与窗口置顶同步激活前台契约

- **状态**: 已采纳（`SingleMode|x64` 零警告编译通过，C#/内核结构体 ABI 实测对齐）
- **日期**: 2026-11-15
- **相关文件**:
  - `Input/KeyboardInput.h`, `Input/KeyboardInput.cpp`
  - `SingleMode/SingleMain.cpp`
  - `../DBG_WORK/targets/MapleStory.exe/scripts/drv_key.py`

---

## 1. 背景与决策

1. **鼠标注入需求**：此前 `MainDrv` 仅在 `SingleMode` 实现了键盘输入 `IOCTL_MK_SEND_KEY (0x910)`，缺少驱动级鼠标移动与点击 IOCTL；应用层使用 `user32!SendInput` 发送鼠标事件会携带 `LLMHF_INJECTED` 标志，在反作弊环境下存在可疑检测风险。
2. **窗口置顶前台激活需求**：此前 `IOCTL_MK_SET_WINDOW_TOPMOST (0x911)` 仅在应用层显式传入 `MK_WND_FLAG_FOREGROUND` 时才调用 `NtUserCallHwndLock`，置顶操作本身默认不激活前台窗口。

---

## 2. 技术方案与契约

1. **新增 `IOCTL_MK_SEND_MOUSE` (`CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)`, `0x00222448`)**：
   - 抽取共享内部辅助 `FindModuleRangeBySubstr` 与 `ResolveInputClassTargets`，与 `kbdclass` 共用同一套多设备 + RDP 兼容枚举逻辑：扫描 `\Driver\Mouhid`、`\Driver\i8042prt`、`\Driver\Termdd` 设备扩展，匹配 `\Driver\MouClass` 设备与 `MouseClassServiceCallback`，并补全 `\Driver\MouClass` 剩余链表节点（支持 `UnitId == 0xFFFF` 全量广播）。
   - 载荷 `MK_MOUSE_INPUT_REQ`（`#pragma pack(push, 8)`，24 字节）：支持 `MK_MOUSE_MOVE_ABSOLUTE | MK_MOUSE_VIRTUAL_DESKTOP (0x0003)` 归一化坐标（`0..65535`）与 `MK_MOUSE_FLAG_CLICK (0x8000)` 组合动作（绝对移动 -> 10ms -> 左键按下 -> `HoldMs`（默认 25ms）-> 左键弹起）。
   - **IRQL 约束**：回调注入在 `KfRaiseIrql(DISPATCH_LEVEL)` / `KeLowerIrql` 内执行，所有 `DelayMilliseconds` 均在 `PASSIVE_LEVEL` 执行。
2. **增强 `IOCTL_MK_SET_WINDOW_TOPMOST` (`0x00222444`)**：
   - 新增 `MK_WND_FLAG_NOACTIVATE (0x0008)`；当请求包含 `MK_WND_FLAG_TOPMOST` 且未携带 `MK_WND_FLAG_NOACTIVATE`（同时 `SyscallCallHwndLock != 0`）时，置顶后自动调用 `NtUserCallHwndLock(hWnd, HwndLockRoutine)` 将目标窗口设为前台激活窗口。
3. **应用层 `drv_key.py` 迁移（`OK12:DRV`）**：
   - 键盘 `SendKey`、鼠标 `ClickClientOffset`/`ClickClientPos` 均迁移至 `MainDrv` (`\\?\GLOBALROOT\Device\MsNetEndpoint`) `DeviceIoControl`，`Activate` 动态提取本机 `win32u.dll` 系统调用号与 `user32!SetForegroundWindow` 例程号并调用驱动置顶激活；若驱动未加载则拒绝静默回退到带 `INJECTED` 的 `SendInput`。
