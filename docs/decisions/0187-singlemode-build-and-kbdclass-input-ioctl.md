# ADR-0187: SingleMode 独立精简编译模式与驱动级键盘输入 IOCTL 契约

- **状态**: 已采纳（编译与实机验证通过）
- **日期**: 2026-11-15
- **相关文件**:
  - `Machenike.sln`, `Machenike.vcxproj`, `Machenike.vcxproj.filters`
  - `Main.cpp`, `SingleMode/SingleMain.h`, `SingleMode/SingleMain.cpp`
  - `Input/KeyboardInput.h`, `Input/KeyboardInput.cpp`
  - `loader/main.cpp`

## 1. 背景与决策
为支持仅包含 **驱动加载模式判定（ManualMap / NormalSCM） + VT 框架开启 + 加载器内存锚点扫描 + IO 控制码分发** 的轻量化测试/运行形态，新增 `SingleMode|x64` 编译配置（宏 `SINGLE_MODE=1`，输出至 `bin\SingleMode\mswsk.sys`），保留 `Main.cpp` 作为统一 `DriverEntry` 入口并按 `#ifdef SINGLE_MODE` 路由至 `SingleMain::Initialize`，排除所有传输层、监控引擎与异常上报模块。

## 2. 驱动级按键 IOCTL 契约与关键避坑
1. **IOCTL 协议**:
   - 控制码：`IOCTL_MK_SEND_KEY = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)`
   - 载荷：`MK_KEY_INPUT_REQ`（16 字节对齐），支持 `MK_KEY_FLAG_MAKE` / `BREAK` / `E0` / `E1` / `CLICK`、`ModifierMask`（组合键）与 `HoldMs`（长按）。
2. **多会话与远程桌面（RDP）键盘设备定位**:
   - **坑点**：在 RDP 远程桌面会话中，`\Driver\Kbdhid` 关联的 `kbdclass` 设备仅服务于断开的物理控制台会话，而当前活动 RDP 会话对应 `\Driver\kbdclass` 链表中未被 `Kbdhid` 认领的 `kbdclass[0]`；此外多个会话均可能同时挂起 `IRP_MJ_READ`，若逐次扫描首个挂起 `IRP` 设备会导致 `Make` 与 `Break` 分裂到不同设备。
   - **方案**：全量枚举 `\Driver\Kbdhid` / `\Driver\i8042prt` / `\Driver\Termdd` 匹配 `(ClassDevObj, KeyboardClassServiceCallback)` 后，追加 `\Driver\kbdclass` 链表剩余设备；`UnitId == 0xFFFF` 时向所有已解析设备广播（非活动会话队列丢弃，无重复输入）。
3. **长按连发（Typematic Repeat）**:
   - `kbdclass` 不自动生成长按连发数据包；`MK_KEY_FLAG_CLICK` + `HoldMs > 250ms` 时，首帧 `MAKE` 后等待 `250ms` 首次延迟，随后每 `33ms` 注入一次主键 `MAKE` 直至 `HoldMs` 到期再发 `BREAK`。
