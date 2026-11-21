#pragma once
#include "Common.h"

#define IOCTL_MK_SEND_KEY           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_SET_WINDOW_TOPMOST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_SEND_MOUSE         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_CLOSE_INPUT_DEVICE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x913, METHOD_BUFFERED, FILE_ANY_ACCESS)

// 窗口置顶/激活控制标志
#define MK_WND_FLAG_TOPMOST    0x0001 // 置顶 (HWND_TOPMOST)，未设置 NOACTIVATE 时同步设为前台窗口
#define MK_WND_FLAG_NOTOPMOST  0x0002 // 取消置顶 (HWND_NOTOPMOST)
#define MK_WND_FLAG_FOREGROUND 0x0004 // 设为前台激活窗口 (NtUserCallHwndLock)
#define MK_WND_FLAG_NOACTIVATE 0x0008 // 仅置顶不激活前台窗口

// 鼠标标志（与 Windows MOUSE_INPUT_DATA 对齐）
#define MK_MOUSE_MOVE_RELATIVE    0x0000
#define MK_MOUSE_MOVE_ABSOLUTE    0x0001
#define MK_MOUSE_VIRTUAL_DESKTOP  0x0002
#define MK_MOUSE_LEFT_DOWN        0x0001
#define MK_MOUSE_LEFT_UP          0x0002
#define MK_MOUSE_RIGHT_DOWN       0x0004
#define MK_MOUSE_RIGHT_UP         0x0008
#define MK_MOUSE_MIDDLE_DOWN      0x0010
#define MK_MOUSE_MIDDLE_UP        0x0020
#define MK_MOUSE_FLAG_CLICK       0x8000 // 自动发送移动(若有坐标) -> 左键按下 -> [HoldMs] -> 左键弹起

// 硬件标准标志（低位直接透传至 KEYBOARD_INPUT_DATA.Flags）
#define MK_KEY_FLAG_MAKE  0x0000
#define MK_KEY_FLAG_BREAK 0x0001
#define MK_KEY_FLAG_E0    0x0002
#define MK_KEY_FLAG_E1    0x0004

// 动作组合标志（高位控制）
#define MK_KEY_FLAG_CLICK 0x8000 // 自动发送按下(Make) -> [可选延时 HoldMs] -> 弹起(Break)

// 修饰键组合掩码（可与 MakeCode 组合，例如 Ctrl+C、Alt+Tab 等）
#define MK_KEY_MOD_LCTRL  0x01
#define MK_KEY_MOD_LSHIFT 0x02
#define MK_KEY_MOD_LALT   0x04
#define MK_KEY_MOD_LWIN   0x08
#define MK_KEY_MOD_RCTRL  0x10
#define MK_KEY_MOD_RSHIFT 0x20
#define MK_KEY_MOD_RALT   0x40
#define MK_KEY_MOD_RWIN   0x80

#pragma pack(push, 8)
typedef struct _MK_KEY_INPUT_REQ
{
    USHORT MakeCode;         // 硬件扫描码 (ScanCode, 如 0x1E='A')
    USHORT Flags;            // MK_KEY_FLAG_* 组合标志
    USHORT UnitId;           // 键盘单元索引 (默认 0)
    UCHAR  ModifierMask;     // MK_KEY_MOD_* 修饰键组合掩码 (0=无修饰键)
    UCHAR  Reserved;
    ULONG  HoldMs;           // 长按持续时间(ms): 配合 MK_KEY_FLAG_CLICK 使用，0 表示无额外延时
    ULONG  ExtraInformation; // 附加信息 (默认 0)
} MK_KEY_INPUT_REQ, *PMK_KEY_INPUT_REQ;

typedef struct _MK_SET_WINDOW_TOPMOST_REQ
{
    ULONG64 hWnd;                // 目标窗口句柄
    ULONG   Flags;               // MK_WND_FLAG_*
    ULONG   SyscallSetWindowPos; // win32u!NtUserSetWindowPos 系统调用号 (如 0x1024)
    ULONG   SyscallCallHwndLock; // win32u!NtUserCallHwndLock 系统调用号 (如 0x1021)
    ULONG   HwndLockRoutine;     // user32!SetForegroundWindow 传入的 edx 子功能号 (如 0x70)
} MK_SET_WINDOW_TOPMOST_REQ, *PMK_SET_WINDOW_TOPMOST_REQ;

typedef struct _MK_MOUSE_INPUT_REQ
{
    LONG   LastX;            // 相对增量或绝对归一化坐标 (0..65535)
    LONG   LastY;            // 相对增量或绝对归一化坐标 (0..65535)
    USHORT Flags;            // MK_MOUSE_MOVE_*
    USHORT ButtonFlags;      // MK_MOUSE_LEFT_* / MK_MOUSE_FLAG_CLICK
    USHORT ButtonData;       // 滚轮数据
    USHORT UnitId;           // 鼠标单元索引 (0xFFFF = 广播至全部鼠标设备)
    ULONG  HoldMs;           // 点击保持毫秒数 (配合 MK_MOUSE_FLAG_CLICK 使用，0 则默认 25ms)
    ULONG  ExtraInformation; // 附加信息 (默认 0)
} MK_MOUSE_INPUT_REQ, *PMK_MOUSE_INPUT_REQ;
#pragma pack(pop)

class KeyboardInput
{
  public:
    static NTSTATUS SendKey(_In_ const MK_KEY_INPUT_REQ *pReq);
    static NTSTATUS SendMouse(_In_ const MK_MOUSE_INPUT_REQ *pReq);
    static NTSTATUS SetWindowTopmost(_In_ const MK_SET_WINDOW_TOPMOST_REQ *pReq);
    static NTSTATUS CloseDevice();
};
