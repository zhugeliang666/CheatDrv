import argparse
import ctypes
from ctypes import wintypes
import sys
import time

IOCTL_MK_SEND_KEY = 0x00222440
IOCTL_MK_SET_WINDOW_TOPMOST = 0x00222444
DRV_DEVICE_PATH = r"\\?\GLOBALROOT\Device\MsNetEndpoint"

MK_KEY_FLAG_CLICK = 0x8000
MK_WND_FLAG_TOPMOST = 0x0001
MK_WND_FLAG_NOTOPMOST = 0x0002
MK_WND_FLAG_FOREGROUND = 0x0004
MK_WND_FLAG_NOACTIVATE = 0x0008

CHAR_TO_SCAN = {
    "a": 0x1E, "b": 0x30, "c": 0x2E, "d": 0x20, "e": 0x12, "f": 0x21,
    "g": 0x22, "h": 0x23, "i": 0x17, "j": 0x24, "k": 0x25, "l": 0x26,
    "m": 0x32, "n": 0x31, "o": 0x18, "p": 0x19, "q": 0x10, "r": 0x13,
    "s": 0x1F, "t": 0x14, "u": 0x16, "v": 0x2F, "w": 0x11, "x": 0x2D,
    "y": 0x15, "z": 0x2C, ",": 0x33, ".": 0x34, " ": 0x39, "\n": 0x1C,
}

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GWL_EXSTYLE = -20
WS_EX_TOPMOST = 0x00000008
SW_RESTORE = 9


class MK_KEY_INPUT_REQ(ctypes.Structure):
    _pack_ = 8
    _fields_ = [
        ("MakeCode", ctypes.c_uint16),
        ("Flags", ctypes.c_uint16),
        ("UnitId", ctypes.c_uint16),
        ("ModifierMask", ctypes.c_uint8),
        ("Reserved", ctypes.c_uint8),
        ("HoldMs", ctypes.c_uint32),
        ("ExtraInformation", ctypes.c_uint32),
    ]


class MK_SET_WINDOW_TOPMOST_REQ(ctypes.Structure):
    _pack_ = 8
    _fields_ = [
        ("hWnd", ctypes.c_uint64),
        ("Flags", ctypes.c_uint32),
        ("SyscallSetWindowPos", ctypes.c_uint32),
        ("SyscallCallHwndLock", ctypes.c_uint32),
        ("HwndLockRoutine", ctypes.c_uint32),
    ]


user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

user32.IsGUIThread.argtypes = [wintypes.BOOL]
user32.IsGUIThread.restype = wintypes.BOOL
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.FindWindowW.restype = wintypes.HWND
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsWindowVisible.restype = wintypes.BOOL
user32.IsIconic.argtypes = [wintypes.HWND]
user32.IsIconic.restype = wintypes.BOOL
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.ShowWindow.restype = wintypes.BOOL
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
user32.GetWindowLongPtrW.restype = ctypes.c_ssize_t

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
user32.EnumWindows.restype = wintypes.BOOL

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
]
kernel32.DeviceIoControl.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def find_notepad_hwnd() -> tuple[int, str] | tuple[None, None]:
    hwnd = user32.FindWindowW("Notepad", None)
    if hwnd and user32.IsWindowVisible(hwnd):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, buf, 256)
        return int(hwnd), buf.value

    found: list[tuple[int, str]] = []

    @WNDENUMPROC
    def _cb(h, _lp):
        if not user32.IsWindowVisible(h):
            return True
        buf = ctypes.create_unicode_buffer(256)
        if user32.GetWindowTextW(h, buf, 256) > 0:
            title = buf.value
            low = title.lower()
            if "notepad" in low or "记事本" in title:
                found.append((int(h), title))
                return False
        return True

    user32.EnumWindows(_cb, 0)
    return found[0] if found else (None, None)


def main() -> int:
    parser = argparse.ArgumentParser(description="通过 MainDrv IOCTL_MK_SET_WINDOW_TOPMOST 置顶并激活 Notepad")
    parser.add_argument("--unset", action="store_true", help="取消置顶 (MK_WND_FLAG_NOTOPMOST)")
    parser.add_argument("--type", dest="text", default="", help="激活后通过 IOCTL_MK_SEND_KEY 输入的文本")
    args = parser.parse_args()

    # 必须先将当前线程转为 GUI Win32Thread 并加载 win32u.dll，否则驱动返回 STATUS_INVALID_THREAD
    user32.IsGUIThread(True)
    ctypes.WinDLL("win32u", use_last_error=False)

    hwnd, title = find_notepad_hwnd()
    if not hwnd:
        print("[-] 未找到可见的 Notepad / 记事本窗口")
        return 1

    if not args.unset and user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, SW_RESTORE)

    h_dev = kernel32.CreateFileW(
        DRV_DEVICE_PATH,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if h_dev == INVALID_HANDLE_VALUE:
        print(f"[-] 打开驱动设备失败: {DRV_DEVICE_PATH} (GLE={ctypes.get_last_error()})")
        return 1

    try:
        req = MK_SET_WINDOW_TOPMOST_REQ()
        req.hWnd = hwnd
        req.Flags = MK_WND_FLAG_NOTOPMOST if args.unset else (MK_WND_FLAG_TOPMOST | MK_WND_FLAG_FOREGROUND)
        # 传 0 交由驱动从当前进程 win32u.dll / user32.dll 自动解析并缓存
        req.SyscallSetWindowPos = 0
        req.SyscallCallHwndLock = 0
        req.HwndLockRoutine = 0

        bytes_ret = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            h_dev,
            IOCTL_MK_SET_WINDOW_TOPMOST,
            ctypes.byref(req),
            ctypes.sizeof(req),
            None,
            0,
            ctypes.byref(bytes_ret),
            None,
        )
        if not ok:
            print(f"[-] DeviceIoControl(TOPMOST) 失败 (GLE={ctypes.get_last_error()})")
            return 1

        time.sleep(0.08)
        if args.text and not args.unset:
            for ch in args.text:
                sc = CHAR_TO_SCAN.get(ch.lower())
                if sc is None:
                    print(f"[-] 不支持的字符: {ch!r}")
                    return 1
                kreq = MK_KEY_INPUT_REQ(MakeCode=sc, Flags=MK_KEY_FLAG_CLICK, UnitId=0, HoldMs=25)
                if not kernel32.DeviceIoControl(
                    h_dev, IOCTL_MK_SEND_KEY, ctypes.byref(kreq), ctypes.sizeof(kreq),
                    None, 0, ctypes.byref(bytes_ret), None,
                ):
                    print(f"[-] DeviceIoControl(SEND_KEY {ch!r}) 失败 (GLE={ctypes.get_last_error()})")
                    return 1
                time.sleep(0.03)
    finally:
        kernel32.CloseHandle(h_dev)

    time.sleep(0.05)
    is_topmost = bool(user32.GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST)
    is_fg = (user32.GetForegroundWindow() == hwnd)
    print(f"[+] HWND=0x{hwnd:X} Title=\"{title}\" | Topmost={is_topmost} | Foreground={is_fg} | Typed={args.text!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
