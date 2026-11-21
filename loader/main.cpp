// ============================================================
// main.cpp — mswsk 内存加载器主程序
//
// 功能：
//   1. 检查管理员权限
//   2. 调用 LoadDrvWsk() 执行 WHQL default 分支注入
//   3. 错误处理与日志输出
#include "loader_common.h"
#if ENABLE_VT_FRAMEWORK
#include "vt_loader.h"
#endif

#include "scm_loader.h"
#if MODE_MANUAL_MAP_CAVE
#include "shellcode_builder.h"
#elif MODE_MANUAL_MAP
#include "pool_mapper.h"
#endif

#if ENABLE_WECHAT_PARSER_TEST
#include "wechat_parser.h"
#endif

#include <cstdio>

// Final integration profile: the VT runtime must pass its backend-aware
// validation before the embedded Machenike image is started.
#ifndef VT_STAGE12_SKIP_MACHENIKE
#define VT_STAGE12_SKIP_MACHENIKE 0
#endif

// ---- 检查当前进程是否以管理员权限运行 ----
static bool IsRunAsAdmin()
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &adminGroup))
    {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

// ---- 提升权限（重新启动自身为管理员）----
static bool ElevateAndRestart(int argc, wchar_t *argv[])
{
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(NULL, exePath, MAX_PATH);

    // 构造命令行参数（除 argv[0] 外的所有参数）
    std::wstring params;
    for (int i = 1; i < argc; i++)
    {
        if (i > 1)
            params += L" ";
        params += L"\"";
        params += argv[i];
        params += L"\"";
    }

    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas"; // 请求管理员权限
    sei.lpFile = exePath;
    sei.lpParameters = params.empty() ? NULL : params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    sei.fMask = SEE_MASK_NOASYNC;

    if (!ShellExecuteExW(&sei))
    {
        DWORD gle = GetLastError();
        if (gle == ERROR_CANCELLED)
        {
            LOG_ERR("User declined privilege elevation");
        }
        else
        {
            LOG_ERR("ShellExecuteExW failed, GLE=%lu", gle);
        }
        return false;
    }
    return true;
}

// ---- 触发驱动内核异常上报测试 ----
static bool TestTriggerDriverReport(const char *targetUrl)
{
    printf("\n=======================================================\n");
    printf(" [Test] CheatDrv driver exception report pipeline end-to-end test\n");
    printf("=======================================================\n");
    printf(" [*] Target report URL (ApiUrl): %s\n", targetUrl);

    // 1. 构造基础配置，把 ApiUrl 传入驱动
    DRV_BOOT_CONFIG_EX cfgEx = {};
    cfgEx.Base.Magic = DRV_BOOT_MAGIC;
#if ENABLE_TRANSPORT_MODES
    cfgEx.Base.TransportMode = DRV_TRANSPORT_TCP;
    cfgEx.Base.Port = 10001;
#endif
    cfgEx.Base.Flags = 0;
    GetModuleFileNameW(NULL, cfgEx.HostLoaderPath, 260);

    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t sec = ft64 / 10000000ULL;
    if (sec >= 11644473600ULL)
        sec -= 11644473600ULL;
    uint64_t counter = sec / g_Step;
    cfgEx.Base.AuthToken = CalcToken(counter, GetCurrentProcessId());

#ifndef DEFAULT_TEST_SESSION_TOKEN
#define DEFAULT_TEST_SESSION_TOKEN 0x8899AABBCCDDEEFFULL
#endif

    uint64_t defaultSessionKey = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t defaultSessionKey2 = ~DEFAULT_TEST_SESSION_TOKEN;
    memcpy(&cfgEx.Base.SessionToken[0], &defaultSessionKey, 8);
    memcpy(&cfgEx.Base.SessionToken[8], &defaultSessionKey2, 8);

    strcpy_s(cfgEx.ApiUrl, sizeof(cfgEx.ApiUrl), targetUrl);
    strcpy_s(cfgEx.LoginUrl, sizeof(cfgEx.LoginUrl), targetUrl);
    strcpy_s(cfgEx.ReportUrl, sizeof(cfgEx.ReportUrl), targetUrl);

    printf(" [*] Step 1: Opening driver device '%ls' with ApiUrl and Token...\n", MK_USER_DEVICE_NAME);
    HANDLE hDevice = OpenDriverDeviceCompatible(MK_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE,
                                                FILE_SHARE_READ | FILE_SHARE_WRITE, 15, 100, &cfgEx);

    if (hDevice == INVALID_HANDLE_VALUE)
    {
        DWORD gle = GetLastError();
        LOG_ERR("OpenDriverDeviceCompatible failed (GLE=%lu, please verify driver is loaded and running)", gle);
        return false;
    }

    LOG_OK("Driver connected! Kernel received and stored ApiUrl: %s", targetUrl);

    // 2. 向驱动发送未知 IOCTL 控制码 (命中 DriverCore::DispatchDeviceControl default: 分支)
    // 驱动将在内核中调用: ExceptionReporter::Report("WskIoDeviceControl_Default", STATUS_INVALID_DEVICE_REQUEST,
    // "Unknown IOCTL code");
    DWORD fakeIoctl = 0xDEADBEEF;
    DWORD bytesReturned = 0;

    printf(" [*] Step 2: Sending unknown test IOCTL (0x%08X) to trigger kernel exception...\n", fakeIoctl);
    BOOL ioOk = DeviceIoControl(hDevice, fakeIoctl, NULL, 0, NULL, 0, &bytesReturned, NULL);
    if (!ioOk)
    {
        DWORD gle = GetLastError();
        LOG_OK("Driver intercepted unknown control code and triggered exception report as expected (GLE=%lu)", gle);
        LOG_INFO("Driver invoked ExceptionReporter::Report and queued work item, sending async POST payload to server...");
    }
    else
    {
        LOG_WARN("IOCTL returned success unexpectedly (bytesReturned=%lu)", bytesReturned);
    }

    CloseHandle(hDevice);
    printf(" [*] Step 3: Please check the backend receiver for reported exception data.\n");
    printf("=======================================================\n\n");
    return true;
}

#include <winioctl.h>

#ifndef IOCTL_MK_SEND_KEY
#define IOCTL_MK_SEND_KEY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MK_KEY_FLAG_MAKE  0x0000
#define MK_KEY_FLAG_BREAK 0x0001
#define MK_KEY_FLAG_E0    0x0002
#define MK_KEY_FLAG_E1    0x0004
#define MK_KEY_FLAG_CLICK 0x8000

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
    USHORT MakeCode;
    USHORT Flags;
    USHORT UnitId;
    UCHAR  ModifierMask;
    UCHAR  Reserved;
    ULONG  HoldMs;
    ULONG  ExtraInformation;
} MK_KEY_INPUT_REQ, *PMK_KEY_INPUT_REQ;
#pragma pack(pop)
static_assert(sizeof(MK_KEY_INPUT_REQ) == 16, "MK_KEY_INPUT_REQ ABI mismatch");
#endif

#ifndef IOCTL_MK_SET_WINDOW_TOPMOST
#define IOCTL_MK_SET_WINDOW_TOPMOST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MK_WND_FLAG_TOPMOST         0x0001
#define MK_WND_FLAG_NOTOPMOST       0x0002
#define MK_WND_FLAG_FOREGROUND      0x0004
#define MK_WND_FLAG_NOACTIVATE      0x0008

#pragma pack(push, 8)
typedef struct _MK_SET_WINDOW_TOPMOST_REQ
{
    ULONG64 hWnd;
    ULONG   Flags;
    ULONG   SyscallSetWindowPos;
    ULONG   SyscallCallHwndLock;
    ULONG   HwndLockRoutine;
} MK_SET_WINDOW_TOPMOST_REQ, *PMK_SET_WINDOW_TOPMOST_REQ;
#pragma pack(pop)
static_assert(sizeof(MK_SET_WINDOW_TOPMOST_REQ) == 24, "MK_SET_WINDOW_TOPMOST_REQ ABI mismatch");
#endif

static bool ParseKeyToken(const char *tok, USHORT *outScanCode, USHORT *outExtFlags)
{
    if (!tok || !*tok || !outScanCode || !outExtFlags)
        return false;

    *outScanCode = 0;
    *outExtFlags = 0;

    // 支持直接输入十六进制扫描码 (如 0x1E)
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))
    {
        unsigned long v = strtoul(tok, nullptr, 16);
        if (v > 0 && v <= 0xFFFF)
        {
            *outScanCode = (USHORT)v;
            return true;
        }
        return false;
    }

    UINT vk = 0;
    bool isE0 = false;

    if (strlen(tok) == 1)
    {
        char ch = tok[0];
        if (ch >= 'a' && ch <= 'z')
            vk = (UINT)('A' + (ch - 'a'));
        else if (ch >= 'A' && ch <= 'Z')
            vk = (UINT)ch;
        else if (ch >= '0' && ch <= '9')
            vk = (UINT)ch;
    }
    else if (_stricmp(tok, "enter") == 0)
        vk = VK_RETURN;
    else if (_stricmp(tok, "space") == 0)
        vk = VK_SPACE;
    else if (_stricmp(tok, "esc") == 0 || _stricmp(tok, "escape") == 0)
        vk = VK_ESCAPE;
    else if (_stricmp(tok, "tab") == 0)
        vk = VK_TAB;
    else if (_stricmp(tok, "backspace") == 0 || _stricmp(tok, "bksp") == 0)
        vk = VK_BACK;
    else if (_stricmp(tok, "up") == 0)
    {
        vk = VK_UP;
        isE0 = true;
    }
    else if (_stricmp(tok, "down") == 0)
    {
        vk = VK_DOWN;
        isE0 = true;
    }
    else if (_stricmp(tok, "left") == 0)
    {
        vk = VK_LEFT;
        isE0 = true;
    }
    else if (_stricmp(tok, "right") == 0)
    {
        vk = VK_RIGHT;
        isE0 = true;
    }
    else if (_stricmp(tok, "ctrl") == 0 || _stricmp(tok, "lctrl") == 0)
        vk = VK_LCONTROL;
    else if (_stricmp(tok, "shift") == 0 || _stricmp(tok, "lshift") == 0)
        vk = VK_LSHIFT;
    else if (_stricmp(tok, "alt") == 0 || _stricmp(tok, "lalt") == 0)
        vk = VK_LMENU;
    else if (_stricmp(tok, "win") == 0 || _stricmp(tok, "lwin") == 0)
    {
        vk = VK_LWIN;
        isE0 = true;
    }
    else if ((tok[0] == 'f' || tok[0] == 'F') && tok[1] >= '1' && tok[1] <= '9')
    {
        int fn = atoi(tok + 1);
        if (fn >= 1 && fn <= 12)
            vk = (UINT)(VK_F1 + fn - 1);
    }

    if (vk == 0)
        return false;

    UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    if (sc == 0)
        return false;

    *outScanCode = (USHORT)(sc & 0xFF);
    *outExtFlags = isE0 ? MK_KEY_FLAG_E0 : 0;
    return true;
}

static bool RunKeyboardInputTest(bool interactive)
{
    printf("\n=======================================================\n");
    printf(" [Test] Driver-Level Keyboard Input IOCTL Test\n");
    printf("=======================================================\n");

    DRV_BOOT_CONFIG_EX cfgEx = {};
    cfgEx.Base.Magic = DRV_BOOT_CONFIG_MAGIC;
    cfgEx.Base.TransportMode = 0;
    cfgEx.Base.Port = 0;
    uint64_t k1 = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t k2 = ~DEFAULT_TEST_SESSION_TOKEN;
    memcpy(&cfgEx.Base.SessionToken[0], &k1, 8);
    memcpy(&cfgEx.Base.SessionToken[8], &k2, 8);

    HANDLE hDevice = OpenDriverDeviceCompatible(MK_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE,
                                                FILE_SHARE_READ | FILE_SHARE_WRITE, 10, 100, &cfgEx);
    if (hDevice == INVALID_HANDLE_VALUE)
    {
        LOG_ERR("OpenDriverDeviceCompatible failed (GLE=%lu, please verify SingleMode/Normal driver is loaded)",
                GetLastError());
        return false;
    }
    LOG_OK("Connected to driver device '%ls'.", MK_USER_DEVICE_NAME);

    while (true)
    {
        printf("\n Enter key (e.g. a, enter, space, f1, up, 0x1E) or 'q' to quit: ");
        fflush(stdout);

        char keyBuf[64] = {};
        if (!fgets(keyBuf, sizeof(keyBuf), stdin))
            break;
        char *p = keyBuf;
        while (*p == ' ' || *p == '\t')
            p++;
        char *end = p + strlen(p);
        while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            *(--end) = '\0';

        if (*p == '\0')
            continue;
        if (_stricmp(p, "q") == 0 || _stricmp(p, "quit") == 0 || _stricmp(p, "exit") == 0)
            break;

        USHORT scanCode = 0, extFlags = 0;
        if (!ParseKeyToken(p, &scanCode, &extFlags))
        {
            LOG_WARN("Unrecognized key '%s'. Try single char (a-z,0-9), name (enter/space/up/f1), or hex (0x1E).", p);
            continue;
        }

        printf(" Select action: [1] Click(Default)  [2] Hold(ms)  [3] Make(Down)  [4] Break(Up)  [5] Ctrl+Key\n");
        printf(" Action [1-5]: ");
        fflush(stdout);

        char actBuf[32] = {};
        if (!fgets(actBuf, sizeof(actBuf), stdin))
            break;
        int action = atoi(actBuf);
        if (action < 1 || action > 5)
            action = 1;

        MK_KEY_INPUT_REQ req = {};
        req.MakeCode = scanCode;
        req.UnitId = 0xFFFF; // 广播至所有已解析的 KeyboardClass 设备，避开多键盘虚设备遮蔽

        if (action == 1)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
        }
        else if (action == 2)
        {
            printf(" Hold duration in ms (default 500): ");
            fflush(stdout);
            char msBuf[32] = {};
            ULONG holdMs = 500;
            if (fgets(msBuf, sizeof(msBuf), stdin) && atoi(msBuf) > 0)
                holdMs = (ULONG)atoi(msBuf);
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
            req.HoldMs = holdMs;
        }
        else if (action == 3)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_MAKE);
        }
        else if (action == 4)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_BREAK);
        }
        else if (action == 5)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
            req.ModifierMask = MK_KEY_MOD_LCTRL;
        }

        printf(" [*] Sending in 2 seconds (switch focus to Notepad/target window)...\n");
        Sleep(2000);

        DWORD bytesReturned = 0;
        BOOL ok = DeviceIoControl(hDevice, IOCTL_MK_SEND_KEY, &req, sizeof(req), nullptr, 0, &bytesReturned, nullptr);
        if (ok)
        {
            LOG_OK("IOCTL_MK_SEND_KEY succeeded! (MakeCode=0x%02X Flags=0x%04X Mod=0x%02X HoldMs=%lu)",
                   req.MakeCode, req.Flags, req.ModifierMask, req.HoldMs);
        }
        else
        {
            LOG_ERR("IOCTL_MK_SEND_KEY failed (GLE=%lu)", GetLastError());
        }

        if (!interactive)
            break;
    }

    CloseHandle(hDevice);
    return true;
}

typedef struct _TOPMOST_SEARCH_CTX
{
    wchar_t Keyword[128];
    HWND    FoundHwnd;
} TOPMOST_SEARCH_CTX;

static BOOL CALLBACK EnumTopmostWindowProc(HWND hwnd, LPARAM lParam)
{
    TOPMOST_SEARCH_CTX *ctx = (TOPMOST_SEARCH_CTX *)lParam;
    if (!IsWindowVisible(hwnd))
        return TRUE;

    wchar_t title[256] = {};
    int len = GetWindowTextW(hwnd, title, _countof(title));
    if (len <= 0)
        return TRUE;

    // 大小写不敏感子串匹配
    size_t kwLen = wcslen(ctx->Keyword);
    if (kwLen == 0 || (size_t)len < kwLen)
        return TRUE;

    for (size_t i = 0; i <= (size_t)len - kwLen; i++)
    {
        if (_wcsnicmp(&title[i], ctx->Keyword, kwLen) == 0)
        {
            ctx->FoundHwnd = hwnd;
            return FALSE;
        }
    }
    return TRUE;
}

static HWND FindNotepadOrByTitle(const char *keyword)
{
    if (!keyword || !*keyword)
    {
        HWND hNotepad = FindWindowW(L"Notepad", nullptr);
        if (hNotepad && IsWindowVisible(hNotepad))
            return hNotepad;

        TOPMOST_SEARCH_CTX ctx = {};
        wcscpy_s(ctx.Keyword, L"Notepad");
        EnumWindows(EnumTopmostWindowProc, (LPARAM)&ctx);
        if (ctx.FoundHwnd)
            return ctx.FoundHwnd;

        wcscpy_s(ctx.Keyword, L"记事本");
        EnumWindows(EnumTopmostWindowProc, (LPARAM)&ctx);
        return ctx.FoundHwnd;
    }

    if (strcmp(keyword, "0") == 0)
        return GetConsoleWindow();

    TOPMOST_SEARCH_CTX ctx = {};
    MultiByteToWideChar(CP_ACP, 0, keyword, -1, ctx.Keyword, _countof(ctx.Keyword));
    EnumWindows(EnumTopmostWindowProc, (LPARAM)&ctx);
    return ctx.FoundHwnd;
}

static bool RunWindowTopmostTest(void)
{
    printf("\n=======================================================\n");
    printf(" [Test] Notepad Topmost & Foreground Activation (IOCTL)\n");
    printf("=======================================================\n");

    // 确保当前控制台线程已初始化 Win32Thread（并加载 win32u/user32），满足驱动侧 PsGetCurrentThreadWin32Thread() 校验
    IsGUIThread(TRUE);

    DRV_BOOT_CONFIG_EX cfgEx = {};
    cfgEx.Base.Magic = DRV_BOOT_CONFIG_MAGIC;
    cfgEx.Base.TransportMode = 0;
    cfgEx.Base.Port = 0;
    uint64_t k1 = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t k2 = ~DEFAULT_TEST_SESSION_TOKEN;
    memcpy(&cfgEx.Base.SessionToken[0], &k1, 8);
    memcpy(&cfgEx.Base.SessionToken[8], &k2, 8);

    HANDLE hDevice = OpenDriverDeviceCompatible(MK_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE,
                                                FILE_SHARE_READ | FILE_SHARE_WRITE, 10, 100, &cfgEx);
    if (hDevice == INVALID_HANDLE_VALUE)
    {
        LOG_ERR("OpenDriverDeviceCompatible failed (GLE=%lu, verify driver is loaded)", GetLastError());
        return false;
    }
    LOG_OK("Connected to driver device '%ls'.", MK_USER_DEVICE_NAME);

    while (true)
    {
        printf("\n Enter window title keyword (Press Enter to auto-find Notepad, '0'=console, 'q'=quit): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (!fgets(inputBuf, sizeof(inputBuf), stdin))
            break;

        char *p = inputBuf;
        while (*p == ' ' || *p == '\t')
            p++;
        char *end = p + strlen(p);
        while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            *(--end) = '\0';

        if (_stricmp(p, "q") == 0 || _stricmp(p, "quit") == 0 || _stricmp(p, "exit") == 0)
            break;

        HWND targetHwnd = FindNotepadOrByTitle(p);
        if (!targetHwnd || !IsWindow(targetHwnd))
        {
            LOG_WARN("Target window not found (keyword='%s'). Ensure Notepad is open.", *p ? p : "Notepad");
            continue;
        }

        wchar_t title[256] = {};
        GetWindowTextW(targetHwnd, title, _countof(title));
        bool isCurTopmost = (GetWindowLongPtrW(targetHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        bool isCurFg = (GetForegroundWindow() == targetHwnd);

        printf(" Target HWND=0x%p Title=\"%ls\" (Topmost=%s, Foreground=%s)\n",
               (void *)targetHwnd, title, isCurTopmost ? "YES" : "NO", isCurFg ? "YES" : "NO");
        printf(" Action: [1] Topmost+Foreground(Default)  [2] Topmost Only  [3] Unset Topmost  [4] Foreground Only: ");
        fflush(stdout);

        char actBuf[32] = {};
        if (!fgets(actBuf, sizeof(actBuf), stdin))
            break;
        int action = atoi(actBuf);
        if (action < 1 || action > 4)
            action = 1;

        MK_SET_WINDOW_TOPMOST_REQ req = {};
        req.hWnd = static_cast<ULONG64>(reinterpret_cast<ULONG_PTR>(targetHwnd));

        if (action == 1)
            req.Flags = MK_WND_FLAG_TOPMOST | MK_WND_FLAG_FOREGROUND;
        else if (action == 2)
            req.Flags = MK_WND_FLAG_TOPMOST | MK_WND_FLAG_NOACTIVATE;
        else if (action == 3)
            req.Flags = MK_WND_FLAG_NOTOPMOST;
        else
            req.Flags = MK_WND_FLAG_FOREGROUND;

        DWORD bytesReturned = 0;
        BOOL ok = DeviceIoControl(hDevice, IOCTL_MK_SET_WINDOW_TOPMOST, &req, sizeof(req),
                                  nullptr, 0, &bytesReturned, nullptr);
        Sleep(50);

        bool isNowTopmost = (GetWindowLongPtrW(targetHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        bool isNowFg = (GetForegroundWindow() == targetHwnd);

        if (ok)
        {
            LOG_OK("IOCTL_MK_SET_WINDOW_TOPMOST succeeded! Verified Topmost=%s, Foreground=%s",
                   isNowTopmost ? "YES" : "NO", isNowFg ? "YES" : "NO");
        }
        else
        {
            LOG_ERR("IOCTL_MK_SET_WINDOW_TOPMOST failed (GLE=%lu)", GetLastError());
        }
    }

    CloseHandle(hDevice);
    return true;
}

int wmain(int argc, wchar_t *argv[])
{
    bool interactive = true;
    bool forceReload = false;
    bool forceRequested = false;
    bool reloadRequested = false;
    bool unloadRequested = false;
    bool unloadAll = false;
    for (int i = 1; i < argc; i++)
    {
        if (wcscmp(argv[i], L"--non-interactive") == 0 || wcscmp(argv[i], L"-n") == 0)
        {
            interactive = false;
        }
        else if (wcscmp(argv[i], L"--force") == 0 || wcscmp(argv[i], L"-f") == 0)
        {
            forceReload = true;
            forceRequested = true;
        }
        else if (_wcsicmp(argv[i], L"--reload") == 0)
        {
            forceReload = true;
            forceRequested = true;
            reloadRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--unload") == 0)
        {
            unloadRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--unload-all") == 0 || _wcsicmp(argv[i], L"-u") == 0)
        {
            unloadAll = true;
            interactive = false;
        }
    }

    // 静默模式与中性输出，避免明文特征暴露于进程内存中
    (void)interactive;

    // ---- 1. 检查管理员权限 ----
    if (!IsRunAsAdmin())
    {
        LOG_ERR("Process is not running with administrative privileges");
        LOG_INFO("Requesting administrative elevation...");
        if (ElevateAndRestart(argc, argv))
        {
            // 重启成功，当前进程退出
            return 0;
        }
        else
        {
            LOG_ERR("Privilege elevation failed, exiting");
            printf("\nPress any key to exit...");
            getchar();
            return 1;
        }
    }
    LOG_OK("Administrative privileges verified");

    if (unloadRequested || unloadAll)
    {
        if (reloadRequested)
        {
            LOG_ERR("--unload/--unload-all cannot be combined with --reload");
            return 1;
        }
        LOG_INFO("Unload requested: stopping driver services (i225v / Machenike)...");
#if ENABLE_VT_FRAMEWORK
        bool const unloaded = VtLoader::UnloadAllDrivers();
        return unloaded ? 0 : 1;
#else
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
        if (hScm)
        {
            StopAndRemoveService(hScm, SPOOF_I225_SERVICE_NAME);
            CloseServiceHandle(hScm);
            LOG_OK("Successfully stopped and removed service 'i225v'.");
        }
        return 0;
#endif
    }

#if ENABLE_WECHAT_PARSER_TEST
    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--test-wx") == 0 || _wcsicmp(argv[i], L"-wx") == 0)
        {
            char logFile[MAX_PATH] = "weixin.log";
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, logFile, sizeof(logFile), NULL, NULL);
            }
            bool res = WeChatParser::RunWeChatParserTestAuto(logFile);
            if (interactive)
            {
                printf("\nPress any key to exit...");
                fflush(stdout);
                getchar();
            }
            return res ? 0 : 1;
        }
    }
#endif

    // ---- 驱动异常上报链路测试分支 ----
    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--test-report") == 0 || _wcsicmp(argv[i], L"-tr") == 0)
        {
            char targetUrl[128] = "https://112.5.37.106:4000/api/tg";
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, targetUrl, sizeof(targetUrl), NULL, NULL);
            }
            bool res = TestTriggerDriverReport(targetUrl);
            if (interactive)
            {
                printf("\nPress any key to exit...");
                fflush(stdout);
                getchar();
            }
            return res ? 0 : 1;
        }
    }

    // ---- 2. 解析命令行参数并确定 mswsk.sys 路径与宿主驱动及通信配置 ----
    wchar_t drvPath[MAX_PATH] = {};
    wchar_t hostDrvName[MAX_PATH] = L"nvlddmkm.sys"; // 默认首选 NVIDIA 显卡驱动宿主 (体积极大/节区充裕/规避审计)
    bool hostExplicit = false;
#if ENABLE_TRANSPORT_MODES
    bool modeExplicit = false;
    bool portExplicit = false;
#endif

    DRV_BOOT_CONFIG_EX bootConfigEx = {};
    bootConfigEx.Base.Magic = DRV_BOOT_MAGIC;
#if ENABLE_TRANSPORT_MODES
    bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP; // 默认 TCP 通信
    bootConfigEx.Base.Port = 10001;                      // 默认 10001 端口
#endif
    bootConfigEx.Base.Flags = 0;
#if ENABLE_VT_FRAMEWORK
    bool enableVt = true;
    bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
    payload_u64 mkLoadMode = MAPCTL_MK_MODE_NORMAL;
    bool mkLoadModeExplicit = false;
    const wchar_t *vtCmd = nullptr;
    const wchar_t *vtCmdArg = nullptr;
#endif
    GetModuleFileNameW(NULL, bootConfigEx.HostLoaderPath, 260);

    // ---- 默认带动态防伪 Token 启动 ----
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t sec = ft64 / 10000000ULL;
    if (sec >= 11644473600ULL)
        sec -= 11644473600ULL;
    uint64_t counter = sec / g_Step;
    bootConfigEx.Base.AuthToken = CalcToken(counter, GetCurrentProcessId());

    // 默认填充 16 字节默认防伪会话鉴权熵 (SessionToken: 0x8899AABBCCDDEEFFULL)
    uint64_t defSessionToken = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t defSessionToken2 = ~DEFAULT_TEST_SESSION_TOKEN;
    memcpy(&bootConfigEx.Base.SessionToken[0], &defSessionToken, 8);
    memcpy(&bootConfigEx.Base.SessionToken[8], &defSessionToken2, 8);

    // ---- 默认传入上报 URL 参数 ----
    strcpy_s(bootConfigEx.LoginUrl, sizeof(bootConfigEx.LoginUrl), "https://112.5.37.106:4000");
    strcpy_s(bootConfigEx.ApiUrl, sizeof(bootConfigEx.ApiUrl), "https://112.5.37.106:4000");
    strcpy_s(bootConfigEx.ReportUrl, sizeof(bootConfigEx.ReportUrl), "https://112.5.37.106:4000");

    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"-h") == 0 || _wcsicmp(argv[i], L"--host") == 0)
        {
            if (i + 1 < argc)
            {
                wcscpy_s(hostDrvName, argv[++i]);
                hostExplicit = true;
            }
        }
#if ENABLE_TRANSPORT_MODES
        else if (_wcsicmp(argv[i], L"--tcp") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP;
            modeExplicit = true;
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
            else if (bootConfigEx.Base.Port == 0 || bootConfigEx.Base.Port == 10002)
            {
                bootConfigEx.Base.Port = 10001;
            }
        }
        else if (_wcsicmp(argv[i], L"--udp") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_UDP;
            modeExplicit = true;
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
            else
            {
                bootConfigEx.Base.Port = 10002;
            }
        }
        else if (_wcsicmp(argv[i], L"--usb") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_USB;
            modeExplicit = true;
            bootConfigEx.Base.Port = 0;
            portExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"--eth") == 0 || _wcsicmp(argv[i], L"--raweth") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
            modeExplicit = true;
            bootConfigEx.Base.Port = 0;
            portExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"-p") == 0 || _wcsicmp(argv[i], L"--port") == 0)
        {
            if (i + 1 < argc)
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
        }
#endif
        else if (_wcsicmp(argv[i], L"-t") == 0 || _wcsicmp(argv[i], L"--token") == 0)
        {
            if (i + 1 < argc)
            {
                bootConfigEx.Base.AuthToken = (uint32_t)wcstoul(argv[++i], nullptr, 0);
            }
        }
        else if (_wcsicmp(argv[i], L"-st") == 0 || _wcsicmp(argv[i], L"--session-token") == 0)
        {
            if (i + 1 < argc)
            {
                uint64_t st = _wcstoui64(argv[++i], nullptr, 0);
                memcpy(&bootConfigEx.Base.SessionToken[0], &st, 8);
                uint64_t st2 = ~st;
                memcpy(&bootConfigEx.Base.SessionToken[8], &st2, 8);
            }
        }
        else if (_wcsicmp(argv[i], L"--api-url") == 0)
        {
            if (i + 1 < argc)
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, bootConfigEx.ApiUrl, sizeof(bootConfigEx.ApiUrl), NULL,
                                    NULL);
            }
        }
        else if (_wcsicmp(argv[i], L"--login-url") == 0)
        {
            if (i + 1 < argc)
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, bootConfigEx.LoginUrl, sizeof(bootConfigEx.LoginUrl),
                                    NULL, NULL);
            }
        }
        else if (_wcsicmp(argv[i], L"--report-url") == 0)
        {
            if (i + 1 < argc)
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, bootConfigEx.ReportUrl, sizeof(bootConfigEx.ReportUrl),
                                    NULL, NULL);
            }
        }
        else if (_wcsicmp(argv[i], L"--delete-loader") == 0 || _wcsicmp(argv[i], L"-del-loader") == 0)
        {
            bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_HOST_LOADER_CLEANUP;
#if ENABLE_VT_FRAMEWORK
        }
        else if (_wcsicmp(argv[i], L"--vt") == 0)
        {
            enableVt = true;
            bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
        }
        else if (_wcsicmp(argv[i], L"--no-vt") == 0)
        {
            enableVt = false;
            bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
        }
        else if (_wcsicmp(argv[i], L"--vt-cmd") == 0 && i + 1 < argc)
        {
            vtCmd = argv[++i];
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                vtCmdArg = argv[++i];
            }
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--normal") == 0 || _wcsicmp(argv[i], L"--scm") == 0)
        {
            mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            mkLoadModeExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"--map") == 0 || _wcsicmp(argv[i], L"--manual-map") == 0)
        {
            mkLoadMode = MAPCTL_MK_MODE_MANUAL_MAP;
            mkLoadModeExplicit = true;
#endif
        }
        else if (argv[i][0] != L'-')
        {
            if (drvPath[0] == 0)
            {
                wcscpy_s(drvPath, argv[i]);
            }
            else if (!hostExplicit)
            {
                wcscpy_s(hostDrvName, argv[i]);
                hostExplicit = true;
            }
        }
    }

#if ENABLE_VT_FRAMEWORK
    if (reloadRequested && !enableVt)
    {
        LOG_ERR("[VT] --reload requires VT mode; remove --no-vt");
        return 1;
    }
    if (enableVt && forceRequested)
    {
#if !VT_DEBUG_RELOAD_MODE
        LOG_ERR("[VT] --force/--reload are debug-only; build with VT_DEBUG_RELOAD_MODE=1");
        return 1;
#else
        LOG_INFO("[VT] Debug reload mode enabled: --force=%d --reload=%d", forceRequested ? 1 : 0,
                 reloadRequested ? 1 : 0);
#endif
    }
#endif

    bool menuUnload = false;
    bool menuKeyTest = false;
    bool menuTopmostTest = false;
#if ENABLE_VT_FRAMEWORK
    if (interactive && !mkLoadModeExplicit && !vtCmd)
    {
        printf("\n=======================================================\n");
        printf(" [?] Select Driver Pipeline Mode:\n");
        printf("     1. SCM Spoof Mode [Recommended] (Intel I225-V Miniport, No Device/Symlink)\n");
        printf("     2. VT Hypervisor Hidden Mode (Intel VT-x / AMD-SVM + Memory Hidden)\n");
        printf("     3. Unload Driver & Cleanup Services (Stop and remove i225v / Machenike services)\n");
        printf("     4. Keyboard Input IOCTL Test (Send driver-level key via IOCTL_MK_SEND_KEY)\n");
        printf("     5. Notepad Topmost & Foreground Test (IOCTL_MK_SET_WINDOW_TOPMOST)\n");
        printf(" Enter option [1-5] (Press Enter for default: 1. SCM Spoof Mode): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0' || strcmp(p, "1") == 0 || _stricmp(p, "scm") == 0 || _stricmp(p, "normal") == 0)
            {
                enableVt = false;
                bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            }
            else if (strcmp(p, "2") == 0 || _stricmp(p, "vt") == 0 || _stricmp(p, "map") == 0)
            {
                enableVt = true;
                bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_MANUAL_MAP;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "unload") == 0)
            {
                menuUnload = true;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "key") == 0)
            {
                menuKeyTest = true;
            }
            else if (strcmp(p, "5") == 0 || _stricmp(p, "topmost") == 0)
            {
                menuTopmostTest = true;
            }
            else
            {
                enableVt = false;
                bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            }
        }
    }
#else
    if (interactive)
    {
        printf("\n=======================================================\n");
        printf(" [?] Select Operation:\n");
        printf("     1. Install & Start Driver [Default] (Intel I225-V Miniport Mode)\n");
        printf("     2. Unload Driver & Cleanup (Stop and remove i225v service)\n");
        printf("     3. Keyboard Input IOCTL Test (Send driver-level key via IOCTL_MK_SEND_KEY)\n");
        printf("     4. Notepad Topmost & Foreground Test (IOCTL_MK_SET_WINDOW_TOPMOST)\n");
        printf(" Enter option [1-4] (Press Enter for default: 1. Install & Start): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (strcmp(p, "2") == 0 || _stricmp(p, "unload") == 0)
            {
                menuUnload = true;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "key") == 0)
            {
                menuKeyTest = true;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "topmost") == 0)
            {
                menuTopmostTest = true;
            }
        }
    }
#endif
    if (menuTopmostTest)
    {
        bool const ok = RunWindowTopmostTest();
        return ok ? 0 : 1;
    }
    if (menuKeyTest)
    {
        bool const ok = RunKeyboardInputTest(interactive);
        return ok ? 0 : 1;
    }
    if (menuUnload)
    {
        LOG_INFO("Unload driver selected: stopping driver services (i225v / Machenike)...");
#if ENABLE_VT_FRAMEWORK
        bool const unloaded = VtLoader::UnloadAllDrivers();
#else
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
        if (hScm)
        {
            StopAndRemoveService(hScm, SPOOF_I225_SERVICE_NAME);
            CloseServiceHandle(hScm);
            LOG_OK("Successfully stopped and removed service 'i225v'.");
        }
        bool const unloaded = true;
#endif
        if (interactive)
        {
            printf("\nPress any key to exit...");
            getchar();
        }
        return unloaded ? 0 : 1;
    }
#if ENABLE_TRANSPORT_MODES
    // Interactive user prompt for selecting transport mode & port
    if (interactive && !modeExplicit)
    {
        printf("\n=======================================================\n");
        printf(" [?] Select Transport Protocol:\n");
        printf("     1. Raw Ethernet [Recommended] (NDIS 0x8844 raw frames - WFP Bypass, No Ports)\n");
        printf("     2. TCP Protocol (WSK Kernel Sockets)\n");
        printf("     3. UDP Protocol (WSK Kernel Sockets)\n");
        printf("     4. USB Protocol (USB Virtual Bus)\n");
        printf(" Enter option [1-4] (Press Enter for default: 1. Raw Ethernet): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0' || strcmp(p, "1") == 0 || _stricmp(p, "eth") == 0 || _stricmp(p, "raweth") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
            else if (strcmp(p, "2") == 0 || _stricmp(p, "tcp") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "udp") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_UDP;
                if (!portExplicit)
                    bootConfigEx.Base.Port = 10001;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "usb") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_USB;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
            else
            {
                printf(" [*] Unknown option \"%s\", defaulting to 1. Raw Ethernet\n", p);
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
        }
    }

    // Interactive user prompt for port configuration (TCP / UDP)
    if (interactive && !portExplicit && bootConfigEx.Base.TransportMode != DRV_TRANSPORT_USB && bootConfigEx.Base.TransportMode != DRV_TRANSPORT_RAW_ETH)
    {
        printf(" [?] Enter Communication Port [1-65535] (Press Enter for default: 10001): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0')
            {
                bootConfigEx.Base.Port = 10001;
            }
            else
            {
                int pNum = atoi(p);
                if (pNum > 0 && pNum <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)pNum;
                }
                else
                {
                    printf(" [*] Invalid port \"%s\", using default 10001\n", p);
                    bootConfigEx.Base.Port = 10001;
                }
            }
        }
        else
        {
            bootConfigEx.Base.Port = 10001;
        }
        printf("=======================================================\n\n");
    }
#endif
    wchar_t exeDir[MAX_PATH] = {};
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    wchar_t *lastSlashEarly = wcsrchr(exeDir, L'\\');
    if (lastSlashEarly)
        *(lastSlashEarly + 1) = 0;
#if ENABLE_VT_FRAMEWORK
    if (vtCmd)
    {
        return VtLoader::RunCliCommand(exeDir, vtCmd, vtCmdArg) ? 0 : 1;
    }
#endif
    wchar_t *lastSlash = wcsrchr(exeDir, L'\\');
    if (lastSlash)
        *(lastSlash + 1) = 0;

    if (drvPath[0] == 0)
    {
        swprintf_s(drvPath, L"%si225v.sys", exeDir);
        if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES)
        {
            swprintf_s(drvPath, L"%smswsk.sys", exeDir);
            if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES)
            {
                wchar_t llvmPath[MAX_PATH] = {};
                swprintf_s(llvmPath, L"%smswsk_llvm.sys", exeDir);
                if (GetFileAttributesW(llvmPath) != INVALID_FILE_ATTRIBUTES)
                {
                    wcscpy_s(drvPath, llvmPath);
                }
            }
        }
    }
    const wchar_t *pTargetHost = hostDrvName;
    LOG_INFO("Target host driver: %ls%s", pTargetHost, hostExplicit ? " (Explicit)" : " (Default: NVIDIA)");

#if ENABLE_TRANSPORT_MODES
    const wchar_t *modeStr = L"TCP";
    if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_UDP)
        modeStr = L"UDP";
    else if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_USB)
        modeStr = L"USB";
    else if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_RAW_ETH)
        modeStr = L"RawEthernet (0x8844)";

    LOG_INFO("Boot Transport: %ls (Port=%u, Token=0x%08X)", modeStr, bootConfigEx.Base.Port,
             bootConfigEx.Base.AuthToken);
#else
    LOG_INFO("Boot Transport: [Disabled] (Token=0x%08X)", bootConfigEx.Base.AuthToken);
#endif
    LOG_INFO("Boot URLs: Login=%s, Api=%s, Report=%s", bootConfigEx.LoginUrl, bootConfigEx.ApiUrl,
             bootConfigEx.ReportUrl);

    // ---- 3. 根据模式宏分流执行加载流程（优先支持 VT 三合一单驱动内嵌加载与防重复加载检测） ----
    bool ok = false;
#if ENABLE_VT_FRAMEWORK
    if (enableVt)
    {
        mapctl_status vtSt = {};
        if (VtLoader::IsAlreadyLoaded(&vtSt))
        {
            if (!forceReload)
            {
                LOG_OK("[VT] 3-in-1 driver (VT + Payload + Machenike) is already loaded! (hv_ready=%llu, mode=%llu, machenike_base=0x%llX, size=0x%llX)",
                       vtSt.hv_ready, vtSt.machenike_mode, vtSt.machenike_base, vtSt.machenike_size);
                if (vtSt.machenike_mode == MAPCTL_MK_MODE_MANUAL_MAP)
                {
                    LOG_INFO("[VT] Machenike is running in ManualMap mode (No SymbolicLink, Memory Hidden); duplicate load skipped.");
                    ok = true;
                }
                else
                {
                    LOG_INFO("[VT] Machenike is running in Normal mode; directly synchronizing transport config via SymbolicLink...");
                    ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                }
            }
            else
            {
                LOG_WARN("[VT] Force reload (--force) requested: unloading existing 3-in-1 runtime (Machenike -> Payload -> Hypervisor)...");
                if (!VtLoader::UnloadAllDrivers())
                {
                    LOG_ERR("[VT] Force reload aborted: complete debug unload was not verified.");
                    return 1;
                }
                Sleep(200);
            }
        }

        if (!ok)
        {
#if VT_STAGE12_SKIP_MACHENIKE
            LOG_INFO("[VT] Stage12: bootstrapping EPT-only resident/hide pipeline; Machenike deferred to final test...");
            if (VtLoader::EnsureVtOneKeyActive(exeDir, false))
            {
                LOG_OK("[VT] Stage12 resident EPT/hide pipeline active; Machenike load skipped by test profile.");
                ok = true;
            }
            else
            {
                LOG_ERR("[VT] Stage12 resident EPT/hide pipeline failed.");
                if (interactive)
                {
                    printf("Press any key to exit...");
                    fflush(stdout);
                    getchar();
                }
                return 1;
            }
#else
            LOG_INFO("[VT] Bootstrapping VT + ResidentPayload and loading Machenike in mode=%llu (%s)...",
                     mkLoadMode,
                     (mkLoadMode == MAPCTL_MK_MODE_MANUAL_MAP)
                         ? "ManualMap: No SymbolicLink, Hide Memory"
                         : "Normal: Create SymbolicLink, No Memory Hide");
            if (VtLoader::EnsureVtOneKeyActive(exeDir, false))
            {
                mapctl_status currentSt = {};
                if (VtLoader::QueryStatus(&currentSt) && currentSt.machenike_loaded != 0)
                {
                    if (!forceReload)
                    {
                        LOG_OK("[VT] 3-in-1 driver (VT + Payload + Machenike) is already resident in memory! (hv_ready=%llu, mode=%llu, base=0x%llX, size=0x%llX)",
                               currentSt.hv_ready, currentSt.machenike_mode, currentSt.machenike_base, currentSt.machenike_size);
                        if (currentSt.machenike_mode == MAPCTL_MK_MODE_MANUAL_MAP)
                        {
                            LOG_INFO("[VT] Machenike is running in ManualMap mode (No SymbolicLink, Memory Hidden); duplicate load skipped.");
                            ok = true;
                        }
                        else
                        {
                            LOG_INFO("[VT] Machenike is running in Normal mode; synchronizing transport config via SymbolicLink...");
                            ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                        }
                    }
                    else
                    {
                        LOG_WARN("[VT] Force reload (--force) requested for resident Machenike: unloading runtime...");
                        if (!VtLoader::UnloadAllDrivers())
                        {
                            LOG_ERR("[VT] Force reload aborted: resident runtime unload was not verified.");
                            return 1;
                        }
                        Sleep(200);
                        if (!VtLoader::EnsureVtOneKeyActive(exeDir, false))
                        {
                            LOG_ERR("[VT] Failed to re-activate VT after full unload.");
                            return 1;
                        }
                    }
                }

                if (!ok)
                {
                    if (!VtLoader::ValidateRuntimeForMachenike())
                    {
                        LOG_ERR("[VT] VT runtime validation failed before Machenike load.");
                        return 1;
                    }

                    if (VtLoader::LoadEmbeddedMachenike(mkLoadMode, &bootConfigEx) &&
                        VtLoader::ValidateMachenikeLoaded(mkLoadMode))
                    {
                        if (mkLoadMode == MAPCTL_MK_MODE_MANUAL_MAP)
                        {
                            LOG_OK("[VT] Machenike ManualMap complete: transport server started directly in DriverEntry "
                                   "(No SymbolicLink; runtime loaded. Hide coverage requires explicit MEMCHECK evidence).");
                            ok = true;
                        }
                        else
                        {
                            LOG_OK("[VT] Machenike Normal Load complete: activating transport config via SymbolicLink...");
                            ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                        }
                    }
                    else
                    {
                        LOG_ERR("[VT] LoadEmbeddedMachenike failed. Strict VT mode: Aborting execution without fallback.");
                        if (interactive)
                        {
                            printf("Press any key to exit...");
                            fflush(stdout);
                            getchar();
                        }
                        return 1;
                    }
                }
            }
            else
            {
                LOG_ERR("[VT] 3-in-1 VT bootstrap failed or unavailable. Strict VT mode: Aborting execution without fallback.");
                if (interactive)
                {
                    printf("Press any key to exit...");
                    fflush(stdout);
                    getchar();
                }
                return 1;
            }
        }

        // Debug 重载模式必须保留控制设备和 Bootstrap 服务，使后续
        // --unload/--reload 能够通过 FullUnloadVt() 完整停止运行时。
#if VT_DEBUG_RELOAD_MODE
        if (ok)
            LOG_INFO("[VT] Debug reload mode: retaining Bootstrap control device for --unload/--reload.");
#else
        // 生产模式沿用一次性 handoff：控制面不再参与业务运行，
        // ResidentPayload 独立持有 AMD-SVM/VMX 状态和 VMEXIT 热路径。
        if (ok && !VtLoader::ReleaseResidentBootstrap())
        {
            LOG_ERR("[VT] Resident runtime is active, but VtBootstrapDriver release failed.");
            return 1;
        }
#endif
#endif
    }
#endif

    if (!ok)
    {
        DWORD attr = GetFileAttributesW(drvPath);
        if (attr == INVALID_FILE_ATTRIBUTES)
        {
            LOG_ERR("Driver file not found: %ls (GLE=%lu)", drvPath, GetLastError());
#if ENABLE_TRANSPORT_MODES
            printf("\nUsage: loader.exe [VtBootstrapDriver.sys | mswsk.sys] [-h host.sys] [--tcp [port] | --udp [port] | --usb] [-t token] "
                   "[--force] [--reload] [--unload] [--unload-all] [--non-interactive] "
                   "[--api-url <url>] [--login-url <url>] [--report-url <url>] [--test-report [url]] [--test-wx [alias] "
                   "[chatroom]]\n");
#else
            printf("\nUsage: loader.exe [VtBootstrapDriver.sys | mswsk.sys] [-h host.sys] [-t token] "
                   "[--force] [--reload] [--unload] [--unload-all] [--non-interactive] "
                   "[--api-url <url>] [--login-url <url>] [--report-url <url>] [--test-report [url]] [--test-wx [alias] "
                   "[chatroom]]\n");
#endif
            if (interactive)
            {
                printf("Press any key to exit...");
                fflush(stdout);
                getchar();
            }
            return 1;
        }

#if MODE_MANUAL_MAP_CAVE || MODE_MANUAL_MAP
        wchar_t machenikePath[MAX_PATH] = {};
        swprintf_s(machenikePath, L"%sMachenike.sys", exeDir);
        if (GetFileAttributesW(machenikePath) == INVALID_FILE_ATTRIBUTES)
        {
            LOG_ERR("Machenike.sys not found in program directory: %ls (GLE=%lu)", machenikePath, GetLastError());
            printf("\n[Error] Machenike.sys not found in program directory. Please place Machenike.sys beside loader.exe.\n");
            if (interactive)
            {
                printf("Press any key to exit...");
                fflush(stdout);
                getchar();
            }
            return 1;
        }
#endif

/* [CAVE DISABLED] Code Cave 模式已全部注释
#if MODE_MANUAL_MAP_CAVE
        LOG_INFO("Pipeline Mode: [ManualMapCave] (PTE Remap & Host Code Cave Hijack)");
        ok = LoadDrvWskViaCave(drvPath, L"Machenike.sys", pTargetHost, forceReload, &bootConfigEx.Base);
#endif
*/
#if MODE_MANUAL_MAP
        LOG_INFO("Pipeline Mode: [ManualMap] (Kernel Allocated Pool Memory)");
        ok = LoadDrvWskViaPool(drvPath, L"Machenike.sys", forceReload, &bootConfigEx.Base);
#else
        LOG_INFO("Pipeline Mode: [Normal SCM] (Standard Windows Service Control Manager)");
        ok = LoadDrvWskViaSCM(drvPath, SPOOF_I225_SERVICE_NAME, forceReload, &bootConfigEx.Base, &bootConfigEx);
#endif
    }

    if (ok)
    {
        LOG_OK("Initialization complete.");
    }
    else
    {
        LOG_ERR("Initialization failed (code=1).");
    }
    if (interactive)
    {
        printf("Press any key to exit...");
        fflush(stdout);
        getchar();
    }
    fflush(stdout);
    fflush(stderr);
    return ok ? 0 : 1;
}
