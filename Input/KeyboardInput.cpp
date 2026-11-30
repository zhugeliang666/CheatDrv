#include "KeyboardInput.h"
#include "Struct.h"
#include "Utils.h"

extern PKLDR_DATA_TABLE_ENTRY g_pPersistentModuleListAnchor;

typedef struct _KBD_INPUT_DATA
{
    USHORT UnitId;
    USHORT MakeCode;
    USHORT Flags;
    USHORT Reserved;
    ULONG  ExtraInformation;
} KBD_INPUT_DATA, *PKBD_INPUT_DATA;

typedef struct _MOU_INPUT_DATA
{
    USHORT UnitId;
    USHORT Flags;
    USHORT ButtonFlags;
    USHORT ButtonData;
    ULONG  RawButtons;
    LONG   LastX;
    LONG   LastY;
    ULONG  ExtraInformation;
} MOU_INPUT_DATA, *PMOU_INPUT_DATA;

typedef VOID(NTAPI *PFN_KEYBOARD_CLASS_SERVICE_CALLBACK)(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PKBD_INPUT_DATA InputDataStart,
    _In_ PKBD_INPUT_DATA InputDataEnd,
    _Inout_ PULONG InputDataConsumed);

typedef VOID(NTAPI *PFN_MOUSE_CLASS_SERVICE_CALLBACK)(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PMOU_INPUT_DATA InputDataStart,
    _In_ PMOU_INPUT_DATA InputDataEnd,
    _Inout_ PULONG InputDataConsumed);

#define MAX_KBD_TARGETS 8

typedef struct _INPUT_TARGET_SLOT
{
    PDEVICE_OBJECT ClassDevObj;
    PVOID          Callback;
} INPUT_TARGET_SLOT;

static INPUT_TARGET_SLOT s_KbdTargets[MAX_KBD_TARGETS] = {};
static ULONG s_KbdTargetCount = 0;

static INPUT_TARGET_SLOT s_MouTargets[MAX_KBD_TARGETS] = {};
static ULONG s_MouTargetCount = 0;

static KEVENT s_InputAbortEvent = {};
static volatile LONG s_InputAbortInit = 0;

static VOID EnsureInputAbortEventInit(VOID)
{
    if (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) == 1)
        return;
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (uv && uv->Func.KeInitializeEvent)
    {
        if (_InterlockedCompareExchange(&s_InputAbortInit, 2, 0) == 0)
        {
            uv->Func.KeInitializeEvent(&s_InputAbortEvent, NotificationEvent, FALSE);
            _InterlockedExchange(&s_InputAbortInit, 1);
        }
        else
        {
            while (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) != 1)
                _mm_pause();
        }
    }
}

static __forceinline BOOLEAN KbdIsValidPtr(_In_opt_ PVOID Ptr)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    return (Ptr && uv && uv->Func.MmIsAddressValid) ? uv->Func.MmIsAddressValid(Ptr) : FALSE;
}

static __forceinline KIRQL KbdGetCurrentIrql(VOID)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    return (uv && uv->Func.KeGetCurrentIrql) ? uv->Func.KeGetCurrentIrql() : PASSIVE_LEVEL;
}

static __forceinline VOID KbdZeroMem(_Out_writes_bytes_all_(Len) PVOID Dst, _In_ SIZE_T Len)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (uv && uv->Func.RtlZeroMemory)
    {
        uv->Func.RtlZeroMemory(Dst, Len);
        return;
    }
    PUCHAR p = (PUCHAR)Dst;
    for (SIZE_T i = 0; i < Len; i++)
        p[i] = 0;
}

static BOOLEAN ContainsSubstrCaseless(PCWSTR pszStr, ULONG cchStr, PCWSTR pszSub)
{
    if (!pszStr || !pszSub)
        return FALSE;
    ULONG cchSub = 0;
    while (pszSub[cchSub] != L'\0')
        cchSub++;
    if (cchSub == 0 || cchStr < cchSub)
        return FALSE;
    for (ULONG i = 0; i <= cchStr - cchSub; i++)
    {
        BOOLEAN match = TRUE;
        for (ULONG j = 0; j < cchSub; j++)
        {
            WCHAR c1 = pszStr[i + j];
            WCHAR c2 = pszSub[j];
            if (c1 >= L'A' && c1 <= L'Z')
                c1 += (L'a' - L'A');
            if (c2 >= L'A' && c2 <= L'Z')
                c2 += (L'a' - L'A');
            if (c1 != c2)
            {
                match = FALSE;
                break;
            }
        }
        if (match)
            return TRUE;
    }
    return FALSE;
}

static BOOLEAN FindModuleRangeBySubstr(PCWSTR pszSub, OUT ULONG_PTR *pBase, OUT ULONG *pSize)
{
    if (!g_pPersistentModuleListAnchor || !pszSub || !pBase || !pSize)
        return FALSE;

    PLIST_ENTRY pHead = &g_pPersistentModuleListAnchor->InLoadOrderLinks;
    for (PLIST_ENTRY pCur = pHead->Flink; pCur && pCur != pHead; pCur = pCur->Flink)
    {
        PKLDR_DATA_TABLE_ENTRY pEntry = CONTAINING_RECORD(pCur, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (!pEntry->DllBase || !pEntry->BaseDllName.Buffer || pEntry->SizeOfImage == 0)
            continue;
        ULONG cch = pEntry->BaseDllName.Length / sizeof(WCHAR);
        if (ContainsSubstrCaseless(pEntry->BaseDllName.Buffer, cch, pszSub))
        {
            *pBase = (ULONG_PTR)pEntry->DllBase;
            *pSize = (ULONG)pEntry->SizeOfImage;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN IsDeviceInDriverChain(PDRIVER_OBJECT pDrvObj, PDEVICE_OBJECT pTargetDev)
{
    if (!pDrvObj || !pTargetDev)
        return FALSE;
    for (PDEVICE_OBJECT pDev = pDrvObj->DeviceObject; pDev; pDev = pDev->NextDevice)
    {
        if (pDev == pTargetDev)
            return TRUE;
    }
    return FALSE;
}

static NTSTATUS OpenDriverObjectByPath(PCWSTR pszPath, OUT PDRIVER_OBJECT *ppDrvObj)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (!UserVar || !UserVar->Func.ObReferenceObjectByName ||
        !UserVar->Func.pIoDriverObjectType || !*UserVar->Func.pIoDriverObjectType)
        return STATUS_DEVICE_NOT_READY;

    UNICODE_STRING drvName = {};
    SafeInitUnicodeString(&drvName, pszPath);
    return UserVar->Func.ObReferenceObjectByName(&drvName, OBJ_CASE_INSENSITIVE, NULL, 0,
                                                  *UserVar->Func.pIoDriverObjectType, KernelMode, NULL,
                                                  (PVOID *)ppDrvObj);
}

static NTSTATUS ResolveInputClassTargets(
    _In_ PCWSTR pszClassModSub,
    _In_ PCWSTR pszClassDrvPath,
    _In_reads_(nPortDrvs) const PCWSTR *pPortDrivers,
    _In_ SIZE_T nPortDrvs,
    _Inout_ INPUT_TARGET_SLOT *pTargets,
    _Inout_ PULONG pTargetCount)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (!UserVar || !UserVar->Func.MmIsAddressValid || !UserVar->Func.ObfDereferenceObject)
        return STATUS_DEVICE_NOT_READY;

    if (*pTargetCount > 0 &&
        UserVar->Func.MmIsAddressValid(pTargets[0].ClassDevObj) &&
        UserVar->Func.MmIsAddressValid(pTargets[0].Callback))
    {
        return STATUS_SUCCESS;
    }

    *pTargetCount = 0;
    ULONG_PTR classBase = 0;
    ULONG classSize = 0;
    if (!FindModuleRangeBySubstr(pszClassModSub, &classBase, &classSize))
        return STATUS_NOT_FOUND;

    PDRIVER_OBJECT pClassDrv = NULL;
    NTSTATUS status = OpenDriverObjectByPath(pszClassDrvPath, &pClassDrv);
    if (!NT_SUCCESS(status) || !pClassDrv)
        return STATUS_NOT_FOUND;

    for (SIZE_T d = 0; d < nPortDrvs && *pTargetCount < MAX_KBD_TARGETS; d++)
    {
        PDRIVER_OBJECT pPortDrv = NULL;
        if (!NT_SUCCESS(OpenDriverObjectByPath(pPortDrivers[d], &pPortDrv)) || !pPortDrv)
            continue;

        for (PDEVICE_OBJECT pPortDev = pPortDrv->DeviceObject;
             pPortDev && *pTargetCount < MAX_KBD_TARGETS;
             pPortDev = pPortDev->NextDevice)
        {
            if (!pPortDev->DeviceExtension || !UserVar->Func.MmIsAddressValid(pPortDev->DeviceExtension))
                continue;

            PVOID *pExt = (PVOID *)pPortDev->DeviceExtension;
            const SIZE_T maxSlots = 0x200 / sizeof(PVOID);
            for (SIZE_T i = 0; i + 1 < maxSlots; i++)
            {
                if (!UserVar->Func.MmIsAddressValid(&pExt[i]) || !UserVar->Func.MmIsAddressValid(&pExt[i + 1]))
                    break;

                PDEVICE_OBJECT candDev = (PDEVICE_OBJECT)pExt[i];
                ULONG_PTR candCb = (ULONG_PTR)pExt[i + 1];
                if (candCb >= classBase && candCb < (classBase + classSize) &&
                    IsDeviceInDriverChain(pClassDrv, candDev))
                {
                    BOOLEAN bDup = FALSE;
                    for (ULONG k = 0; k < *pTargetCount; k++)
                    {
                        if (pTargets[k].ClassDevObj == candDev)
                        {
                            bDup = TRUE;
                            break;
                        }
                    }
                    if (!bDup)
                    {
                        pTargets[*pTargetCount].ClassDevObj = candDev;
                        pTargets[*pTargetCount].Callback = (PVOID)candCb;
                        (*pTargetCount)++;
                    }
                    break;
                }
            }
        }

        UserVar->Func.ObfDereferenceObject(pPortDrv);
    }

    if (*pTargetCount > 0)
    {
        PVOID pfnBaseCb = pTargets[0].Callback;
        for (PDEVICE_OBJECT pDev = pClassDrv->DeviceObject;
             pDev && *pTargetCount < MAX_KBD_TARGETS;
             pDev = pDev->NextDevice)
        {
            BOOLEAN bExists = FALSE;
            for (ULONG k = 0; k < *pTargetCount; k++)
            {
                if (pTargets[k].ClassDevObj == pDev)
                {
                    bExists = TRUE;
                    break;
                }
            }
            if (!bExists)
            {
                pTargets[*pTargetCount].ClassDevObj = pDev;
                pTargets[*pTargetCount].Callback = pfnBaseCb;
                (*pTargetCount)++;
            }
        }
    }

    UserVar->Func.ObfDereferenceObject(pClassDrv);
    return (*pTargetCount > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS ResolveKeyboardServiceCallback(VOID)
{
    EnsureInputAbortEventInit();
    if (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) == 1 && g_pGlobalUserVar && g_pGlobalUserVar->Func.KeClearEvent)
        g_pGlobalUserVar->Func.KeClearEvent(&s_InputAbortEvent);
    static const PCWSTR c_KbdPorts[] = {L"\\Driver\\Kbdhid", L"\\Driver\\i8042prt", L"\\Driver\\Termdd"};
    return ResolveInputClassTargets(L"kbdclass", L"\\Driver\\kbdclass", c_KbdPorts, ARRAY_SIZE(c_KbdPorts),
                                  s_KbdTargets, &s_KbdTargetCount);
}

static NTSTATUS ResolveMouseServiceCallback(VOID)
{
    EnsureInputAbortEventInit();
    if (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) == 1 && g_pGlobalUserVar && g_pGlobalUserVar->Func.KeClearEvent)
        g_pGlobalUserVar->Func.KeClearEvent(&s_InputAbortEvent);
    static const PCWSTR c_MouPorts[] = {L"\\Driver\\Mouhid", L"\\Driver\\i8042prt", L"\\Driver\\Termdd"};
    return ResolveInputClassTargets(L"mouclass", L"\\Driver\\MouClass", c_MouPorts, ARRAY_SIZE(c_MouPorts),
                                  s_MouTargets, &s_MouTargetCount);
}

static NTSTATUS InjectSingleKey(USHORT UnitId, USHORT MakeCode, USHORT HwFlags, ULONG ExtraInfo)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (!UserVar || !UserVar->Func.KfRaiseIrql || !UserVar->Func.KeLowerIrql || s_KbdTargetCount == 0)
        return STATUS_DEVICE_NOT_READY;

    ULONG startIdx = 0;
    ULONG endIdx = s_KbdTargetCount;
    if (UnitId != 0xFFFF)
    {
        if (UnitId >= s_KbdTargetCount)
            return STATUS_INVALID_PARAMETER;
        startIdx = UnitId;
        endIdx = UnitId + 1;
    }

    ULONG totalConsumed = 0;
    for (ULONG idx = startIdx; idx < endIdx; idx++)
    {
        if (!UserVar->Func.MmIsAddressValid(s_KbdTargets[idx].ClassDevObj) ||
            !UserVar->Func.MmIsAddressValid(s_KbdTargets[idx].Callback))
            continue;

        KBD_INPUT_DATA inputData = {};
        inputData.UnitId = (USHORT)idx;
        inputData.MakeCode = MakeCode;
        inputData.Flags = HwFlags;
        inputData.Reserved = 0;
        inputData.ExtraInformation = ExtraInfo;

        ULONG consumed = 0;
        KIRQL oldIrql = UserVar->Func.KfRaiseIrql(DISPATCH_LEVEL);
        ((PFN_KEYBOARD_CLASS_SERVICE_CALLBACK)s_KbdTargets[idx].Callback)(
            s_KbdTargets[idx].ClassDevObj, &inputData, &inputData + 1, &consumed);
        UserVar->Func.KeLowerIrql(oldIrql);
        totalConsumed += consumed;
    }

    return (totalConsumed > 0) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS InjectSingleMouse(
    USHORT UnitId,
    USHORT Flags,
    USHORT ButtonFlags,
    USHORT ButtonData,
    LONG   LastX,
    LONG   LastY,
    ULONG  ExtraInfo)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (!UserVar || !UserVar->Func.KfRaiseIrql || !UserVar->Func.KeLowerIrql || s_MouTargetCount == 0)
        return STATUS_DEVICE_NOT_READY;

    ULONG startIdx = 0;
    ULONG endIdx = s_MouTargetCount;
    if (UnitId != 0xFFFF)
    {
        if (UnitId >= s_MouTargetCount)
            return STATUS_INVALID_PARAMETER;
        startIdx = UnitId;
        endIdx = UnitId + 1;
    }

    ULONG totalConsumed = 0;
    for (ULONG idx = startIdx; idx < endIdx; idx++)
    {
        if (!UserVar->Func.MmIsAddressValid(s_MouTargets[idx].ClassDevObj) ||
            !UserVar->Func.MmIsAddressValid(s_MouTargets[idx].Callback))
            continue;

        MOU_INPUT_DATA mid = {};
        mid.UnitId = (USHORT)idx;
        mid.Flags = Flags;
        mid.ButtonFlags = ButtonFlags;
        mid.ButtonData = ButtonData;
        mid.RawButtons = 0;
        mid.LastX = LastX;
        mid.LastY = LastY;
        mid.ExtraInformation = ExtraInfo;

        ULONG consumed = 0;
        KIRQL oldIrql = UserVar->Func.KfRaiseIrql(DISPATCH_LEVEL);
        ((PFN_MOUSE_CLASS_SERVICE_CALLBACK)s_MouTargets[idx].Callback)(
            s_MouTargets[idx].ClassDevObj, &mid, &mid + 1, &consumed);
        UserVar->Func.KeLowerIrql(oldIrql);
        totalConsumed += consumed;
    }

    return (totalConsumed > 0) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static BOOLEAN DelayMilliseconds(ULONG ms)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (ms == 0 || !UserVar || KbdGetCurrentIrql() >= DISPATCH_LEVEL)
        return TRUE;

    LARGE_INTEGER interval = {};
    interval.QuadPart = -10000LL * (LONGLONG)ms;

    if (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) == 1 && UserVar->Func.KeWaitForSingleObject)
    {
        NTSTATUS st = UserVar->Func.KeWaitForSingleObject(&s_InputAbortEvent, Executive, KernelMode, FALSE, &interval);
        return (st == STATUS_TIMEOUT) ? TRUE : FALSE;
    }

    if (UserVar->Func.KeDelayExecutionThread)
        UserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &interval);
    return TRUE;
}

typedef struct _MODIFIER_MAP
{
    UCHAR  Mask;
    USHORT MakeCode;
    USHORT ExtFlags;
} MODIFIER_MAP;

static const MODIFIER_MAP c_ModifierTable[] = {
    {MK_KEY_MOD_LCTRL,  0x1D, 0},
    {MK_KEY_MOD_LSHIFT, 0x2A, 0},
    {MK_KEY_MOD_LALT,   0x38, 0},
    {MK_KEY_MOD_LWIN,   0x5B, MK_KEY_FLAG_E0},
    {MK_KEY_MOD_RCTRL,  0x1D, MK_KEY_FLAG_E0},
    {MK_KEY_MOD_RSHIFT, 0x36, 0},
    {MK_KEY_MOD_RALT,   0x38, MK_KEY_FLAG_E0},
    {MK_KEY_MOD_RWIN,   0x5C, MK_KEY_FLAG_E0},
};

static VOID SendModifiers(UCHAR modifierMask, USHORT unitId, BOOLEAN bRelease, ULONG extraInfo)
{
    if (modifierMask == 0)
        return;

    if (!bRelease)
    {
        for (SIZE_T i = 0; i < ARRAY_SIZE(c_ModifierTable); i++)
        {
            if (modifierMask & c_ModifierTable[i].Mask)
            {
                InjectSingleKey(unitId, c_ModifierTable[i].MakeCode,
                                (USHORT)(c_ModifierTable[i].ExtFlags | MK_KEY_FLAG_MAKE), extraInfo);
            }
        }
    }
    else
    {
        for (SIZE_T i = ARRAY_SIZE(c_ModifierTable); i > 0; i--)
        {
            SIZE_T idx = i - 1;
            if (modifierMask & c_ModifierTable[idx].Mask)
            {
                InjectSingleKey(unitId, c_ModifierTable[idx].MakeCode,
                                (USHORT)(c_ModifierTable[idx].ExtFlags | MK_KEY_FLAG_BREAK), extraInfo);
            }
        }
    }
}

NTSTATUS KeyboardInput::SendKey(_In_ const MK_KEY_INPUT_REQ *pReq)
{
    if (!pReq)
        return STATUS_INVALID_PARAMETER;

    NTSTATUS status = ResolveKeyboardServiceCallback();
    if (!NT_SUCCESS(status))
        return status;

    const USHORT extFlags = (USHORT)(pReq->Flags & (MK_KEY_FLAG_E0 | MK_KEY_FLAG_E1));
    const BOOLEAN bClick = (pReq->Flags & MK_KEY_FLAG_CLICK) != 0;
    const BOOLEAN bBreakOnly = (!bClick) && ((pReq->Flags & MK_KEY_FLAG_BREAK) != 0);

    if (bClick)
    {
        SendModifiers(pReq->ModifierMask, pReq->UnitId, FALSE, pReq->ExtraInformation);
        if (pReq->MakeCode != 0)
        {
            status = InjectSingleKey(pReq->UnitId, pReq->MakeCode, (USHORT)(extFlags | MK_KEY_FLAG_MAKE),
                                     pReq->ExtraInformation);
        }
        if (pReq->HoldMs > 0)
        {
            const ULONG initialDelayMs = 250;
            const ULONG repeatIntervalMs = 33;
            if (pReq->HoldMs <= initialDelayMs || pReq->MakeCode == 0)
            {
                DelayMilliseconds(pReq->HoldMs);
            }
            else
            {
                if (DelayMilliseconds(initialDelayMs))
                {
                    ULONG elapsed = initialDelayMs;
                    while (elapsed < pReq->HoldMs)
                    {
                        ULONG step = pReq->HoldMs - elapsed;
                        if (step > repeatIntervalMs)
                            step = repeatIntervalMs;
                        if (!DelayMilliseconds(step))
                            break;
                        elapsed += step;
                        if (elapsed < pReq->HoldMs)
                        {
                            InjectSingleKey(pReq->UnitId, pReq->MakeCode, (USHORT)(extFlags | MK_KEY_FLAG_MAKE),
                                            pReq->ExtraInformation);
                        }
                    }
                }
            }
        }
        if (pReq->MakeCode != 0)
        {
            NTSTATUS relSt = InjectSingleKey(pReq->UnitId, pReq->MakeCode, (USHORT)(extFlags | MK_KEY_FLAG_BREAK),
                                             pReq->ExtraInformation);
            if (!NT_SUCCESS(relSt))
                status = relSt;
        }
        SendModifiers(pReq->ModifierMask, pReq->UnitId, TRUE, pReq->ExtraInformation);
        return status;
    }

    if (!bBreakOnly)
    {
        SendModifiers(pReq->ModifierMask, pReq->UnitId, FALSE, pReq->ExtraInformation);
        if (pReq->MakeCode != 0)
        {
            status = InjectSingleKey(pReq->UnitId, pReq->MakeCode, (USHORT)(extFlags | MK_KEY_FLAG_MAKE),
                                     pReq->ExtraInformation);
        }
        return status;
    }

    if (pReq->MakeCode != 0)
    {
        status = InjectSingleKey(pReq->UnitId, pReq->MakeCode, (USHORT)(extFlags | MK_KEY_FLAG_BREAK),
                                 pReq->ExtraInformation);
    }
    SendModifiers(pReq->ModifierMask, pReq->UnitId, TRUE, pReq->ExtraInformation);
    return status;
}

NTSTATUS KeyboardInput::SendMouse(_In_ const MK_MOUSE_INPUT_REQ *pReq)
{
    if (!pReq)
        return STATUS_INVALID_PARAMETER;
    if (KbdGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_LEVEL;

    NTSTATUS status = ResolveMouseServiceCallback();
    if (!NT_SUCCESS(status))
        return status;

    if (pReq->ButtonFlags & MK_MOUSE_FLAG_CLICK)
    {
        status = InjectSingleMouse(pReq->UnitId, pReq->Flags, 0, 0, pReq->LastX, pReq->LastY, pReq->ExtraInformation);
        if (!NT_SUCCESS(status))
            return status;
        if (!DelayMilliseconds(10))
            return STATUS_CANCELLED;
        status = InjectSingleMouse(pReq->UnitId, pReq->Flags, MK_MOUSE_LEFT_DOWN, 0, pReq->LastX, pReq->LastY,
                                   pReq->ExtraInformation);
        if (!NT_SUCCESS(status))
            return status;
        DelayMilliseconds(pReq->HoldMs > 0 ? pReq->HoldMs : 25);
        return InjectSingleMouse(pReq->UnitId, pReq->Flags, MK_MOUSE_LEFT_UP, 0, pReq->LastX, pReq->LastY,
                                 pReq->ExtraInformation);
    }

    return InjectSingleMouse(pReq->UnitId, pReq->Flags, pReq->ButtonFlags, pReq->ButtonData,
                             pReq->LastX, pReq->LastY, pReq->ExtraInformation);
}

typedef BOOLEAN(NTAPI *PFN_NT_USER_SET_WINDOW_POS)(
    _In_ ULONG64 hWnd,
    _In_ ULONG64 hWndInsertAfter,
    _In_ int X,
    _In_ int Y,
    _In_ int cx,
    _In_ int cy,
    _In_ ULONG uFlags);
typedef ULONG_PTR(NTAPI *PFN_NT_USER_CALL_HWND_LOCK)(
    _In_ ULONG64 hWnd,
    _In_ ULONG dwRoutine);
typedef ULONG64(NTAPI *PFN_NT_USER_GET_FOREGROUND_WINDOW)(VOID);
typedef ULONG_PTR(NTAPI *PFN_NT_USER_QUERY_WINDOW)(
    _In_ ULONG64 hWnd,
    _In_ ULONG Index);
typedef BOOLEAN(NTAPI *PFN_NT_USER_ATTACH_THREAD_INPUT)(
    _In_ ULONG idAttach,
    _In_ ULONG idAttachTo,
    _In_ BOOLEAN fAttach);
typedef BOOLEAN(NTAPI *PFN_NT_USER_GET_WINDOW_PLACEMENT)(
    _In_ ULONG64 hWnd,
    _Inout_ PVOID lpwndpl);
typedef BOOLEAN(NTAPI *PFN_NT_USER_SHOW_WINDOW)(
    _In_ ULONG64 hWnd,
    _In_ LONG nCmdShow);

static PULONG s_pShadowWin32Table = NULL;
static ULONG s_ShadowWin32Limit = 0;

static PFN_NT_USER_SET_WINDOW_POS s_pfnCachedSetWindowPos = NULL;
static PFN_NT_USER_CALL_HWND_LOCK s_pfnCachedCallHwndLock = NULL;
static PFN_NT_USER_GET_FOREGROUND_WINDOW s_pfnCachedGetForegroundWindow = NULL;
static PFN_NT_USER_QUERY_WINDOW s_pfnCachedQueryWindow = NULL;
static PFN_NT_USER_ATTACH_THREAD_INPUT s_pfnCachedAttachThreadInput = NULL;
static PFN_NT_USER_GET_WINDOW_PLACEMENT s_pfnCachedGetWindowPlacement = NULL;
static PFN_NT_USER_SHOW_WINDOW s_pfnCachedShowWindow = NULL;
static ULONG s_CachedHwndLockRoutine = 0;

static __forceinline BOOLEAN KbdIsUserPtr(const VOID *p)
{
    ULONG_PTR v = (ULONG_PTR)p;
    return v >= 0x10000ULL && v < 0x00007FFFFFFF0000ULL;
}

static PVOID FindUserModuleBaseByName(PCWSTR targetName)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    if (!UserVar || !UserVar->Func.PsGetProcessPeb || !UserVar->Func.IoGetCurrentProcess)
        return NULL;

    PEPROCESS pProc = UserVar->Func.IoGetCurrentProcess();
    if (!pProc)
        return NULL;

    PUCHAR pPeb = (PUCHAR)UserVar->Func.PsGetProcessPeb(pProc);
    if (!KbdIsUserPtr(pPeb))
        return NULL;

    PVOID result = NULL;
    __try
    {
        PUCHAR pLdr = *(PUCHAR *)(pPeb + 0x18);
        if (!KbdIsUserPtr(pLdr))
            return NULL;

        PLIST_ENTRY pHead = (PLIST_ENTRY)(pLdr + 0x10);
        PLIST_ENTRY pCur = pHead->Flink;
        for (ULONG count = 0; count < 256 && KbdIsUserPtr(pCur) && pCur != pHead; count++)
        {
            PUCHAR pEntry = (PUCHAR)pCur;
            PVOID dllBase = *(PVOID *)(pEntry + 0x30);
            USHORT nameLen = *(USHORT *)(pEntry + 0x58);
            PWSTR nameBuf = *(PWSTR *)(pEntry + 0x60);

            if (dllBase && KbdIsUserPtr(dllBase) && nameLen > 0 && KbdIsUserPtr(nameBuf))
            {
                ULONG cch = nameLen / sizeof(WCHAR);
                if (ContainsSubstrCaseless(nameBuf, cch, targetName))
                {
                    result = dllBase;
                    break;
                }
            }
            pCur = pCur->Flink;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        result = NULL;
    }
    return result;
}

static ULONG ExtractWin32uSyscallFromUserExport(PVOID win32uBase, PCSTR funcName)
{
    if (!win32uBase || !funcName)
        return 0;

    ULONG cch = 0;
    while (funcName[cch] != '\0')
        cch++;

    ULONG_PTR fnAddr = 0;
    if (!Utils::GetModuleExport((ULONG_PTR)win32uBase, Utils::HashStringA((PCHAR)funcName, cch, TRUE), &fnAddr) ||
        !KbdIsUserPtr((PVOID)fnAddr))
        return 0;

    ULONG syscallId = 0;
    __try
    {
        const UCHAR *p = (const UCHAR *)fnAddr;
        for (ULONG i = 0; i + 8 <= 24; i++)
        {
            if (p[i] == 0x4C && p[i + 1] == 0x8B && p[i + 2] == 0xD1 && p[i + 3] == 0xB8)
            {
                syscallId = *(const ULONG *)&p[i + 4];
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        syscallId = 0;
    }
    return syscallId;
}

static ULONG ExtractSetForegroundRoutineFromUser32(PVOID user32Base)
{
    if (!user32Base)
        return 0;

    ULONG_PTR fnAddr = 0;
    if (!Utils::GetModuleExport((ULONG_PTR)user32Base,
                                Utils::HashStringA((PCHAR)"SetForegroundWindow", 19, TRUE), &fnAddr) ||
        !KbdIsUserPtr((PVOID)fnAddr))
        return 0;

    ULONG routine = 0;
    __try
    {
        const UCHAR *p = (const UCHAR *)fnAddr;
        for (ULONG i = 0; i + 5 <= 16; i++)
        {
            if (p[i] == 0xBA)
            {
                routine = *(const ULONG *)&p[i + 1];
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        routine = 0;
    }
    return routine;
}

static BOOLEAN TryExtractShadowWin32(_In_ PUCHAR pCode, _In_ ULONG scanLen, _In_ ULONG_PTR kBase, _In_ ULONG_PTR kEnd)
{
    for (ULONG i = 0; i + 14 <= scanLen; i++)
    {
        if ((i & 0xFFF) == 0 && (!KbdIsValidPtr(pCode + i) || !KbdIsValidPtr(pCode + i + 14)))
        {
            i |= 0xFFF;
            continue;
        }
        if (pCode[i] == 0x4C && pCode[i + 1] == 0x8D && pCode[i + 2] == 0x15 &&
            pCode[i + 7] == 0x4C && pCode[i + 8] == 0x8D && pCode[i + 9] == 0x1D)
        {
            LONG dispShadow = *(PLONG)(pCode + i + 10);
            ULONG_PTR shadowAddr = (ULONG_PTR)(pCode + i + 14 + dispShadow);
            if (shadowAddr >= kBase && shadowAddr + 0x40 <= kEnd && KbdIsValidPtr((PVOID)(shadowAddr + 0x30)))
            {
                PULONG pTable = *(PULONG *)(shadowAddr + 0x20);
                ULONG limit = *(PULONG)(shadowAddr + 0x30);
                if (pTable && KbdIsValidPtr(pTable) && limit > 100 && limit < 4096)
                {
                    s_pShadowWin32Table = pTable;
                    s_ShadowWin32Limit = limit;
                    DBG("[+] KeyboardInput: Located Shadow Win32 SSDT @ 0x%p (Limit=%lu)", (PVOID)pTable, limit);
                    return TRUE;
                }
            }
        }
    }
    return FALSE;
}

static BOOLEAN ResolveShadowWin32Ssdt(VOID)
{
    if (s_pShadowWin32Table && s_ShadowWin32Limit > 0)
        return TRUE;

    if (!g_pPersistentModuleListAnchor || !g_pPersistentModuleListAnchor->DllBase || g_pPersistentModuleListAnchor->SizeOfImage == 0)
        return FALSE;

    ULONG_PTR kBase = (ULONG_PTR)g_pPersistentModuleListAnchor->DllBase;
    ULONG_PTR kEnd = kBase + (ULONG_PTR)g_pPersistentModuleListAnchor->SizeOfImage;

    ULONG64 lstar = __readmsr(0xC0000082);
    if (lstar >= kBase && lstar + 1536 <= kEnd && TryExtractShadowWin32((PUCHAR)lstar, 1536, kBase, kEnd))
        return TRUE;

    ULONG_PTR kTextStart = 0, kTextEnd = 0;
    if (Utils::GetModuleTextSection(kBase, &kTextStart, &kTextEnd) && kTextEnd > kTextStart)
        return TryExtractShadowWin32((PUCHAR)kTextStart, (ULONG)(kTextEnd - kTextStart), kBase, kEnd);

    return FALSE;
}

static PVOID ResolveWin32uSyscall(_In_ ULONG syscallId)
{
    if (syscallId < 0x1000 || !ResolveShadowWin32Ssdt())
        return NULL;
    ULONG idx = syscallId - 0x1000;
    if (idx >= s_ShadowWin32Limit || !KbdIsValidPtr(&s_pShadowWin32Table[idx]))
        return NULL;
    LONG offset = (LONG)s_pShadowWin32Table[idx];
    ULONG_PTR fnVa = (ULONG_PTR)s_pShadowWin32Table + (LONG_PTR)(offset >> 4);
    if (!KbdIsValidPtr((PVOID)fnVa))
        return NULL;
    return (PVOID)fnVa;
}

static PVOID ResolveWin32uProcByName(PCSTR funcName, PVOID *pCacheSlot)
{
    if (pCacheSlot && *pCacheSlot)
        return *pCacheSlot;

    PVOID win32uBase = FindUserModuleBaseByName(MK_OBF_WSTR(L"win32u.dll"));
    ULONG scId = ExtractWin32uSyscallFromUserExport(win32uBase, funcName);
    if (scId == 0)
        return NULL;

    PVOID fn = ResolveWin32uSyscall(scId);
    if (fn && pCacheSlot)
        *pCacheSlot = fn;
    return fn;
}

NTSTATUS KeyboardInput::SetWindowTopmost(_In_ const MK_SET_WINDOW_TOPMOST_REQ *pReq)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!pReq || pReq->hWnd == 0)
        return STATUS_INVALID_PARAMETER;
    if (KbdGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_LEVEL;
    if ((pReq->Flags & (MK_WND_FLAG_TOPMOST | MK_WND_FLAG_NOTOPMOST | MK_WND_FLAG_FOREGROUND)) == 0)
        return STATUS_INVALID_PARAMETER;
    if (!uv || !uv->Func.PsGetCurrentThreadWin32Thread || uv->Func.PsGetCurrentThreadWin32Thread() == NULL)
    {
        DBG("[-] SetWindowTopmost: Calling thread is not a GUI Win32Thread");
        return STATUS_INVALID_THREAD;
    }

    NTSTATUS status = STATUS_SUCCESS;
    __try
    {
        BOOLEAN wantForeground = ((pReq->Flags & MK_WND_FLAG_FOREGROUND) != 0) ||
                                 (((pReq->Flags & MK_WND_FLAG_TOPMOST) != 0) &&
                                  ((pReq->Flags & MK_WND_FLAG_NOACTIVATE) == 0));

        if (pReq->Flags & (MK_WND_FLAG_TOPMOST | MK_WND_FLAG_NOTOPMOST))
        {
            PFN_NT_USER_SET_WINDOW_POS pfnSetWindowPos = NULL;
            if (pReq->SyscallSetWindowPos != 0)
            {
                pfnSetWindowPos = (PFN_NT_USER_SET_WINDOW_POS)ResolveWin32uSyscall(pReq->SyscallSetWindowPos);
            }
            else
            {
                if (!s_pfnCachedSetWindowPos)
                {
                    PVOID win32uBase = FindUserModuleBaseByName(MK_OBF_WSTR(L"win32u.dll"));
                    ULONG scId = ExtractWin32uSyscallFromUserExport(win32uBase, "NtUserSetWindowPos");
                    if (scId != 0)
                        s_pfnCachedSetWindowPos = (PFN_NT_USER_SET_WINDOW_POS)ResolveWin32uSyscall(scId);
                }
                pfnSetWindowPos = s_pfnCachedSetWindowPos;
            }
            if (!pfnSetWindowPos)
                return STATUS_PROCEDURE_NOT_FOUND;

            ULONG64 hInsertAfter = (pReq->Flags & MK_WND_FLAG_NOTOPMOST) ? (ULONG64)(LONG64)-2 : (ULONG64)(LONG64)-1;
            ULONG uFlags = (pReq->Flags & MK_WND_FLAG_NOACTIVATE) ? 0x0053u : 0x0043u;
            BOOLEAN ok = pfnSetWindowPos(pReq->hWnd, hInsertAfter, 0, 0, 0, 0, uFlags);
            if (!ok)
                status = STATUS_UNSUCCESSFUL;
        }

        if (NT_SUCCESS(status) && wantForeground)
        {
            PFN_NT_USER_CALL_HWND_LOCK pfnCallHwndLock = (pReq->SyscallCallHwndLock != 0)
                ? (PFN_NT_USER_CALL_HWND_LOCK)ResolveWin32uSyscall(pReq->SyscallCallHwndLock)
                : (PFN_NT_USER_CALL_HWND_LOCK)ResolveWin32uProcByName("NtUserCallHwndLock", (PVOID *)&s_pfnCachedCallHwndLock);
            if (!pfnCallHwndLock)
                return STATUS_PROCEDURE_NOT_FOUND;

            ULONG routine = pReq->HwndLockRoutine;
            if (routine == 0)
            {
                if (s_CachedHwndLockRoutine == 0)
                {
                    PVOID user32Base = FindUserModuleBaseByName(MK_OBF_WSTR(L"user32.dll"));
                    s_CachedHwndLockRoutine = ExtractSetForegroundRoutineFromUser32(user32Base);
                }
                routine = s_CachedHwndLockRoutine;
            }
            if (routine == 0)
                return STATUS_PROCEDURE_NOT_FOUND;

            PFN_NT_USER_GET_WINDOW_PLACEMENT pfnGetPlacement = (PFN_NT_USER_GET_WINDOW_PLACEMENT)ResolveWin32uProcByName(
                "NtUserGetWindowPlacement", (PVOID *)&s_pfnCachedGetWindowPlacement);
            PFN_NT_USER_SHOW_WINDOW pfnShowWindow = (PFN_NT_USER_SHOW_WINDOW)ResolveWin32uProcByName(
                "NtUserShowWindow", (PVOID *)&s_pfnCachedShowWindow);
            if (pfnGetPlacement && pfnShowWindow &&
                uv->Func.ZwAllocateVirtualMemory && uv->Func.ZwFreeVirtualMemory)
            {
                PVOID pUserPl = NULL;
                SIZE_T plSize = 64;
                if (NT_SUCCESS(uv->Func.ZwAllocateVirtualMemory(
                        ZwCurrentProcess(), &pUserPl, 0, &plSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) && pUserPl)
                {
                    KbdZeroMem(pUserPl, 44);
                    *(ULONG *)pUserPl = 44;
                    if (pfnGetPlacement(pReq->hWnd, pUserPl))
                    {
                        ULONG showCmd = *(ULONG *)((PUCHAR)pUserPl + 8);
                        if (showCmd == 2) // SW_SHOWMINIMIZED
                            pfnShowWindow(pReq->hWnd, 9); // SW_RESTORE
                    }
                    SIZE_T freeSize = 0;
                    uv->Func.ZwFreeVirtualMemory(ZwCurrentProcess(), &pUserPl, &freeSize, MEM_RELEASE);
                }
            }

            PFN_NT_USER_GET_FOREGROUND_WINDOW pfnGetFgWnd = (PFN_NT_USER_GET_FOREGROUND_WINDOW)ResolveWin32uProcByName(
                "NtUserGetForegroundWindow", (PVOID *)&s_pfnCachedGetForegroundWindow);
            PFN_NT_USER_QUERY_WINDOW pfnQueryWnd = (PFN_NT_USER_QUERY_WINDOW)ResolveWin32uProcByName(
                "NtUserQueryWindow", (PVOID *)&s_pfnCachedQueryWindow);
            PFN_NT_USER_ATTACH_THREAD_INPUT pfnAttachInput = (PFN_NT_USER_ATTACH_THREAD_INPUT)ResolveWin32uProcByName(
                "NtUserAttachThreadInput", (PVOID *)&s_pfnCachedAttachThreadInput);

            ULONG curTid = uv->Func.PsGetCurrentThreadId ? HandleToULong(uv->Func.PsGetCurrentThreadId()) : pReq->CallerTid;
            ULONG fgTid = 0;
            BOOLEAN attached = FALSE;
            if (pfnGetFgWnd && pfnQueryWnd && pfnAttachInput && curTid != 0)
            {
                ULONG64 hFgWnd = pfnGetFgWnd();
                if (hFgWnd != 0 && hFgWnd != pReq->hWnd)
                {
                    fgTid = (ULONG)pfnQueryWnd(hFgWnd, 2);
                    if (fgTid != 0 && fgTid != curTid)
                        attached = pfnAttachInput(curTid, fgTid, TRUE);
                }
            }

            ULONG_PTR fgRes = pfnCallHwndLock(pReq->hWnd, routine);

            if (attached && pfnAttachInput)
                pfnAttachInput(curTid, fgTid, FALSE);

            if (fgRes == 0 || (pfnGetFgWnd && pfnGetFgWnd() != pReq->hWnd))
            {
                DBG("[-] SetWindowTopmost: Foreground activation failed (hWnd=0x%llX, attached=%d, fgRes=%llu)",
                    pReq->hWnd, attached, (ULONG64)fgRes);
                status = STATUS_UNSUCCESSFUL;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = GetExceptionCode();
        DBG("[-] SetWindowTopmost: Exception 0x%08X", status);
    }
    return status;
}

VOID KeyboardInput::AbortPendingWaits()
{
    EnsureInputAbortEventInit();
    if (_InterlockedCompareExchange(&s_InputAbortInit, 1, 1) == 1 && g_pGlobalUserVar && g_pGlobalUserVar->Func.KeSetEvent)
        g_pGlobalUserVar->Func.KeSetEvent(&s_InputAbortEvent, IO_NO_INCREMENT, FALSE);
}

NTSTATUS KeyboardInput::CloseDevice()
{
    AbortPendingWaits();
    KbdZeroMem(s_KbdTargets, sizeof(s_KbdTargets));
    s_KbdTargetCount = 0;
    KbdZeroMem(s_MouTargets, sizeof(s_MouTargets));
    s_MouTargetCount = 0;
    DBG("[+] KeyboardInput::CloseDevice: Cleared input target slots");
    return STATUS_SUCCESS;
}
