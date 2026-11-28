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
