#include "Common.h"
#include "DrvSecurity.h"
#include "KeyboardInput.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "Auth.h"
#include "Main.h"
#include "Shm.h"
#include "Struct.h"
#include "Utils.h"
#include "VtEngine.h"
#include <intrin.h>

PMACHENIKE_KERNEL_INTERFACE g_pGlobalUserVar = NULL;
PKLDR_DATA_TABLE_ENTRY g_pPersistentModuleListAnchor = NULL;

static PDRIVER_OBJECT g_pDriverObj = NULL;
static PVOID g_pDriverActualPoolBase = NULL;
static LONG s_ManualMapMode = 0;

static DRV_BOOT_CONFIG_EX g_BootConfigEx = {};
static BOOLEAN g_bHasBootConfig = FALSE;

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

static NTSTATUS InitUserVar(IN PKLDR_DATA_TABLE_ENTRY DriverSection, OUT MACHENIKE_KERNEL_INTERFACE **pUserVar)
{
    if (!DriverSection || !DriverSection->InLoadOrderLinks.Flink || !pUserVar)
        return STATUS_INVALID_PARAMETER;

    static const ULONG FunctionArray[] = {
        str_RtlGetVersion,
        str_RtlInitUnicodeString,
        str_IoAllocateMdl,
        str_IoFreeMdl,
        str_IoCreateDevice,
        str_IoCreateSymbolicLink,
        str_IoDeleteDevice,
        str_IoDeleteSymbolicLink,
        str_IofCompleteRequest,
        str_DbgPrint,
        str_ProbeForRead,
        str_ProbeForWrite,
        str_ExAllocatePoolWithTag,
        str_ExFreePoolWithTag,
        str_ZwOpenSection,
        str_ZwClose,
        str_MmProbeAndLockPages,
        str_MmUnlockPages,
        str_MmMapLockedPagesSpecifyCache,
        str_MmGetPhysicalMemoryRanges,
        str_KeGetCurrentIrql,
        str_KeQueryActiveProcessors,
        str_KeSetSystemAffinityThread,
        str_KeRevertToUserAffinityThread,
        str_KeQuerySystemTimePrecise,
        str_PsGetCurrentProcessId,
        str_PsGetProcessId,
        str_PsGetProcessExitStatus,
        str_PsAcquireProcessExitSynchronization,
        str_PsReleaseProcessExitSynchronization,
        str_PsGetProcessImageFileName,
        str_memset,
        str_memcpy,
        str_memmove,
        str_strlen,
        str_RtlCopyMemory,
        str_RtlZeroMemory,
        str_KeDelayExecutionThread,
        str_KeQueryPerformanceCounter,
        str_IoAllocateIrp,
        str_IoFreeIrp,
        str_KeInitializeEvent,
        str_KeWaitForSingleObject,
        str_KeSetEvent,
        str_ZwCreateFile,
        str_ZwReadFile,
        str_ZwWriteFile,
        str_ZwDeviceIoControlFile,
        str_IoGetDeviceInterfaces,
        str_ObReferenceObjectByHandle,
        str_ObfDereferenceObject,
        str_MmAllocateContiguousMemorySpecifyCache,
        str_MmFreeContiguousMemory,
        str_IoGetDeviceObjectPointer,
        str_IoAttachDeviceToDeviceStack,
        str_IoDetachDevice,
        str_IoCallDriver,
        str_ExAcquireFastMutex,
        str_ExReleaseFastMutex,
        str_MmGetVirtualForPhysical,
        str_RtlPcToFileHeader,
        str_MmIsAddressValid,
        str_MmBuildMdlForNonPagedPool,
        str_IoGetLowerDeviceObject,
        str_ObfReferenceObject,
        str_IoCancelIrp,
        str_KeInitializeSpinLock,
        str_KeAcquireSpinLockRaiseToDpc,
        str_KeReleaseSpinLock,
        str_KeLowerIrql,
        str_KfRaiseIrql,
        str_KeInitializeMutex,
        str_KeReleaseMutex,
        str_KeClearEvent,
        str_KeQueryTimeIncrement,
        str_KeCancelTimer,
        str_PsInitialSystemProcess,
        str_PsThreadType,
        str_KeSetTimerEx,
        str_KeInitializeDpc,
        str_KeInitializeTimerEx,
        str_ExQueueWorkItem,
        str_MmFreePagesFromMdl,
        str_IoReuseIrp,
        str_ObReferenceObjectByName,
        str_IoDriverObjectType,
        str_KeQueryActiveProcessorCount,
        str_IoGetCurrentProcess,
        str_PsGetProcessSectionBaseAddress,
        str_ExAllocatePool2,
        str___C_specific_handler,
        str__snprintf,
        str__vsnprintf,
        str_ZwMapViewOfSection,
        str_ZwUnmapViewOfSection,
        str_MmAllocateMappingAddress,
        str_MmFreeMappingAddress,
        str_PsLookupProcessByProcessId,
        str_ZwOpenProcess,
        str_ZwTerminateProcess,
        str_ZwAllocateVirtualMemory,
        str_ZwFreeVirtualMemory,
        str_KeStackAttachProcess,
        str_KeUnstackDetachProcess,
        str_RtlGetCompressionWorkSpaceSize,
        str_RtlCompressBuffer,
        str_RtlDecompressBuffer,
        str_MmAllocatePagesForMdl,
        str_MmUnmapLockedPages,
        str_PsCreateSystemThread,
        str_ZwUnloadDriver,
        str_KeWaitForMultipleObjects,
        str_ZwCreateKey,
        str_ZwOpenKey,
        str_ZwQueryValueKey,
        str_ZwSetValueKey,
        str_KeSetPriorityThread,
        str_ZwCreateSection,
        str_ZwCreateEvent,
        str_ZwOpenEvent,
        str_MmMapViewInSystemSpace,
        str_MmUnmapViewInSystemSpace,
        str_RtlCreateSecurityDescriptor,
        str_RtlSetDaclSecurityDescriptor,
        str_RtlCreateAcl,
        str_RtlAddAccessAllowedAce,
        str_SeExports,
        str_PsGetCurrentThreadWin32Thread,
        str_PsGetThreadWin32Thread,
        str_PsGetProcessPeb,
        str_PsLookupThreadByThreadId,
        str_IoThreadToProcess,
        str_KeInitializeApc,
        str_KeInsertQueueApc,
        str_PsGetCurrentThreadId,
    };
    static_assert(sizeof(FunctionArray) / sizeof(FunctionArray[0]) * sizeof(ULONG_PTR) ==
                      FIELD_OFFSET(MACHENIKE_PFN, WskRegister),
                  "FunctionArray / MACHENIKE_PFN alignment mismatch");

    MACHENIKE_PFN pfnTable = {};
    for (PLIST_ENTRY pListEntry = DriverSection->InLoadOrderLinks.Flink; pListEntry != &DriverSection->InLoadOrderLinks;
         pListEntry = pListEntry->Flink)
    {
        PKLDR_DATA_TABLE_ENTRY pEntry = CONTAINING_RECORD(pListEntry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (!pEntry->DllBase || !pEntry->BaseDllName.Buffer)
            continue;

        ULONG cchName = pEntry->BaseDllName.Length / sizeof(WCHAR);
        ULONG u32ModuleName = Utils::HashStringW(pEntry->BaseDllName.Buffer, cchName, TRUE);
        if (u32ModuleName != wstr_Ntoskrnl && !ContainsSubstrCaseless(pEntry->BaseDllName.Buffer, cchName, L"ntoskrnl"))
            continue;

        ULONG_PTR *tableAsArray = (ULONG_PTR *)&pfnTable;
        for (size_t i = 0; i < ARRAY_SIZE(FunctionArray); i++)
        {
            if (Utils::GetModuleExport((ULONG_PTR)pEntry->DllBase, FunctionArray[i], &tableAsArray[i]))
                continue;

            if (FunctionArray[i] == str_KeQueryPerformanceCounter)
            {
                BOOLEAN bHalFound = FALSE;
                for (PLIST_ENTRY pHalEntry = DriverSection->InLoadOrderLinks.Flink;
                     pHalEntry != &DriverSection->InLoadOrderLinks; pHalEntry = pHalEntry->Flink)
                {
                    PKLDR_DATA_TABLE_ENTRY pHal =
                        CONTAINING_RECORD(pHalEntry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                    if (pHal->DllBase && pHal->BaseDllName.Buffer)
                    {
                        ULONG cchHal = pHal->BaseDllName.Length / sizeof(WCHAR);
                        if (ContainsSubstrCaseless(pHal->BaseDllName.Buffer, cchHal, L"hal") &&
                            Utils::GetModuleExport((ULONG_PTR)pHal->DllBase, str_KeQueryPerformanceCounter,
                                                   &tableAsArray[i]))
                        {
                            bHalFound = TRUE;
                            break;
                        }
                    }
                }
                if (bHalFound)
                    continue;
            }

            if (FunctionArray[i] == str_ExAllocatePool2)
            {
                tableAsArray[i] = 0;
                continue;
            }
            return STATUS_NOT_FOUND;
        }

        if (!pfnTable.ExAllocatePoolWithTag || !pfnTable.memset || !pfnTable.memcpy || !pfnTable.RtlCopyMemory ||
            !pfnTable.RtlZeroMemory)
            return STATUS_NOT_FOUND;

        MACHENIKE_KERNEL_INTERFACE *UserVar = (MACHENIKE_KERNEL_INTERFACE *)pfnTable.ExAllocatePoolWithTag(
            NonPagedPool, sizeof(MACHENIKE_KERNEL_INTERFACE), MK_POOL_TAG);
        if (!UserVar)
            return STATUS_INSUFFICIENT_RESOURCES;

        pfnTable.memset(UserVar, 0, sizeof(MACHENIKE_KERNEL_INTERFACE));
        pfnTable.memcpy(&UserVar->Func, &pfnTable, sizeof(MACHENIKE_PFN));

        RTL_OSVERSIONINFOW versInfo = {};
        versInfo.dwOSVersionInfoSize = sizeof(versInfo);
        NTSTATUS status = UserVar->Func.RtlGetVersion(&versInfo);
        if (!NT_SUCCESS(status))
        {
            UserVar->Func.ExFreePoolWithTag(UserVar, MK_POOL_TAG);
            return status;
        }

        UserVar->NtBuildNumber.QuadPart = (LONGLONG)versInfo.dwBuildNumber;
        UserVar->NtBuildNumberAddr.QuadPart = (LONGLONG)&UserVar->NtBuildNumber.QuadPart;
        UserVar->Cr3.QuadPart = __readcr3();
        UserVar->KernelBase.QuadPart = (LONGLONG)pEntry->DllBase;
        g_pPersistentModuleListAnchor = pEntry;

        pfnTable.memcpy(UserVar->SipHashKey, g_SipHashKey, sizeof(UserVar->SipHashKey));
        UserVar->Step = 30;
        UserVar->Salt4 = 0x4D43484EU;

        DBG("[+] InitUserVar: Resolved %llu exports, KernelBase=0x%p, NtBuild=%lld",
            (ULONG64)ARRAY_SIZE(FunctionArray), (PVOID)UserVar->KernelBase.QuadPart, UserVar->NtBuildNumber.QuadPart);
        *pUserVar = UserVar;
        return STATUS_SUCCESS;
    }

    DBG("[-] InitUserVar: Failed to locate ntoskrnl.exe");
    return STATUS_NOT_FOUND;
}

static VOID DriverUnload(PDRIVER_OBJECT pDriverObj)
{
    UNREFERENCED_PARAMETER(pDriverObj);
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    DBG("[*] DriverUnload: Unloading MapleDrv driver...");

#if ENABLE_VT_FRAMEWORK
    VtEngine::Cleanup(UserVar);
    DBG("[*] DriverUnload: VtEngine::Cleanup completed");
#endif

    Shm::Shutdown();
    KeyboardInput::CloseDevice();
    Auth::Reset();
    LeechCoreEngine::Cleanup();

    if (UserVar && UserVar->Func.ExFreePoolWithTag)
    {
        g_pGlobalUserVar = NULL;
        UserVar->Func.ExFreePoolWithTag(UserVar, MK_POOL_TAG);
    }
    DBG("[+] DriverUnload: Unload complete");
}

NTSTATUS DriverMain::Initialize(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath)
{
    if (!pDriverObj)
        return STATUS_INVALID_PARAMETER;

    PKLDR_DATA_TABLE_ENTRY pHostDriverSection = (PKLDR_DATA_TABLE_ENTRY)pDriverObj->DriverSection;
    if (!pHostDriverSection)
        return STATUS_INVALID_PARAMETER;

    g_pDriverObj = pDriverObj;
    MACHENIKE_KERNEL_INTERFACE *UserVar = NULL;
    NTSTATUS status = InitUserVar(pHostDriverSection, &UserVar);
    if (!NT_SUCCESS(status))
        return status;

    g_pGlobalUserVar = UserVar;

    NTSTATUS lcStatus = LeechCoreEngine::Initialize(UserVar);
    UNREFERENCED_PARAMETER(lcStatus);
    DBG("[*] MapleDrv::Initialize: LeechCoreEngine::Initialize -> 0x%08X", lcStatus);

    BOOLEAN bIsManualMap = (MK_ENABLE_MANUAL_MAP != 0);
    __try
    {
        const PDRV_BOOT_CONFIG pProbeCfg = (PDRV_BOOT_CONFIG)pRegistryPath;
        if (pProbeCfg &&
            (UserVar->Func.MmIsAddressValid ? UserVar->Func.MmIsAddressValid(pProbeCfg) : TRUE) &&
            pProbeCfg->Magic == DRV_BOOT_CONFIG_MAGIC)
        {
            bIsManualMap = TRUE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    InterlockedExchange(&s_ManualMapMode, bIsManualMap ? 1 : 0);

    ULONG vtBootFlags = DRV_BOOT_FLAG_ENABLE_VT;
    if (bIsManualMap)
    {
        __try
        {
            const PDRV_BOOT_CONFIG_EX pBootCfgEx = (PDRV_BOOT_CONFIG_EX)pRegistryPath;
            if (pBootCfgEx && pBootCfgEx->Base.Magic == DRV_BOOT_CONFIG_MAGIC)
            {
                vtBootFlags = pBootCfgEx->Base.Flags;
                UserVar->Func.memcpy(&g_BootConfigEx, pBootCfgEx, sizeof(g_BootConfigEx));
                g_bHasBootConfig = TRUE;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            vtBootFlags = 0;
        }
    }

#if ENABLE_VT_FRAMEWORK
    DBG("[*] MapleDrv::DriverEntry: Mode=%s, calling VtEngine::Initialize(flags=0x%08X)...",
        bIsManualMap ? "ManualMap" : "NormalSCM", vtBootFlags);
    VtEngine::Initialize(UserVar, vtBootFlags);
    DBG("[*] MapleDrv::DriverEntry: VtEngine active=%d", (int)VtEngine::IsActive());
#endif

    if (bIsManualMap)
    {
        BOOLEAN bIsHostRealDriverObj = (pDriverObj->Size == sizeof(DRIVER_OBJECT));
        g_pDriverActualPoolBase = pDriverObj->DeviceObject;
        pDriverObj->DeviceObject = NULL;
        if (bIsHostRealDriverObj)
        {
            pDriverObj->DriverUnload = DriverUnload;
            DBG("[+] ManualMap: Registered DriverUnload on host DRIVER_OBJECT");
        }
        else
        {
            RtlZeroMemory(pDriverObj, sizeof(DRIVER_OBJECT));
            g_pDriverObj = NULL;
            DBG("[+] ManualMap: Cleared synthetic DRIVER_OBJECT");
        }
    }
    else
    {
        Auth::Initialize();
        pDriverObj->DriverUnload = DriverUnload;
        status = Shm::Initialize(pDriverObj, UserVar);
        if (!NT_SUCCESS(status))
        {
            DBG("[-] NormalSCM: Shm::Initialize failed (0x%08X)", status);
            DriverUnload(pDriverObj);
            return status;
        }
        DBG("[+] NormalSCM: Zero-IOCTL SHM Control Mailbox ready");
    }

    return STATUS_SUCCESS;
}


BOOLEAN MachenikeReadMsrSafe(ULONG MsrIndex, PULONG64 pValue)
{
    if (!pValue)
        return FALSE;
    __try
    {
        *pValue = __readmsr(MsrIndex);
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        *pValue = 0;
        return FALSE;
    }
}

BOOLEAN MachenikeGetCpuid(ULONG FunctionId, PULONG pEax, PULONG pEbx, PULONG pEcx, PULONG pEdx)
{
    if (!pEax || !pEbx || !pEcx || !pEdx)
        return FALSE;
    INT32 regs[4] = {0};
    __try
    {
        __cpuid(regs, (INT32)FunctionId);
        *pEax = (ULONG)regs[0];
        *pEbx = (ULONG)regs[1];
        *pEcx = (ULONG)regs[2];
        *pEdx = (ULONG)regs[3];
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        *pEax = 0;
        *pEbx = 0;
        *pEcx = 0;
        *pEdx = 0;
        return FALSE;
    }
}

VOID DriverMain::ResolveTargetProcessInfo(ULONG64 pid, ULONG64 *outCr3, ULONG64 *outBase)
{
    if (outCr3)
        *outCr3 = 0;
    if (outBase)
        *outBase = 0;

    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!pid || !uv || !uv->Func.PsLookupProcessByProcessId || !uv->Func.ObfDereferenceObject)
        return;

    PEPROCESS pProc = NULL;
    if (!NT_SUCCESS(uv->Func.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &pProc)) || !pProc)
        return;

    if (uv->Func.PsGetProcessExitStatus && uv->Func.PsGetProcessExitStatus(pProc) != STATUS_PENDING)
    {
        uv->Func.ObfDereferenceObject(pProc);
        return;
    }

    ULONG64 cr3 = 0;
    __try
    {
        cr3 = *(volatile PULONG64)((PUCHAR)pProc + 0x28);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        cr3 = 0;
    }
    if (cr3 == 0 && uv->Func.KeStackAttachProcess && uv->Func.KeUnstackDetachProcess)
    {
        KAPC_STATE apc = {};
        uv->Func.KeStackAttachProcess(pProc, &apc);
        cr3 = __readcr3();
        uv->Func.KeUnstackDetachProcess(&apc);
    }

    ULONG64 base = 0;
    if (uv->Func.PsGetProcessSectionBaseAddress)
    {
        __try
        {
            base = (ULONG64)(ULONG_PTR)uv->Func.PsGetProcessSectionBaseAddress(pProc);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            base = 0;
        }
    }

    uv->Func.ObfDereferenceObject(pProc);

    if (outCr3)
        *outCr3 = cr3;
    if (outBase)
        *outBase = base;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath)
{
    return DriverMain::Initialize(pDriverObj, pRegistryPath);
}
