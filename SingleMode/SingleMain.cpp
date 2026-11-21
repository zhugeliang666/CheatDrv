#include "Common.h"
#include "DrvSecurity.h"
#include "KeyboardInput.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "SingleMain.h"
#include "Struct.h"
#include "Utils.h"
#include "VtEngine.h"
#include <intrin.h>

PMACHENIKE_KERNEL_INTERFACE g_pGlobalUserVar = NULL;
PKLDR_DATA_TABLE_ENTRY g_pPersistentModuleListAnchor = NULL;

static PDRIVER_OBJECT g_pDriverObj = NULL;
static PDEVICE_OBJECT g_pDeviceObject = NULL;
static PVOID g_pDriverActualPoolBase = NULL;
static UNICODE_STRING g_DeviceName = {};
static UNICODE_STRING g_SymbolicLinkName = {};
static BOOLEAN g_SymbolicLinkCreated = FALSE;
static LONG s_ManualMapMode = 0;

static DRV_BOOT_CONFIG_EX g_BootConfigEx = {};
static BOOLEAN g_bHasBootConfig = FALSE;

#ifdef IoCompleteRequest
#undef IoCompleteRequest
#endif
#define IoCompleteRequest(irp, prio)                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.IofCompleteRequest)                                             \
        {                                                                                                              \
            g_pGlobalUserVar->Func.IofCompleteRequest(irp, prio);                                                      \
        }                                                                                                              \
    } while (0)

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

static BOOLEAN CharToNibble(WCHAR ch, UCHAR *out)
{
    if (ch >= L'0' && ch <= L'9')
    {
        *out = (UCHAR)(ch - L'0');
        return TRUE;
    }
    if (ch >= L'A' && ch <= L'F')
    {
        *out = (UCHAR)(ch - L'A' + 10);
        return TRUE;
    }
    if (ch >= L'a' && ch <= L'f')
    {
        *out = (UCHAR)(ch - L'a' + 10);
        return TRUE;
    }
    return FALSE;
}

static NTSTATUS ParseTokenFromFileName(IN PUNICODE_STRING FileName, OUT ULONG *outToken)
{
    if (!FileName || FileName->Length < (9 * sizeof(WCHAR)) || !FileName->Buffer || FileName->Buffer[0] != L'\\')
        return STATUS_INVALID_PARAMETER;

    if (FileName->Length > (9 * sizeof(WCHAR)))
    {
        WCHAR sep = FileName->Buffer[9];
        if (sep != L'_' && sep != L'\\')
            return STATUS_INVALID_PARAMETER;
    }

    ULONG v = 0;
    for (int i = 0; i < 8; i++)
    {
        UCHAR nib = 0;
        if (!CharToNibble(FileName->Buffer[1 + i], &nib))
            return STATUS_INVALID_PARAMETER;
        v = (v << 4) | nib;
    }
    if (outToken)
        *outToken = v;
    return STATUS_SUCCESS;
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
    };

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

static NTSTATUS DispatchCreate(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
    UNREFERENCED_PARAMETER(pDevObj);
    PIO_STACK_LOCATION pIrpStack = IoGetCurrentIrpStackLocation(pIrp);
    NTSTATUS status = STATUS_SUCCESS;

    if (pIrpStack && pIrpStack->FileObject && pIrpStack->FileObject->FileName.Length > 0)
    {
        ULONG currentToken = 0;
        if (NT_SUCCESS(ParseTokenFromFileName(&pIrpStack->FileObject->FileName, &currentToken)))
        {
            DRV_BOOT_CONFIG_EX cfgEx = {};
            PVOID pMatchedAnchor = NULL;
            if (NT_SUCCESS(DrvSecurity::ScanAndDecryptUserPayload(currentToken, &cfgEx, &pMatchedAnchor)))
            {
                if (g_pGlobalUserVar && g_pGlobalUserVar->Func.memcpy)
                    g_pGlobalUserVar->Func.memcpy(&g_BootConfigEx, &cfgEx, sizeof(g_BootConfigEx));
                else
                    memcpy(&g_BootConfigEx, &cfgEx, sizeof(g_BootConfigEx));
                g_bHasBootConfig = TRUE;
                DBG("[+] DispatchCreate: Decrypted BootConfig from loader memory (Mode=%u Port=%u Flags=0x%08X)",
                    g_BootConfigEx.Base.TransportMode, g_BootConfigEx.Base.Port, g_BootConfigEx.Base.Flags);
            }
            else
            {
                DBG("[-] DispatchCreate: ScanAndDecryptUserPayload failed (Token=0x%08X)", currentToken);
            }
        }
        else
        {
            DBG("[-] DispatchCreate: ParseTokenFromFileName failed (Path='%wZ')", &pIrpStack->FileObject->FileName);
        }
    }
    else
    {
        DBG("[*] DispatchCreate: Opened without filename token");
    }

    pIrp->IoStatus.Status = status;
    pIrp->IoStatus.Information = 0;
    IoCompleteRequest(pIrp, IO_NO_INCREMENT);
    return status;
}

static VOID ResolveTargetProcessInfo(ULONG64 pid, ULONG64 *outCr3, ULONG64 *outBase)
{
    if (outCr3)
        *outCr3 = 0;
    if (outBase)
        *outBase = 0;
    if (!pid || !g_pGlobalUserVar)
        return;

    ULONG64 cr3 = 0;
#if ENABLE_VT_FRAMEWORK
    if (VtEngine::IsActive())
    {
        cr3 = VtEngine::QueryProcessCr3(pid);
    }
#endif

    PEPROCESS pEproc = NULL;
    if (g_pGlobalUserVar->Func.PsLookupProcessByProcessId &&
        NT_SUCCESS(g_pGlobalUserVar->Func.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &pEproc)) && pEproc)
    {
        __try
        {
            if (!cr3)
            {
                cr3 = *(PULONG64)((PUCHAR)pEproc + 0x28);
            }
            if (outBase && g_pGlobalUserVar->Func.PsGetProcessSectionBaseAddress)
            {
                *outBase = (ULONG64)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetProcessSectionBaseAddress(pEproc);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
        if (g_pGlobalUserVar->Func.ObfDereferenceObject)
        {
            g_pGlobalUserVar->Func.ObfDereferenceObject(pEproc);
        }
    }

    if (outCr3)
        *outCr3 = cr3;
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

static NTSTATUS DispatchClose(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
    UNREFERENCED_PARAMETER(pDevObj);
    DBG("[*] DispatchClose: Handle closed");
    pIrp->IoStatus.Status = STATUS_SUCCESS;
    pIrp->IoStatus.Information = 0;
    IoCompleteRequest(pIrp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS IoDeviceControl(PDEVICE_OBJECT pDevObj, PIRP pIrp)
{
    UNREFERENCED_PARAMETER(pDevObj);
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(pIrp);
    ULONG ioControlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inBufLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outBufLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID inBuf = pIrp->AssociatedIrp.SystemBuffer;
    PVOID outBuf = pIrp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR bytesReturned = 0;

    UNREFERENCED_PARAMETER(outBufLen);
    UNREFERENCED_PARAMETER(outBuf);

    switch (ioControlCode)
    {
    case IOCTL_MK_GET_STATUS:
        status = STATUS_SUCCESS;
        DBG("[*] IoDeviceControl: IOCTL_MK_GET_STATUS -> STATUS_SUCCESS");
        break;
    case IOCTL_MK_SEND_KEY:
        if (!inBuf || inBufLen < sizeof(MK_KEY_INPUT_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            status = KeyboardInput::SendKey((const MK_KEY_INPUT_REQ *)inBuf);
        }
        break;
    case IOCTL_MK_SET_WINDOW_TOPMOST:
        if (!inBuf || inBufLen < sizeof(MK_SET_WINDOW_TOPMOST_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            status = KeyboardInput::SetWindowTopmost((const MK_SET_WINDOW_TOPMOST_REQ *)inBuf);
        }
        break;
    case IOCTL_MK_SEND_MOUSE:
        if (!inBuf || inBufLen < sizeof(MK_MOUSE_INPUT_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            status = KeyboardInput::SendMouse((const MK_MOUSE_INPUT_REQ *)inBuf);
        }
        break;
    case IOCTL_MK_CLOSE_INPUT_DEVICE:
        status = KeyboardInput::CloseDevice();
        DBG("[+] IoDeviceControl: Closed input device state (0x%08X)", status);
        break;
    case IOCTL_MK_QUERY_CR3:
        if (!inBuf || inBufLen < sizeof(MK_QUERY_CR3_REQ) || !outBuf || outBufLen < sizeof(MK_QUERY_CR3_RSP))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            MK_QUERY_CR3_REQ req = *(const MK_QUERY_CR3_REQ *)inBuf;
            MK_QUERY_CR3_RSP rsp = {};
            ResolveTargetProcessInfo(req.Pid, &rsp.Cr3, &rsp.SectionBase);
            *(MK_QUERY_CR3_RSP *)outBuf = rsp;
            bytesReturned = sizeof(MK_QUERY_CR3_RSP);
            status = rsp.Cr3 ? STATUS_SUCCESS : STATUS_NOT_FOUND;
        }
        break;
    case IOCTL_MK_READ_VIRTUAL_MEM:
        if (!inBuf || inBufLen < sizeof(MK_VIRT_MEM_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            MK_VIRT_MEM_REQ req = *(const MK_VIRT_MEM_REQ *)inBuf;
            if (req.Size == 0 || req.Size > 0x1000000 || !req.Va)
            {
                status = STATUS_INVALID_PARAMETER;
            }
            else if (!outBuf || outBufLen < req.Size)
            {
                status = STATUS_BUFFER_TOO_SMALL;
            }
            else
            {
                ULONG64 cr3 = req.Cr3;
                if (!cr3 && req.Pid)
                    ResolveTargetProcessInfo(req.Pid, &cr3, NULL);
                if (!cr3)
                {
                    status = STATUS_INVALID_PARAMETER;
                }
                else if (LeechCoreEngine::ReadVirtualMemory(cr3, req.Va, outBuf, req.Size))
                {
                    bytesReturned = req.Size;
                    status = STATUS_SUCCESS;
                }
                else
                {
                    status = STATUS_UNSUCCESSFUL;
                }
            }
        }
        break;
    case IOCTL_MK_WRITE_VIRTUAL_MEM:
        if (!inBuf || inBufLen < sizeof(MK_VIRT_MEM_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            MK_VIRT_MEM_REQ req = *(const MK_VIRT_MEM_REQ *)inBuf;
            if (req.Size == 0 || req.Size > 0x1000000 || !req.Va)
            {
                status = STATUS_INVALID_PARAMETER;
            }
            else if (inBufLen - sizeof(MK_VIRT_MEM_REQ) < req.Size)
            {
                status = STATUS_BUFFER_TOO_SMALL;
            }
            else
            {
                ULONG64 cr3 = req.Cr3;
                if (!cr3 && req.Pid)
                    ResolveTargetProcessInfo(req.Pid, &cr3, NULL);
                if (!cr3)
                {
                    status = STATUS_INVALID_PARAMETER;
                }
                else if (LeechCoreEngine::WriteVirtualMemory(cr3, req.Va,
                                                             (PVOID)((PUCHAR)inBuf + sizeof(MK_VIRT_MEM_REQ)), req.Size))
                {
                    status = STATUS_SUCCESS;
                }
                else
                {
                    status = STATUS_UNSUCCESSFUL;
                }
            }
        }
        break;
    case IOCTL_MK_READ_BATCH:
        if (!inBuf || inBufLen < sizeof(MK_READ_BATCH_REQ))
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else
        {
            MK_READ_BATCH_REQ req = *(const MK_READ_BATCH_REQ *)inBuf;
            if (req.Count == 0 || req.Count > MK_MAX_BATCH_ITEMS ||
                inBufLen < sizeof(MK_READ_BATCH_REQ) + req.Count * sizeof(MK_BATCH_ITEM))
            {
                status = STATUS_INVALID_PARAMETER;
            }
            else
            {
                MK_BATCH_ITEM items[MK_MAX_BATCH_ITEMS];
                ULONG totalData = 0;
                BOOLEAN valid = TRUE;
                const MK_BATCH_ITEM *srcItems = (const MK_BATCH_ITEM *)((const UCHAR *)inBuf + sizeof(MK_READ_BATCH_REQ));
                for (ULONG i = 0; i < req.Count; i++)
                {
                    items[i] = srcItems[i];
                    if (items[i].Size == 0 || items[i].Size > 4096 || totalData > 0x100000 - items[i].Size)
                    {
                        valid = FALSE;
                        break;
                    }
                    totalData += items[i].Size;
                }

                ULONG needOut = req.Count * sizeof(ULONG) + totalData;
                if (!valid)
                {
                    status = STATUS_INVALID_PARAMETER;
                }
                else if (!outBuf || outBufLen < needOut)
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                }
                else
                {
                    ULONG64 cr3 = req.Cr3;
                    if (!cr3 && req.Pid)
                        ResolveTargetProcessInfo(req.Pid, &cr3, NULL);
                    if (!cr3)
                    {
                        status = STATUS_INVALID_PARAMETER;
                    }
                    else
                    {
                        ULONG *okArr = (ULONG *)outBuf;
                        PUCHAR dataPtr = (PUCHAR)outBuf + req.Count * sizeof(ULONG);
                        for (ULONG i = 0; i < req.Count; i++)
                        {
                            if (items[i].Va >= 0x10000 &&
                                LeechCoreEngine::ReadVirtualMemory(cr3, items[i].Va, dataPtr, items[i].Size))
                            {
                                okArr[i] = 1;
                            }
                            else
                            {
                                okArr[i] = 0;
                                RtlZeroMemory(dataPtr, items[i].Size);
                            }
                            dataPtr += items[i].Size;
                        }
                        bytesReturned = needOut;
                        status = STATUS_SUCCESS;
                    }
                }
            }
        }
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        DBG("[-] IoDeviceControl: Unknown IOCTL 0x%08X", ioControlCode);
        break;
    }

    pIrp->IoStatus.Status = status;
    pIrp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(pIrp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT pDriverObj)
{
    UNREFERENCED_PARAMETER(pDriverObj);
    MACHENIKE_KERNEL_INTERFACE *UserVar = g_pGlobalUserVar;
    DBG("[*] DriverUnload: Unloading SingleMode driver...");

#if ENABLE_VT_FRAMEWORK
    VtEngine::Cleanup(UserVar);
    DBG("[*] DriverUnload: VtEngine::Cleanup completed");
#endif

    LeechCoreEngine::Cleanup();

    if (UserVar)
    {
        if (g_SymbolicLinkCreated && UserVar->Func.IoDeleteSymbolicLink)
        {
            UserVar->Func.IoDeleteSymbolicLink(&g_SymbolicLinkName);
            g_SymbolicLinkCreated = FALSE;
            DBG("[+] DriverUnload: Deleted symbolic link");
        }
        if (g_pDeviceObject && UserVar->Func.IoDeleteDevice)
        {
            UserVar->Func.IoDeleteDevice(g_pDeviceObject);
            g_pDeviceObject = NULL;
            DBG("[+] DriverUnload: Deleted device object");
        }
        if (UserVar->Func.ExFreePoolWithTag)
        {
            g_pGlobalUserVar = NULL;
            UserVar->Func.ExFreePoolWithTag(UserVar, MK_POOL_TAG);
        }
    }
    DBG("[+] DriverUnload: Unload complete");
}

NTSTATUS SingleMain::Initialize(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath)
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
    DBG("[*] SingleMode::Initialize: LeechCoreEngine::Initialize -> 0x%08X", lcStatus);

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
    DBG("[*] SingleMode::DriverEntry: Mode=%s, calling VtEngine::Initialize(flags=0x%08X)...",
        bIsManualMap ? "ManualMap" : "NormalSCM", vtBootFlags);
    VtEngine::Initialize(UserVar, vtBootFlags);
    DBG("[*] SingleMode::DriverEntry: VtEngine active=%d", (int)VtEngine::IsActive());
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
        pDriverObj->DriverUnload = DriverUnload;
        pDriverObj->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
        pDriverObj->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
        pDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = IoDeviceControl;

        static const WCHAR s_EncDev[] = {
            (WCHAR)(L'\\' ^ 0xA5A5), (WCHAR)(L'D' ^ 0xA5A5), (WCHAR)(L'e' ^ 0xA5A5), (WCHAR)(L'v' ^ 0xA5A5),
            (WCHAR)(L'i' ^ 0xA5A5),  (WCHAR)(L'c' ^ 0xA5A5), (WCHAR)(L'e' ^ 0xA5A5), (WCHAR)(L'\\' ^ 0xA5A5),
            (WCHAR)(L'M' ^ 0xA5A5),  (WCHAR)(L's' ^ 0xA5A5), (WCHAR)(L'N' ^ 0xA5A5), (WCHAR)(L'e' ^ 0xA5A5),
            (WCHAR)(L't' ^ 0xA5A5),  (WCHAR)(L'E' ^ 0xA5A5), (WCHAR)(L'n' ^ 0xA5A5), (WCHAR)(L'd' ^ 0xA5A5),
            (WCHAR)(L'p' ^ 0xA5A5),  (WCHAR)(L'o' ^ 0xA5A5), (WCHAR)(L'i' ^ 0xA5A5), (WCHAR)(L'n' ^ 0xA5A5),
            (WCHAR)(L't' ^ 0xA5A5),  (WCHAR)(0 ^ 0xA5A5)};
        static const WCHAR s_EncDos[] = {
            (WCHAR)(L'\\' ^ 0x5A5A), (WCHAR)(L'D' ^ 0x5A5A), (WCHAR)(L'o' ^ 0x5A5A), (WCHAR)(L's' ^ 0x5A5A),
            (WCHAR)(L'D' ^ 0x5A5A),  (WCHAR)(L'e' ^ 0x5A5A), (WCHAR)(L'v' ^ 0x5A5A), (WCHAR)(L'i' ^ 0x5A5A),
            (WCHAR)(L'c' ^ 0x5A5A),  (WCHAR)(L'e' ^ 0x5A5A), (WCHAR)(L's' ^ 0x5A5A), (WCHAR)(L'\\' ^ 0x5A5A),
            (WCHAR)(L'M' ^ 0x5A5A),  (WCHAR)(L's' ^ 0x5A5A), (WCHAR)(L'N' ^ 0x5A5A), (WCHAR)(L'e' ^ 0x5A5A),
            (WCHAR)(L't' ^ 0x5A5A),  (WCHAR)(L'E' ^ 0x5A5A), (WCHAR)(L'n' ^ 0x5A5A), (WCHAR)(L'd' ^ 0x5A5A),
            (WCHAR)(L'p' ^ 0x5A5A),  (WCHAR)(L'o' ^ 0x5A5A), (WCHAR)(L'i' ^ 0x5A5A), (WCHAR)(L'n' ^ 0x5A5A),
            (WCHAR)(L't' ^ 0x5A5A),  (WCHAR)(0 ^ 0x5A5A)};
        static WCHAR s_DecDev[sizeof(s_EncDev) / sizeof(WCHAR)] = {0};
        static WCHAR s_DecDos[sizeof(s_EncDos) / sizeof(WCHAR)] = {0};
        for (SIZE_T i = 0; i < sizeof(s_EncDev) / sizeof(WCHAR); i++)
            s_DecDev[i] = (WCHAR)(s_EncDev[i] ^ 0xA5A5);
        for (SIZE_T i = 0; i < sizeof(s_EncDos) / sizeof(WCHAR); i++)
            s_DecDos[i] = (WCHAR)(s_EncDos[i] ^ 0x5A5A);

        UserVar->Func.RtlInitUnicodeString(&g_DeviceName, s_DecDev);
        UserVar->Func.RtlInitUnicodeString(&g_SymbolicLinkName, s_DecDos);
        status = UserVar->Func.IoCreateDevice(pDriverObj, 0, &g_DeviceName, FILE_DEVICE_UNKNOWN,
                                              FILE_DEVICE_SECURE_OPEN, FALSE, &g_pDeviceObject);
        if (!NT_SUCCESS(status))
        {
            DBG("[-] NormalSCM: IoCreateDevice failed (0x%08X)", status);
            DriverUnload(pDriverObj);
            return status;
        }
        g_pDeviceObject->Flags |= DO_BUFFERED_IO;
        g_pDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

        status = UserVar->Func.IoCreateSymbolicLink(&g_SymbolicLinkName, &g_DeviceName);
        if (status == ((NTSTATUS)0xC0000035L))
        {
            UserVar->Func.IoDeleteSymbolicLink(&g_SymbolicLinkName);
            status = UserVar->Func.IoCreateSymbolicLink(&g_SymbolicLinkName, &g_DeviceName);
        }
        g_SymbolicLinkCreated = NT_SUCCESS(status) ? TRUE : FALSE;
        DBG("[+] NormalSCM: Device=%wZ Symlink=%wZ (Created=%d, status=0x%08X)", &g_DeviceName, &g_SymbolicLinkName,
            (int)g_SymbolicLinkCreated, status);
    }

    return STATUS_SUCCESS;
}
