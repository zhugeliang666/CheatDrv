#pragma once

#include "FrameWork.h"
#include "Struct.h"
#include "leechrpc_types.h"

#pragma warning(disable : 4201)
#pragma warning(disable : 4996)

#define LC_CONTEXT_VERSION 0xc0e10004
// ACE对扣：伪装为 NPFS 内核文件系统 Tag，规避 BigPool 审计
#define LC_POOL_TAG 'xFpN'
#define LC_CMD_WINPMEM_GET_INFO 0x4000060000000000ULL

#ifndef MEM_SCATTER_ADDR_ISINVALID
#define MEM_SCATTER_ADDR_ISINVALID(pMEM) ((pMEM)->qwA == (ULONG64) - 1)
#endif

typedef struct _LC_CONTEXT LC_CONTEXT, *PLC_CONTEXT;

typedef struct _LC_MAIN_CONTEXT
{
    FAST_MUTEX Lock;
    PLC_CONTEXT FLink;
    BOOLEAN fInitialized;
    struct _MACHENIKE_KERNEL_INTERFACE *UserVar;
} LC_MAIN_CONTEXT, *PLC_MAIN_CONTEXT;
extern LC_MAIN_CONTEXT g_ctx;
#include "Common.h"

typedef struct _LC_CONTEXT
{
    MACHENIKE_KERNEL_INTERFACE *UserVar;
    ULONG version;
    LONG dwHandleCount;
    PLC_CONTEXT FLink;
    FAST_MUTEX Lock;

    LC_CONFIG Config;
    HANDLE hDevice;
    BOOLEAN fMultiThread;

    VOID (*pfnReadScatter)(_In_ PLC_CONTEXT ctxLC, _In_ ULONG cpMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    VOID (*pfnWriteScatter)(_In_ PLC_CONTEXT ctxLC, _In_ ULONG cpMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    BOOLEAN (*pfnGetOption)(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _Out_ PULONG64 pqwValue);
    BOOLEAN (*pfnSetOption)(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _In_ ULONG64 qwValue);
    BOOLEAN (*pfnCommand)(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _In_ ULONG cbDataIn, _In_reads_opt_(cbDataIn) PUCHAR pbDataIn,
                          _Out_opt_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut);
    VOID (*pfnClose)(_Inout_ PLC_CONTEXT ctxLC);

    ULONG cMemMap;
    ULONG cMemMapMax;
    PLC_MEMMAP_ENTRY pMemMap;

    WINPMEM_MEMORY_INFO MemInfo;

    PVOID pDeviceContext;
} LC_CONTEXT, *PLC_CONTEXT;

#ifdef __cplusplus
// ============================================================
// LeechCoreEngine: 纳秒级内核内存读写与虚拟化缓存底座 (纯静态类)
// ============================================================
class LeechCoreEngine
{
  public:
    static NTSTATUS Initialize(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar);
    static VOID Cleanup(VOID);
    static HANDLE CreateContext(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Inout_ PLC_CONFIG pLcCreateConfig,
                                _Out_opt_ PPLC_CONFIG_ERRORINFO ppLcCreateErrorInfo);
    static VOID CloseContext(_In_opt_ HANDLE hLC);
    static ULONG ReadPhysicalContiguous(LARGE_INTEGER physAddr, PUCHAR buf, ULONG count);
    static VOID ReadScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    static VOID WriteScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    static BOOLEAN ReadVirtualMemoryEx(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PVOID Buffer, _In_ ULONG Size,
                                       _In_ BOOLEAN BypassCache = FALSE);
    static BOOLEAN WriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_ const PVOID Buffer, _In_ ULONG Size);
    static VOID InvalidateCr3Cache(_In_ ULONG64 Cr3);
    static BOOLEAN ExecBytecode(_In_ ULONG64 Cr3, _In_reads_(cInstructions) const VM_INSTRUCTION *pInstructions,
                                _In_ ULONG cInstructions, _Out_ PULONG64 pqwResult, _Out_ PULONG pdwError);
    static VOID GetCacheStats(_Out_opt_ PULONG64 pL1Hits, _Out_opt_ PULONG64 pL2Hits, _Out_opt_ PULONG64 pWalks);
};
#endif

#ifdef __cplusplus
extern "C"
{
#endif

    NTSTATUS LcCore_Initialize(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar);
    VOID LcCore_Cleanup(VOID);

    HANDLE LcCreateEx(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Inout_ PLC_CONFIG pLcCreateConfig,
                      _Out_opt_ PPLC_CONFIG_ERRORINFO ppLcCreateErrorInfo);
    VOID LcClose(_In_opt_ HANDLE hLC);

    ULONG LcPte_ReadPhysicalContiguous(LARGE_INTEGER physAddr, PUCHAR buf, ULONG count);
    VOID LcReadScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    VOID LcWriteScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs);
    BOOLEAN LcCommand(_In_ HANDLE hLC, _In_ ULONG64 fCommand, _In_ ULONG cbDataIn, _In_reads_opt_(cbDataIn) PUCHAR pbDataIn,
                      _Out_opt_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut);
    BOOLEAN LcGetOption(_In_ HANDLE hLC, _In_ ULONG64 fOption, _Out_ PULONG64 pqwValue);
    BOOLEAN LcSetOption(_In_ HANDLE hLC, _In_ ULONG64 fOption, _In_ ULONG64 qwValue);

    BOOLEAN LcMemMap_AddRange(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 pa, _In_ ULONG64 cb, _In_ ULONG64 paRemap);
    ULONG64 LcMemMap_GetMaxAddress(_In_ PLC_CONTEXT ctxLC);
    BOOLEAN LcMemMap_GetRangesAsStruct(_In_ PLC_CONTEXT ctxLC, _Out_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut);

    BOOLEAN LcReadVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PVOID Buffer, _In_ ULONG Size);
    BOOLEAN LcReadVirtualMemoryEx(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PVOID Buffer, _In_ ULONG Size,
                                  _In_ BOOLEAN BypassCache);
    BOOLEAN LcWriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_ const PVOID Buffer, _In_ ULONG Size);
    VOID LcInvalidateCr3Cache(_In_ ULONG64 Cr3);
    BOOLEAN LcExecBytecodePublic(_In_ ULONG64 Cr3, _In_reads_(cInstructions) const VM_INSTRUCTION *pInstructions,
                                 _In_ ULONG cInstructions, _Out_ PULONG64 pqwResult, _Out_ PULONG pdwError);
    VOID LcGetCacheStats(_Out_opt_ PULONG64 pL1Hits, _Out_opt_ PULONG64 pL2Hits, _Out_opt_ PULONG64 pWalks);

    // VOID TriggerUnload -> DriverCore::TriggerUnload

#ifdef __cplusplus
}
#endif
