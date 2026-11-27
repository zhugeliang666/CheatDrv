#pragma once
#include "Common.h"
#include "SingleShmAbi.h"

class SingleShm
{
  public:
    static NTSTATUS Initialize(_In_ PDRIVER_OBJECT pDriverObj, _In_ MACHENIKE_KERNEL_INTERFACE *UserVar);
    static VOID Shutdown(VOID);

    static NTSTATUS HandleRegisterIoctl(_In_ PFILE_OBJECT pFileObj, _In_reads_bytes_(inLen) const VOID *inBuf,
                                        _In_ ULONG inLen, _Out_writes_bytes_(outLen) VOID *outBuf, _In_ ULONG outLen,
                                        _Out_ PULONG_PTR pBytesReturned);
    static NTSTATUS HandleUnregisterIoctl(_In_ PFILE_OBJECT pFileObj);
    static NTSTATUS HandleBindIoctl(_In_ PFILE_OBJECT pFileObj, _In_reads_bytes_(inLen) const VOID *inBuf,
                                    _In_ ULONG inLen);
    static NTSTATUS HandleCommitIoctl(_In_ PFILE_OBJECT pFileObj, _In_ ULONG LaneIndex);
    static VOID CleanupByFileObject(_In_ PFILE_OBJECT pFileObj);

    static BOOLEAN NTAPI FastIoDeviceControl(_In_ PFILE_OBJECT FileObject, _In_ BOOLEAN Wait,
                                             _In_opt_ PVOID InputBuffer, _In_ ULONG InputBufferLength,
                                             _Out_opt_ PVOID OutputBuffer, _In_ ULONG OutputBufferLength,
                                             _In_ ULONG IoControlCode, _Out_ PIO_STATUS_BLOCK IoStatus,
                                             _In_ PDEVICE_OBJECT DeviceObject);
};
