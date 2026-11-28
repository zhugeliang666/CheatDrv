#pragma once
#include "Common.h"
#include "ShmAbi.h"

// ============================================================
// Shm: 纯共享内存 + 事件跨环引擎 (零 DeviceObject / 零 IRP / 零 IOCTL)
// ============================================================
class Shm
{
  public:
    static NTSTATUS Initialize(_In_opt_ PDRIVER_OBJECT pDriverObj, _In_ MACHENIKE_KERNEL_INTERFACE *UserVar);
    static VOID Shutdown(VOID);
};
