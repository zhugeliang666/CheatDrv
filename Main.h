#pragma once
#include <ntddk.h>

class DriverMain
{
  public:
    static NTSTATUS Initialize(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath);
    static VOID ResolveTargetProcessInfo(ULONG64 pid, ULONG64 *outCr3, ULONG64 *outBase);
};
