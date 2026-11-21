#pragma once
#include <ntddk.h>

#define IOCTL_MK_QUERY_CR3         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x914, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_READ_VIRTUAL_MEM  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x915, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_WRITE_VIRTUAL_MEM CTL_CODE(FILE_DEVICE_UNKNOWN, 0x916, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_READ_BATCH        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x917, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 8)
typedef struct _MK_QUERY_CR3_REQ
{
    ULONG64 Pid;
} MK_QUERY_CR3_REQ, *PMK_QUERY_CR3_REQ;

typedef struct _MK_QUERY_CR3_RSP
{
    ULONG64 Cr3;
    ULONG64 SectionBase;
} MK_QUERY_CR3_RSP, *PMK_QUERY_CR3_RSP;

typedef struct _MK_VIRT_MEM_REQ
{
    ULONG64 Cr3;      // 非 0 直接使用；为 0 时按 Pid 自动解析 CR3
    ULONG64 Pid;      // Cr3 == 0 时的目标进程 PID
    ULONG64 Va;       // 目标虚拟地址
    ULONG   Size;     // 读写字节数
    ULONG   Reserved;
} MK_VIRT_MEM_REQ, *PMK_VIRT_MEM_REQ;

#define MK_MAX_BATCH_ITEMS 64

typedef struct _MK_BATCH_ITEM
{
    ULONG64 Va;
    ULONG   Size;
    ULONG   Reserved;
} MK_BATCH_ITEM, *PMK_BATCH_ITEM;

typedef struct _MK_READ_BATCH_REQ
{
    ULONG64 Cr3;
    ULONG64 Pid;
    ULONG   Count;
    ULONG   Reserved;
} MK_READ_BATCH_REQ, *PMK_READ_BATCH_REQ;
#pragma pack(pop)

class SingleMain
{
  public:
    static NTSTATUS Initialize(PDRIVER_OBJECT pDriverObj, PUNICODE_STRING pRegistryPath);
};
