#pragma once

#if defined(_NTDDK_) || defined(_NTIFS_)
typedef ULONG MK_U32;
typedef ULONG64 MK_U64;
typedef LONG MK_I32;
typedef LONG64 MK_I64;
typedef USHORT MK_U16;
typedef UCHAR MK_U8;
#else
#include <cstdint>
typedef uint32_t MK_U32;
typedef uint64_t MK_U64;
typedef int32_t MK_I32;
typedef int64_t MK_I64;
typedef uint16_t MK_U16;
typedef uint8_t MK_U8;

#ifndef CTL_CODE
#if !defined(_WINDOWS_) && !defined(_WINDEF_)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#include <winioctl.h>
#endif
#endif

// 注册/注销/绑定/门铃 IOCTL 契约 (SingleMode 共享内存通道)
#define IOCTL_MK_SHM_REGISTER      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x918, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_UNREGISTER    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x919, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_BIND          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x91A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_COMMIT_LANE0  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x920, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_COMMIT_LANE1  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x921, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_COMMIT_LANE2  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x922, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_COMMIT_LANE3  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x923, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_MK_SHM_COMMIT_LANE(idx) CTL_CODE(FILE_DEVICE_UNKNOWN, (0x920u + ((idx) & 3u)), METHOD_NEITHER, FILE_ANY_ACCESS)

#define MK_SHM_MAGIC             0x4D4B5348U // 'MKSH'
#define MK_SHM_VERSION           1U
#define MK_SHM_LANE_COUNT        4U
#define MK_SHM_PAGE_SIZE         4096U

#define MK_SHM_LANE0_DATA_BYTES  (1024U * 1024U)       // T1 实时采集道: 1MB
#define MK_SHM_LANE1_DATA_BYTES  (1024U * 1024U)       // T2 异步采集道: 1MB
#define MK_SHM_LANE2_DATA_BYTES  (256U * 1024U)        // Control / 输入道: 256KB
#define MK_SHM_LANE3_DATA_BYTES  (256U * 1024U)        // 备用通用道: 256KB

#define MK_SHM_MAX_TOTAL_BYTES   (16U * 1024U * 1024U) // 16MB 硬上限
#define MK_SHM_MIN_TOTAL_BYTES   (8U * 1024U)          // 最小: 4KB 全局头 + 1 条 4KB Lane
#define MK_SHM_MAX_BATCH_ITEMS   1024U                 // 单次共享批上限 (突破原 IOCTL 64 项上限)
#define MK_SHM_MAX_CHAIN_ITEMS   512U                  // 多跳追踪散列读上限
#define MK_SHM_MAX_WALK_NODES    256U                  // 链表直爬最大节点数
#define MK_SHM_MAX_VM_INSTRS     128U                  // 字节码最大指令数 (1KB 内核栈安全上界)

// 注册控制标志 (MK_SHM_REGISTER_REQ.Flags)
#define MK_SHM_REG_FLAG_WORKER   0x00000001U           // 按需启动可选后台混合自旋/事件 Worker 线程

// 单次请求标志 (MK_SHM_LANE_REQ.Flags)
#define MK_SHM_FLAG_BYPASS_CACHE 0x00000001U           // 跳过 L1/L2 页表缓存，强制实时 4 级 Walk
#define MK_SHM_FLAG_LAST_IN_BURST 0x00000002U          // 突发末尾标志: Worker 模式做完即休眠免空转
#define MK_SHM_FLAG_NEED_DONE_EVT 0x00000004U          // 完成后通知 DoneEvent (供慢请求挂等)

enum MK_SHM_WORKER_STATE
{
    MK_SHM_WORKER_STOPPED  = 0,
    MK_SHM_WORKER_RUNNING  = 1,
    MK_SHM_WORKER_SLEEPING = 2,
};

enum MK_SHM_OP
{
    MK_SHM_OP_NOP               = 0,
    MK_SHM_OP_QUERY_CR3         = 1,
    MK_SHM_OP_READ_VIRT         = 2,
    MK_SHM_OP_WRITE_VIRT        = 3,
    MK_SHM_OP_READ_BATCH        = 4,
    MK_SHM_OP_WALK_LIST_READ    = 5,
    MK_SHM_OP_READ_CHAIN_BATCH  = 6,
    MK_SHM_OP_SEND_KEY_NOWAIT   = 7,
    MK_SHM_OP_SEND_MOUSE_NOWAIT = 8,
    MK_SHM_OP_EXEC_VM           = 9,
    MK_SHM_OP_AUTH_HEARTBEAT    = 10,
};

#pragma pack(push, 8)

typedef struct _MK_SHM_LANE_DESC
{
    MK_U32 LaneOffset; // 本 Lane 控制页相对共享区基址的字节偏移 (4KB 对齐)
    MK_U32 LaneBytes;  // 本 Lane 总字节数 (4KB 控制页 + DataBytes)
    MK_U32 DataOffset; // 载荷区相对本 Lane 首地址的偏移 (固定 4096)
    MK_U32 DataBytes;  // 可用 Data 区字节数
} MK_SHM_LANE_DESC;

// 全局共享头 (位于共享区偏移 0，占首个 4KB 页)
typedef struct _MK_SHM_GLOBAL_HEADER
{
    MK_U32 Magic;
    MK_U32 Version;
    MK_U32 TotalBytes;
    MK_U32 LaneCount;
    MK_U32 SpinBudgetUs; // Worker 热窗微自旋微秒数 (默认 120us; FastIo 模式无需自旋)
    MK_U32 RegFlags;     // MK_SHM_REG_FLAG_*
    MK_U8  ReservedHdr[40];

    // 独占缓存行: R0 写 WorkerState
    volatile MK_U32 WorkerState;
    MK_U8           PadLine1[60];

    // 独占缓存行: R3 写 DoorbellFlag (避免重复 SetEvent)
    volatile MK_U32 DoorbellFlag;
    MK_U8           PadLine2[60];

    // 独占缓存行: 遥测统计 (R0 更新)
    volatile MK_U64 TotalOpsDone;
    volatile MK_U64 TotalItemsDone;
    volatile MK_U64 CacheL1Hits;
    volatile MK_U64 CacheL2Hits;
    volatile MK_U64 CacheWalks;
    MK_U8           PadLine3[24];

    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
} MK_SHM_GLOBAL_HEADER;

// 单条 Lane 控制页 Req 半区 (严格 64B 隔离: R3 Producer 独占写)
typedef struct _MK_SHM_LANE_REQ
{
    volatile MK_U64 ReqSeq;   // R3 填好数据与字段后 Release 写入递增序列号
    MK_U32          Op;       // MK_SHM_OP
    MK_U32          Flags;    // MK_SHM_FLAG_*
    MK_U64          Cr3;      // 目标进程 CR3
    MK_U64          Pid;      // 目标进程 PID
    MK_U64          Va;       // 目标虚拟地址 / 链表头节点地址
    MK_U32          Size;     // READ/WRITE 字节数; BATCH/CHAIN 项数; WALK 最大节点数
    MK_U32          AuxParam; // WALK_LIST: ReadSize 等辅助参数
    MK_U8           Inline[64]; // 容纳 WALK_LIST_DESC / KEY_REQ / MOUSE_REQ 等
} MK_SHM_LANE_REQ;

// 单条 Lane 控制页 Rsp 半区 (严格 64B 隔离: R0 Consumer 独占写)
typedef struct _MK_SHM_LANE_RSP
{
    volatile MK_U64 AckSeq;   // R0 完成写入结果区后 Release 置为等于 ReqSeq
    MK_I32          Status;   // NTSTATUS (0 = STATUS_SUCCESS)
    MK_U32          OutBytes; // 写入 Data 区的总字节数 或 成功数量
    MK_U64          Val0;     // QUERY_CR3 返回 Cr3; EXEC_VM 返回 Result
    MK_U64          Val1;     // QUERY_CR3 返回 SectionBase; EXEC_VM 返回 Error
    MK_U64          ProcUs;   // 单次内核处理微秒数 (QPC/InterruptTime)
    MK_U8           Reserved[24];
} MK_SHM_LANE_RSP;

// 每 Lane 控制页 (占本 Lane 前 4096 字节)
typedef struct _MK_SHM_LANE_CTRL
{
    MK_SHM_LANE_REQ Req;
    MK_U8           CacheLinePad[128 - (sizeof(MK_SHM_LANE_REQ) & 127)];
    MK_SHM_LANE_RSP Rsp;
} MK_SHM_LANE_CTRL;

// 链表直爬参数 (放入 Req.Inline[64])
typedef struct _MK_SHM_WALK_LIST_DESC
{
    MK_I32 NodeReadOff;   // 相对链表节点指针读取体的偏移 (如 -0x20 读 ZList 头)
    MK_U32 NodeReadSize;  // 每次节点读取大小 (1..256 字节, 如 48)
    MK_U32 NextFieldOff;  // 在节点读取体内的 Next 指针字节偏移 (如 0)
    MK_I32 NextAddend;    // 下一节点指针修正增量 (如 +0x28: next + 0x28)
    MK_U32 ObjFieldOff;   // 在节点读取体内的对象指针字节偏移 (如 40 = 0x28)
    MK_I32 ObjReadOff;    // 若 ObjReadSize > 0: 顺手读取对象 [Obj + ObjReadOff]
    MK_U32 ObjReadSize;   // 顺手读取对象体字节数 (0=仅返回节点+Obj指针, 或 1..1024)
    MK_U32 StopOnZeroObj; // 非0时遇到 ObjPtr < 0x10000 仅记录还是跳过/继续
} MK_SHM_WALK_LIST_DESC;

typedef struct _MK_SHM_BATCH_ITEM
{
    MK_U64 Va;
    MK_U32 Size;
    MK_U32 Reserved;
} MK_SHM_BATCH_ITEM;

// 链表直爬每条输出条目头 (紧随 Align8(NodeReadSize) + Align8(ObjReadSize))
typedef struct _MK_SHM_WALK_ENTRY_HDR
{
    MK_U64 NodeVa;
    MK_U64 NextRaw;
    MK_U64 ObjPtr;
    MK_U32 NodeOk;
    MK_U32 ObjOk;
} MK_SHM_WALK_ENTRY_HDR;

// 多跳链式追踪描述符 (32B 紧凑结构)
typedef struct _MK_SHM_CHAIN_ITEM
{
    MK_U64 BaseVa;     // 起始虚拟地址
    MK_I32 Offsets[4]; // 依次解引用的偏移: Depth=1 只读 [Base+Off[0]]; Depth=2 读 *([Base+Off[0]])+Off[1]...
    MK_U16 Depth;      // 跳数 1..4
    MK_U16 ReadSize;   // 末跳读取字节数 (1..4096)
    MK_U32 Flags;      // 位0: 同时回传倒数第二跳解出的指针地址 (写入前置8字节? 否, 保持定长输出或单独槽)
} MK_SHM_CHAIN_ITEM;

typedef struct _MK_SHM_REGISTER_REQ
{
    MK_U64 UserAddress;                   // VirtualAlloc 基址 (4KB 对齐)
    MK_U32 TotalBytes;                    // 总字节数 (4KB 对齐, <= 16MB)
    MK_U32 Flags;                         // MK_SHM_REG_FLAG_*
    MK_U64 WakeEventHandle;               // R3 CreateEventW (AutoReset) 可选
    MK_U64 DoneEventHandles[MK_SHM_LANE_COUNT]; // 可选完成事件
} MK_SHM_REGISTER_REQ;

typedef struct _MK_SHM_REGISTER_RSP
{
    MK_U64 ChannelCookie;
    MK_U32 MaxBatchItems;
    MK_U32 LaneCount;
} MK_SHM_REGISTER_RSP;

typedef struct _MK_SHM_BIND_REQ
{
    MK_U64 ChannelCookie;
} MK_SHM_BIND_REQ;

// 双向密码学挑战应答心跳请求 (放入 Req.Inline[64]，响应复用 Rsp.Val0/Val1/OutBytes)
typedef struct _MK_SHM_AUTH_HEARTBEAT_REQ
{
    MK_U64 ClientChallenge; // 客户端 64-bit 随机挑战
    MK_U64 ClientResponse;  // 客户端对上一轮 DriverChallenge 的 SipHash24 应答 (首轮为 0)
} MK_SHM_AUTH_HEARTBEAT_REQ;

#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(MK_SHM_LANE_CTRL) <= MK_SHM_PAGE_SIZE, "MK_SHM_LANE_CTRL exceeds 4KB page");
static_assert(sizeof(MK_SHM_GLOBAL_HEADER) <= MK_SHM_PAGE_SIZE, "MK_SHM_GLOBAL_HEADER exceeds 4KB page");
static_assert(sizeof(MK_SHM_WALK_LIST_DESC) <= 64, "MK_SHM_WALK_LIST_DESC exceeds Inline[64]");
static_assert(sizeof(MK_SHM_AUTH_HEARTBEAT_REQ) <= 64, "MK_SHM_AUTH_HEARTBEAT_REQ exceeds Inline[64]");
static_assert(sizeof(MK_SHM_CHAIN_ITEM) == 32, "MK_SHM_CHAIN_ITEM ABI size drift");
#endif
