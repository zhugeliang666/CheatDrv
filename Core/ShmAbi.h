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
#endif

// ============================================================
// 纯共享内存 + 事件通讯 ABI (零 DeviceObject / 零 IRP / 零 IOCTL)
// ============================================================
#define MK_SHM_CTRL_MAGIC        0x4D4B434DU // 'MKCM'
#define MK_SHM_CTRL_VERSION      2U
#define MK_SHM_MAGIC             0x4D4B5348U // 'MKSH'
#define MK_SHM_VERSION           2U
#define MK_SHM_LANE_COUNT        4U
#define MK_SHM_PAGE_SIZE         4096U

#define MK_SHM_LANE0_DATA_BYTES  (1024U * 1024U)       // T1 实时采集道: 1MB
#define MK_SHM_LANE1_DATA_BYTES  (1024U * 1024U)       // T2 异步采集道: 1MB
#define MK_SHM_LANE2_DATA_BYTES  (256U * 1024U)        // Control / 输入道: 256KB
#define MK_SHM_LANE3_DATA_BYTES  (256U * 1024U)        // 备用通用道: 256KB

#define MK_SHM_MAX_TOTAL_BYTES   (16U * 1024U * 1024U) // 16MB 硬上限
#define MK_SHM_MIN_TOTAL_BYTES   (8U * 1024U)          // 最小: 4KB 全局头 + 1 条 4KB Lane
#define MK_SHM_MAX_BATCH_ITEMS   1024U                 // 单次共享批上限
#define MK_SHM_MAX_CHAIN_ITEMS   512U                  // 多跳追踪散列读上限
#define MK_SHM_MAX_WALK_NODES    256U                  // 链表直爬最大节点数
#define MK_SHM_MAX_VM_INSTRS     128U                  // 字节码最大指令数 (1KB 内核栈安全上界)

// 单次请求标志 (MK_SHM_LANE_REQ.Flags)
#define MK_SHM_FLAG_BYPASS_CACHE   0x00000001U         // 跳过 L1/L2 页表缓存，强制实时 4 级 Walk
#define MK_SHM_FLAG_LAST_IN_BURST  0x00000002U         // 突发末尾标志: Worker 做完即休眠免空转
#define MK_SHM_FLAG_NEED_DONE_EVT  0x00000004U         // 完成后强制触发 DoneEvent

enum MK_DRV_STATE : MK_U32
{
    MK_DRV_STATE_STOPPED = 0,
    MK_DRV_STATE_READY   = 1,
};

enum MK_CTRL_CMD : MK_U32
{
    MK_CTRL_CMD_NONE       = 0,
    MK_CTRL_CMD_CONNECT    = 1, // 验证签名载荷 + 锁定 4-Lane 共享内存 + 绑定事件 + 启动 4-Lane Worker
    MK_CTRL_CMD_DISCONNECT = 2, // 释放通道 + 关闭输入设备目标 + 重置 Auth
    MK_CTRL_CMD_PING       = 3, // 存活探测
};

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
    MK_SHM_OP_CLOSE_INPUT_DEVICE = 11,
    MK_SHM_OP_SET_WINDOW_TOPMOST = 12,
};

// 窗口置顶/激活控制标志
#define MK_WND_FLAG_TOPMOST    0x0001U
#define MK_WND_FLAG_NOTOPMOST  0x0002U
#define MK_WND_FLAG_FOREGROUND 0x0004U
#define MK_WND_FLAG_NOACTIVATE 0x0008U

#pragma pack(push, 8)

typedef struct _MK_SHM_LANE_DESC
{
    MK_U32 LaneOffset; // 本 Lane 控制页相对共享区基址的字节偏移 (4KB 对齐)
    MK_U32 LaneBytes;  // 本 Lane 总字节数 (4KB 控制页 + DataBytes)
    MK_U32 DataOffset; // 载荷区相对本 Lane 首地址的偏移 (固定 4096)
    MK_U32 DataBytes;  // 可用 Data 区字节数
} MK_SHM_LANE_DESC;

// 4KB 内核引导控制信箱 (位于 \BaseNamedObjects\MsNetEpCtl_7F2A，零 DeviceObject 建连/断开)
typedef struct _MK_SHM_CTRL_MAILBOX
{
    // ---- 偏移 0 (CacheLine 0): R0 状态头 ----
    volatile MK_U32 Magic;          // MK_SHM_CTRL_MAGIC ('MKCM')
    volatile MK_U32 Version;        // MK_SHM_CTRL_VERSION
    volatile MK_U32 DriverState;    // MK_DRV_STATE_*
    volatile MK_U32 Flags;          // bit0 = NoAuthMode
    volatile MK_U64 DriverBootId;   // 每次驱动初始化随机唯一 64-bit ID
    MK_U8           PadHdr[40];

    // ---- 偏移 64: R3 控制请求槽 (由跨进程 Mutex 串行保护，最后 Release 写 CmdSeq) ----
    volatile MK_U64 CmdSeq;
    MK_U32          Cmd;            // MK_CTRL_CMD_*
    MK_U32          ClientPid;      // 客户端 PID
    MK_U32          DevToken;       // SipHash24 动态鉴权 Token
    MK_U32          RegFlags;       // 预留标志
    MK_U64          ChannelCookie;  // DISCONNECT 时校验
    MK_U64          ShmAddress;     // R3 VirtualAlloc 基址 (4KB 对齐)
    MK_U32          ShmTotalBytes;  // SHM 总字节数
    MK_U32          LaneCount;      // 请求通道数 (1..4)
    MK_U64          WakeEventHandles[MK_SHM_LANE_COUNT]; // AutoReset Wake Event 句柄
    MK_U64          DoneEventHandles[MK_SHM_LANE_COUNT]; // AutoReset Done Event 句柄
    MK_U8           PadReq[16];

    // ---- R0 控制响应槽 (R0 填好结果后 Release 写 AckSeq) ----
    volatile MK_U64 AckSeq;
    MK_I32          Status;         // NTSTATUS
    MK_U32          OutLaneCount;
    MK_U64          OutCookie;
    MK_U32          MaxBatchItems;
    MK_U32          ReservedRsp;
    MK_U8           PadRsp[32];
} MK_SHM_CTRL_MAILBOX;

// 全局共享头 (位于 4-Lane SHM 偏移 0，占首个 4KB 页)
typedef struct _MK_SHM_GLOBAL_HEADER
{
    MK_U32          Magic;
    MK_U32          Version;
    MK_U32          TotalBytes;
    MK_U32          LaneCount;
    MK_U32          SpinBudgetUs;   // Worker 热窗微自旋微秒数 (默认 150us)
    MK_U32          RegFlags;
    volatile MK_U32 DriverState;    // R0 写入: MK_DRV_STATE_* (卸载/断开置 0 立即唤醒 R3 退避)
    MK_U32          ReservedHdr0;
    MK_U64          DriverBootId;
    MK_U8           ReservedHdr[24];

    // 独占缓存行: 遥测统计 (R0 更新)
    volatile MK_U64 TotalOpsDone;
    volatile MK_U64 TotalItemsDone;
    volatile MK_U64 CacheL1Hits;
    volatile MK_U64 CacheL2Hits;
    volatile MK_U64 CacheWalks;
    MK_U8           PadLine3[24];

    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
} MK_SHM_GLOBAL_HEADER;

// 单条 Lane 控制页 Req 半区 (R3 Producer 独占写)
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
    MK_U8           Inline[64]; // 容纳 WALK_LIST_DESC / KEY_REQ / MOUSE_REQ / HEARTBEAT_REQ
} MK_SHM_LANE_REQ;

// 单条 Lane 控制页 Rsp 半区 (R0 Consumer 独占写)
typedef struct _MK_SHM_LANE_RSP
{
    volatile MK_U64 AckSeq;   // R0 完成写入结果区后 Release 置为等于 ReqSeq
    MK_I32          Status;   // NTSTATUS (0 = STATUS_SUCCESS)
    MK_U32          OutBytes; // 写入 Data 区的总字节数 或 成功数量
    MK_U64          Val0;     // QUERY_CR3 返回 Cr3; EXEC_VM 返回 Result
    MK_U64          Val1;     // QUERY_CR3 返回 SectionBase; EXEC_VM 返回 Error
    MK_U64          ProcUs;   // 单次内核处理微秒数
    MK_U8           Reserved[24];
} MK_SHM_LANE_RSP;

// 每 Lane 控制页 (占本 Lane 前 4096 字节，四缓存行严格隔离防伪共享)
typedef struct _MK_SHM_LANE_CTRL
{
    MK_SHM_LANE_REQ Req;
    MK_U8           PadReq[128 - (sizeof(MK_SHM_LANE_REQ) & 127)];
    MK_SHM_LANE_RSP Rsp;
    MK_U8           PadRsp[64 - (sizeof(MK_SHM_LANE_RSP) & 63)];
    volatile MK_U32 WorkerState; // R0 独占写: MK_SHM_WORKER_*
    MK_U8           PadW[60];
    volatile MK_U32 WaiterState; // R3 独占写: 0=空/自旋, 1=正在等 DoneEvent
    MK_U8           PadWait[60];
} MK_SHM_LANE_CTRL;

// 链表直爬参数 (放入 Req.Inline[64])
typedef struct _MK_SHM_WALK_LIST_DESC
{
    MK_I32 NodeReadOff;   // 相对链表节点指针读取体的偏移
    MK_U32 NodeReadSize;  // 每次节点读取大小 (1..256 字节)
    MK_U32 NextFieldOff;  // 在节点读取体内的 Next 指针字节偏移
    MK_I32 NextAddend;    // 下一节点指针修正增量
    MK_U32 ObjFieldOff;   // 在节点读取体内的对象指针字节偏移
    MK_I32 ObjReadOff;    // 若 ObjReadSize > 0: 顺手读取对象 [Obj + ObjReadOff]
    MK_U32 ObjReadSize;   // 顺手读取对象体字节数 (0=仅返回节点+Obj指针, 或 1..1024)
    MK_U32 StopOnZeroObj;
} MK_SHM_WALK_LIST_DESC;

typedef struct _MK_SHM_BATCH_ITEM
{
    MK_U64 Va;
    MK_U32 Size;
    MK_U32 Reserved;
} MK_SHM_BATCH_ITEM;

// 链表直爬每条输出条目头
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
    MK_U64 BaseVa;
    MK_I32 Offsets[4];
    MK_U16 Depth;
    MK_U16 ReadSize;
    MK_U32 Flags;
} MK_SHM_CHAIN_ITEM;

// 双向密码学挑战应答心跳请求 (放入 Req.Inline[64]，响应复用 Rsp.Val0/Val1/OutBytes)
typedef struct _MK_SHM_AUTH_HEARTBEAT_REQ
{
    MK_U64 ClientChallenge;
    MK_U64 ClientResponse;
} MK_SHM_AUTH_HEARTBEAT_REQ;

// 驱动级窗口置顶与前台激活请求 (放入 Req.Inline[64]，由 CallerTid 的内核态 Normal APC 执行 win32k)
typedef struct _MK_SET_WINDOW_TOPMOST_REQ
{
    MK_U64 hWnd;                // 目标窗口句柄
    MK_U32 Flags;               // MK_WND_FLAG_*
    MK_U32 CallerTid;           // 调用方 R3 GUI 线程 TID
    MK_U32 SyscallSetWindowPos; // win32u!NtUserSetWindowPos 系统调用号
    MK_U32 SyscallCallHwndLock; // win32u!NtUserCallHwndLock 系统调用号
    MK_U32 HwndLockRoutine;     // user32!SetForegroundWindow 传入的 edx 子功能号
    MK_U32 Reserved;
} MK_SET_WINDOW_TOPMOST_REQ, *PMK_SET_WINDOW_TOPMOST_REQ;

#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(MK_SHM_CTRL_MAILBOX) <= MK_SHM_PAGE_SIZE, "MK_SHM_CTRL_MAILBOX exceeds 4KB page");
static_assert(sizeof(MK_SHM_LANE_CTRL) <= MK_SHM_PAGE_SIZE, "MK_SHM_LANE_CTRL exceeds 4KB page");
static_assert(sizeof(MK_SHM_GLOBAL_HEADER) <= MK_SHM_PAGE_SIZE, "MK_SHM_GLOBAL_HEADER exceeds 4KB page");
static_assert(sizeof(MK_SHM_WALK_LIST_DESC) <= 64, "MK_SHM_WALK_LIST_DESC exceeds Inline[64]");
static_assert(sizeof(MK_SHM_AUTH_HEARTBEAT_REQ) <= 64, "MK_SHM_AUTH_HEARTBEAT_REQ exceeds Inline[64]");
static_assert(sizeof(MK_SET_WINDOW_TOPMOST_REQ) <= 64, "MK_SET_WINDOW_TOPMOST_REQ exceeds Inline[64]");
static_assert(sizeof(MK_SHM_CHAIN_ITEM) == 32, "MK_SHM_CHAIN_ITEM ABI size drift");
#endif
