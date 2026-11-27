#include "SingleShm.h"
#include "KeyboardInput.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "SingleAuth.h"
#include "SingleMain.h"
#include "Utils.h"
#include <intrin.h>

#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute 0x40000000UL
#endif

#ifndef AlignUp8
#define AlignUp8(x) (((x) + 7U) & ~7U)
#endif

#define MK_SHM_MAX_CHANNELS 4U
#define MK_SHM_MAX_FILE_CTXS 32U
#define MK_SHM_FILE_CTX_MAGIC 0x4D4B4643U // 'MKFC'

enum SHM_CH_STATE : LONG
{
    SHM_CH_FREE    = 0,
    SHM_CH_ACTIVE  = 1,
    SHM_CH_CLOSING = 2,
};

struct MK_SHM_CHANNEL
{
    volatile LONG ActiveState;
    volatile LONG InFlight;
    ULONG64       Cookie;
    PFILE_OBJECT  OwnerFileObj;
    PEPROCESS     OwnerProc;
    PMDL          pMdl;
    PUCHAR        KernelVa;
    ULONG         TotalBytes;
    ULONG         RegFlags;
    ULONG         LaneCount;
    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
    PKEVENT       pWakeEvent;
    PKEVENT       pDoneEvents[MK_SHM_LANE_COUNT];
    ULONG64       CachedTargetPid;
    PEPROCESS     CachedTargetProc;
};

struct MK_SHM_FILE_CTX
{
    volatile LONG Used;
    ULONG         Magic;
    ULONG         IsOwner;
    MK_SHM_CHANNEL *Channel;
    PFILE_OBJECT  FileObj;
};

static KSPIN_LOCK s_ShmLock = 0;
static MK_SHM_CHANNEL s_Channels[MK_SHM_MAX_CHANNELS] = {};
static MK_SHM_FILE_CTX s_FileCtxPool[MK_SHM_MAX_FILE_CTXS] = {};
static volatile LONG64 s_NextCookie = 0x53484D0000000100LL;
static POBJECT_TYPE *s_pExEventObjectType = NULL;
static FuncTypeDef_PsTerminateSystemThread s_pfnPsTerminateSystemThread = NULL;
static FAST_IO_DISPATCH s_FastIoDispatch = {};
static PDRIVER_OBJECT s_pRegisteredDrv = NULL;

// 可选 Worker 线程状态 (仅当 R3 注册传 MK_SHM_REG_FLAG_WORKER 时按需拉起)
static HANDLE s_WorkerThreadHandle = NULL;
static PETHREAD s_WorkerThreadObj = NULL;
static KEVENT s_WorkerStopEvent = {};
static KEVENT s_WorkerWakeEvent = {};
static volatile LONG s_WorkerStopFlag = 0;
static volatile LONG s_WorkerStarted = 0;

static __forceinline ULONG64 ReadVolatileU64(const volatile MK_U64 *p)
{
    ULONG64 v = *p;
    _ReadWriteBarrier();
    return v;
}

static __forceinline ULONG64 QueryNow100ns(VOID)
{
    volatile const ULONG *p = (volatile const ULONG *)0xFFFFF78000000008ULL;
    for (;;)
    {
        ULONG h1 = p[1];
        ULONG lo = p[0];
        ULONG h2 = p[2];
        if (h1 == h2)
            return (((ULONG64)h1) << 32) | lo;
        _mm_pause();
    }
}

static __forceinline VOID ShmZeroMem(PVOID dst, SIZE_T len)
{
    if (!dst || len == 0)
        return;
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.RtlZeroMemory)
    {
        g_pGlobalUserVar->Func.RtlZeroMemory(dst, len);
    }
    else
    {
        volatile UCHAR *p = (volatile UCHAR *)dst;
        for (SIZE_T i = 0; i < len; i++)
            p[i] = 0;
    }
}

static __forceinline VOID ShmCopyMem(PVOID dst, const VOID *src, SIZE_T len)
{
    if (!dst || !src || len == 0)
        return;
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.RtlCopyMemory)
    {
        g_pGlobalUserVar->Func.RtlCopyMemory(dst, src, len);
    }
    else
    {
        PUCHAR d = (PUCHAR)dst;
        const UCHAR *s = (const UCHAR *)src;
        for (SIZE_T i = 0; i < len; i++)
            d[i] = s[i];
    }
}

static VOID ShmDelayMs(ULONG ms)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.KeDelayExecutionThread || !uv->Func.KeGetCurrentIrql)
        return;
    if (uv->Func.KeGetCurrentIrql() >= DISPATCH_LEVEL)
        return;
    LARGE_INTEGER iv = {};
    iv.QuadPart = -10000LL * (LONGLONG)ms;
    uv->Func.KeDelayExecutionThread(KernelMode, FALSE, &iv);
}

static ULONG64 ResolveChannelTargetCr3(MK_SHM_CHANNEL *ch, ULONG64 pid, ULONG64 reqCr3, PULONG64 pOutBase)
{
    if (pOutBase)
        *pOutBase = 0;

    if (reqCr3 != 0)
    {
        // 如果携带了 Pid 且未缓存目标进程，顺便校验目标进程是否依然存活
        if (pid != 0 && ch->CachedTargetPid == pid && ch->CachedTargetProc && g_pGlobalUserVar &&
            g_pGlobalUserVar->Func.PsGetProcessExitStatus)
        {
            if (g_pGlobalUserVar->Func.PsGetProcessExitStatus(ch->CachedTargetProc) != STATUS_PENDING)
            {
                LeechCoreEngine::InvalidateCr3Cache(reqCr3);
                return 0;
            }
        }
        return reqCr3;
    }

    if (!pid)
        return 0;

    ULONG64 cr3 = 0;
    SingleMain::ResolveTargetProcessInfo(pid, &cr3, pOutBase);
    return cr3;
}

static VOID UpdateChannelCachedProcess(MK_SHM_CHANNEL *ch, ULONG64 pid)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.PsLookupProcessByProcessId || !uv->Func.ObfDereferenceObject)
        return;
    if (pid == 0 || ch->CachedTargetPid == pid)
        return;

    if (ch->CachedTargetProc)
    {
        uv->Func.ObfDereferenceObject(ch->CachedTargetProc);
        ch->CachedTargetProc = NULL;
    }
    ch->CachedTargetPid = 0;

    PEPROCESS pProc = NULL;
    if (NT_SUCCESS(uv->Func.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &pProc)) && pProc)
    {
        ch->CachedTargetProc = pProc;
        ch->CachedTargetPid = pid;
    }
}

static VOID ExecuteLaneRequest(MK_SHM_CHANNEL *ch, ULONG laneIdx)
{
    if (laneIdx >= ch->LaneCount)
        return;

    const MK_SHM_LANE_DESC desc = ch->Lanes[laneIdx];
    PUCHAR laneBase = ch->KernelVa + desc.LaneOffset;
    MK_SHM_LANE_CTRL *ctrl = (MK_SHM_LANE_CTRL *)laneBase;
    PUCHAR dataBase = laneBase + desc.DataOffset;
    const ULONG dataCap = desc.DataBytes;

    // 单次快照 Seq 与 Req 控制字段到内核栈上，100% 免疫 TOCTOU (Double-Fetch)
    ULONG64 reqSeq = ReadVolatileU64(&ctrl->Req.ReqSeq);
    if (reqSeq == 0 || reqSeq == ctrl->Rsp.AckSeq)
        return;

    MK_SHM_LANE_REQ localReq = {};
    ShmCopyMem(&localReq, (const VOID *)&ctrl->Req, sizeof(localReq));
    _ReadWriteBarrier();

    ULONG64 t0 = QueryNow100ns();
    NTSTATUS status = STATUS_SUCCESS;
    ULONG outBytes = 0;
    ULONG64 val0 = 0;
    ULONG64 val1 = 0;
    const BOOLEAN bypassCache = (localReq.Flags & MK_SHM_FLAG_BYPASS_CACHE) != 0;

    if (localReq.Op != MK_SHM_OP_AUTH_HEARTBEAT && localReq.Op != MK_SHM_OP_NOP && !SingleAuth::FastVerifySession())
    {
        status = STATUS_ACCESS_DENIED;
    }
    else
    {
    switch (localReq.Op)
    {
    case MK_SHM_OP_NOP:
        status = STATUS_SUCCESS;
        break;

    case MK_SHM_OP_QUERY_CR3:
    {
        ULONG64 newCr3 = 0;
        ULONG64 newBase = 0;
        SingleMain::ResolveTargetProcessInfo(localReq.Pid, &newCr3, &newBase);
        if (newCr3 != 0)
        {
            if (localReq.Cr3 != 0 && localReq.Cr3 != newCr3)
                LeechCoreEngine::InvalidateCr3Cache(localReq.Cr3);
            UpdateChannelCachedProcess(ch, localReq.Pid);
            val0 = newCr3;
            val1 = newBase;
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_NOT_FOUND;
        }
        break;
    }

    case MK_SHM_OP_READ_VIRT:
    {
        if (localReq.Size == 0 || localReq.Size > dataCap || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (LeechCoreEngine::ReadVirtualMemoryEx(cr3, localReq.Va, dataBase, localReq.Size, bypassCache))
        {
            outBytes = localReq.Size;
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_WRITE_VIRT:
    {
        if (localReq.Size == 0 || localReq.Size > dataCap || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        // 分段拷贝避免栈溢出；对于 <= 1KB 直接栈拷贝再写，更大尺寸直接用共享区已锁定数据写
        if (LeechCoreEngine::WriteVirtualMemory(cr3, localReq.Va, dataBase, localReq.Size))
        {
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_READ_BATCH:
    {
        const ULONG count = localReq.Size;
        if (count == 0 || count > MK_SHM_MAX_BATCH_ITEMS)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const ULONG itemsBytes = AlignUp8(count * (ULONG)sizeof(MK_SHM_BATCH_ITEM));
        const ULONG okBytes = count * (ULONG)sizeof(ULONG);
        if (itemsBytes >= dataCap || okBytes > dataCap - itemsBytes)
        {
            status = STATUS_BUFFER_OVERFLOW;
            break;
        }

        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ULONG *okArr = (ULONG *)(dataBase + itemsBytes);
        PUCHAR outCur = dataBase + itemsBytes + okBytes;
        ULONG outRemain = dataCap - itemsBytes - okBytes;
        ULONG totalOut = 0;

        // 每轮仅拷贝 64 项 (1KB 内核栈) 兼顾零池分配、零栈风险与全 1024 项 1 次完成
        for (ULONG baseIdx = 0; baseIdx < count; baseIdx += 64U)
        {
            MK_SHM_BATCH_ITEM items[64];
            ULONG chunk = (count - baseIdx < 64U) ? (count - baseIdx) : 64U;
            ShmCopyMem(items, dataBase + baseIdx * (ULONG)sizeof(MK_SHM_BATCH_ITEM),
                       chunk * (SIZE_T)sizeof(MK_SHM_BATCH_ITEM));

            for (ULONG i = 0; i < chunk; i++)
            {
                const ULONG sz = items[i].Size;
                const ULONG64 va = items[i].Va;
                if (sz == 0 || sz > 4096U || sz > outRemain)
                {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }
                if (va >= 0x10000ULL &&
                    LeechCoreEngine::ReadVirtualMemoryEx(cr3, va, outCur, sz, bypassCache))
                {
                    okArr[baseIdx + i] = 1U;
                }
                else
                {
                    okArr[baseIdx + i] = 0U;
                    ShmZeroMem(outCur, sz);
                }
                outCur += sz;
                outRemain -= sz;
                totalOut += sz;
            }
            if (!NT_SUCCESS(status))
                break;
        }

        if (NT_SUCCESS(status))
        {
            outBytes = itemsBytes + okBytes + totalOut;
            val0 = count;
        }
        break;
    }

    case MK_SHM_OP_WALK_LIST_READ:
    {
        MK_SHM_WALK_LIST_DESC walkDesc = {};
        ShmCopyMem(&walkDesc, localReq.Inline, sizeof(walkDesc));

        const ULONG maxNodes = (localReq.Size > 0 && localReq.Size <= MK_SHM_MAX_WALK_NODES)
                                   ? localReq.Size
                                   : MK_SHM_MAX_WALK_NODES;
        if (walkDesc.NodeReadSize < 8U || walkDesc.NodeReadSize > 256U ||
            walkDesc.NextFieldOff + 8U > walkDesc.NodeReadSize ||
            walkDesc.ObjFieldOff + 8U > walkDesc.NodeReadSize ||
            walkDesc.ObjReadSize > 1024U)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3 || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        const ULONG nodeAligned = AlignUp8(walkDesc.NodeReadSize);
        const ULONG objAligned = AlignUp8(walkDesc.ObjReadSize);
        const ULONG entryStride = (ULONG)sizeof(MK_SHM_WALK_ENTRY_HDR) + nodeAligned + objAligned;

        PUCHAR outCur = dataBase;
        ULONG outRemain = dataCap;
        ULONG nodeCount = 0;
        ULONG64 curNode = localReq.Va;

        while (curNode >= 0x10000ULL && nodeCount < maxNodes && outRemain >= entryStride)
        {
            MK_SHM_WALK_ENTRY_HDR *hdr = (MK_SHM_WALK_ENTRY_HDR *)outCur;
            PUCHAR nodeOut = outCur + sizeof(MK_SHM_WALK_ENTRY_HDR);
            PUCHAR objOut = nodeOut + nodeAligned;

            UCHAR localNode[256];
            ULONG64 readAddr = (ULONG64)((LONGLONG)curNode + (LONGLONG)walkDesc.NodeReadOff);
            if (readAddr < 0x10000ULL ||
                !LeechCoreEngine::ReadVirtualMemoryEx(cr3, readAddr, localNode, walkDesc.NodeReadSize, bypassCache))
            {
                break;
            }

            ULONG64 nextRaw = *(const ULONG64 *)(localNode + walkDesc.NextFieldOff);
            ULONG64 objPtr = *(const ULONG64 *)(localNode + walkDesc.ObjFieldOff);

            hdr->NodeVa = curNode;
            hdr->NextRaw = nextRaw;
            hdr->ObjPtr = objPtr;
            hdr->NodeOk = 1U;
            hdr->ObjOk = 0U;
            ShmCopyMem(nodeOut, localNode, walkDesc.NodeReadSize);

            if (walkDesc.ObjReadSize > 0 && objPtr >= 0x10000ULL)
            {
                ULONG64 objReadAddr = (ULONG64)((LONGLONG)objPtr + (LONGLONG)walkDesc.ObjReadOff);
                if (objReadAddr >= 0x10000ULL &&
                    LeechCoreEngine::ReadVirtualMemoryEx(cr3, objReadAddr, objOut, walkDesc.ObjReadSize, bypassCache))
                {
                    hdr->ObjOk = 1U;
                }
                else
                {
                    ShmZeroMem(objOut, walkDesc.ObjReadSize);
                }
            }

            outCur += entryStride;
            outRemain -= entryStride;
            nodeCount++;

            if (nextRaw < 0x10000ULL)
                break;
            ULONG64 nextNode = (ULONG64)((LONGLONG)nextRaw + (LONGLONG)walkDesc.NextAddend);
            if (nextNode == curNode || nextNode < 0x10000ULL)
                break;
            curNode = nextNode;
        }

        val0 = nodeCount;
        outBytes = (ULONG)(outCur - dataBase);
        status = STATUS_SUCCESS;
        break;
    }

    case MK_SHM_OP_READ_CHAIN_BATCH:
    {
        const ULONG count = localReq.Size;
        if (count == 0 || count > MK_SHM_MAX_CHAIN_ITEMS)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const ULONG itemsBytes = AlignUp8(count * (ULONG)sizeof(MK_SHM_CHAIN_ITEM));
        const ULONG okBytes = count * (ULONG)sizeof(ULONG);
        if (itemsBytes >= dataCap || okBytes > dataCap - itemsBytes)
        {
            status = STATUS_BUFFER_OVERFLOW;
            break;
        }

        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ULONG *okArr = (ULONG *)(dataBase + itemsBytes);
        PUCHAR outCur = dataBase + itemsBytes + okBytes;
        ULONG outRemain = dataCap - itemsBytes - okBytes;
        ULONG totalOut = 0;

        // 每次 32 项 (32 * 32B = 1KB 安全栈)
        for (ULONG baseIdx = 0; baseIdx < count; baseIdx += 32U)
        {
            MK_SHM_CHAIN_ITEM items[32];
            ULONG chunk = (count - baseIdx < 32U) ? (count - baseIdx) : 32U;
            ShmCopyMem(items, dataBase + baseIdx * (ULONG)sizeof(MK_SHM_CHAIN_ITEM),
                       chunk * (SIZE_T)sizeof(MK_SHM_CHAIN_ITEM));

            for (ULONG i = 0; i < chunk; i++)
            {
                const USHORT depth = items[i].Depth;
                const USHORT sz = items[i].ReadSize;
                if (depth == 0 || depth > 4 || sz == 0 || sz > 4096U)
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }
                if (sz > outRemain)
                {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }

                ULONG64 ptr = items[i].BaseVa;
                BOOLEAN stepOk = (ptr >= 0x10000ULL);
                for (USHORT d = 0; stepOk && (d + 1U) < depth; d++)
                {
                    ULONG64 addr = (ULONG64)((LONGLONG)ptr + (LONGLONG)items[i].Offsets[d]);
                    ULONG64 nextPtr = 0;
                    if (addr < 0x10000ULL ||
                        !LeechCoreEngine::ReadVirtualMemoryEx(cr3, addr, &nextPtr, sizeof(nextPtr), bypassCache) ||
                        nextPtr < 0x10000ULL)
                    {
                        stepOk = FALSE;
                        break;
                    }
                    ptr = nextPtr;
                }

                if (stepOk)
                {
                    ULONG64 finalAddr = (ULONG64)((LONGLONG)ptr + (LONGLONG)items[i].Offsets[depth - 1U]);
                    if (finalAddr < 0x10000ULL ||
                        !LeechCoreEngine::ReadVirtualMemoryEx(cr3, finalAddr, outCur, sz, bypassCache))
                    {
                        stepOk = FALSE;
                    }
                }

                if (stepOk)
                {
                    okArr[baseIdx + i] = 1U;
                }
                else
                {
                    okArr[baseIdx + i] = 0U;
                    ShmZeroMem(outCur, sz);
                }
                outCur += sz;
                outRemain -= sz;
                totalOut += sz;
            }
            if (!NT_SUCCESS(status))
                break;
        }

        if (NT_SUCCESS(status))
        {
            outBytes = itemsBytes + okBytes + totalOut;
            val0 = count;
        }
        break;
    }

    case MK_SHM_OP_SEND_KEY_NOWAIT:
    {
        MK_KEY_INPUT_REQ kreq = {};
        ShmCopyMem(&kreq, localReq.Inline, sizeof(kreq));
        if (kreq.HoldMs != 0 || (kreq.Flags & MK_KEY_FLAG_CLICK) != 0)
        {
            status = STATUS_NOT_SUPPORTED;
        }
        else
        {
            status = KeyboardInput::SendKey(&kreq);
        }
        break;
    }

    case MK_SHM_OP_SEND_MOUSE_NOWAIT:
    {
        MK_MOUSE_INPUT_REQ mreq = {};
        ShmCopyMem(&mreq, localReq.Inline, sizeof(mreq));
        if (mreq.HoldMs != 0 || (mreq.ButtonFlags & MK_MOUSE_FLAG_CLICK) != 0)
        {
            status = STATUS_NOT_SUPPORTED;
        }
        else
        {
            status = KeyboardInput::SendMouse(&mreq);
        }
        break;
    }

    case MK_SHM_OP_EXEC_VM:
    {
        const ULONG cnt = localReq.Size;
        if (cnt == 0 || cnt > MK_SHM_MAX_VM_INSTRS || (cnt * sizeof(VM_INSTRUCTION)) > dataCap)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        VM_INSTRUCTION localCode[MK_SHM_MAX_VM_INSTRS];
        ShmCopyMem(localCode, dataBase, cnt * sizeof(VM_INSTRUCTION));
        ULONG64 vmRes = 0;
        ULONG vmErr = 0;
        if (LeechCoreEngine::ExecBytecode(cr3, localCode, cnt, &vmRes, &vmErr))
        {
            val0 = vmRes;
            val1 = vmErr;
            status = STATUS_SUCCESS;
        }
        else
        {
            val0 = vmRes;
            val1 = vmErr;
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_AUTH_HEARTBEAT:
    {
        MK_SHM_AUTH_HEARTBEAT_REQ hbReq = {};
        ShmCopyMem(&hbReq, localReq.Inline, sizeof(hbReq));
        ULONG ownerPid = 0;
        if (ch->OwnerProc && g_pGlobalUserVar && g_pGlobalUserVar->Func.PsGetProcessId)
            ownerPid = (ULONG)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetProcessId(ch->OwnerProc);
        if (ownerPid == 0 && g_pGlobalUserVar && g_pGlobalUserVar->Func.PsGetCurrentProcessId)
            ownerPid = (ULONG)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetCurrentProcessId();
        MK_U64 drvCh = 0;
        MK_U64 drvRsp = 0;
        MK_U32 authFlags = 0;
        status = SingleAuth::HandleShmHeartbeat(ownerPid, &hbReq, &drvCh, &drvRsp, &authFlags);
        val0 = drvCh;
        val1 = drvRsp;
        outBytes = authFlags;
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    }

    ULONG64 dt100ns = QueryNow100ns() - t0;
    ctrl->Rsp.Status = (MK_I32)status;
    ctrl->Rsp.OutBytes = outBytes;
    ctrl->Rsp.Val0 = val0;
    ctrl->Rsp.Val1 = val1;
    ctrl->Rsp.ProcUs = dt100ns / 10ULL;
    _ReadWriteBarrier();
    ctrl->Rsp.AckSeq = reqSeq;

    if ((localReq.Flags & MK_SHM_FLAG_NEED_DONE_EVT) && ch->pDoneEvents[laneIdx] && g_pGlobalUserVar &&
        g_pGlobalUserVar->Func.KeSetEvent)
    {
        g_pGlobalUserVar->Func.KeSetEvent(ch->pDoneEvents[laneIdx], IO_NO_INCREMENT, FALSE);
    }
}

static VOID DestroyChannelResources(MK_SHM_CHANNEL *ch)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!ch || !uv)
        return;

    // 必须等所有在飞 FastIo / Worker 访问退出后才可解映射和解锁 MDL
    while (_InterlockedCompareExchange(&ch->InFlight, 0, 0) != 0)
    {
        _mm_pause();
    }

    if (ch->KernelVa && ch->pMdl && uv->Func.MmUnmapLockedPages)
    {
        uv->Func.MmUnmapLockedPages(ch->KernelVa, ch->pMdl);
        ch->KernelVa = NULL;
    }
    if (ch->pMdl)
    {
        if (uv->Func.MmUnlockPages)
            uv->Func.MmUnlockPages(ch->pMdl);
        if (uv->Func.IoFreeMdl)
            uv->Func.IoFreeMdl(ch->pMdl);
        ch->pMdl = NULL;
    }
    if (uv->Func.ObfDereferenceObject)
    {
        if (ch->pWakeEvent)
        {
            uv->Func.ObfDereferenceObject(ch->pWakeEvent);
            ch->pWakeEvent = NULL;
        }
        for (ULONG i = 0; i < MK_SHM_LANE_COUNT; i++)
        {
            if (ch->pDoneEvents[i])
            {
                uv->Func.ObfDereferenceObject(ch->pDoneEvents[i]);
                ch->pDoneEvents[i] = NULL;
            }
        }
        if (ch->CachedTargetProc)
        {
            uv->Func.ObfDereferenceObject(ch->CachedTargetProc);
            ch->CachedTargetProc = NULL;
        }
        if (ch->OwnerProc)
        {
            uv->Func.ObfDereferenceObject(ch->OwnerProc);
            ch->OwnerProc = NULL;
        }
    }

    ShmZeroMem(ch->Lanes, sizeof(ch->Lanes));
    ch->OwnerFileObj = NULL;
    ch->Cookie = 0;
    ch->TotalBytes = 0;
    ch->LaneCount = 0;
    ch->CachedTargetPid = 0;
    _InterlockedExchange(&ch->ActiveState, SHM_CH_FREE);
}

static MK_SHM_CHANNEL *AcquireChannelForFile(PFILE_OBJECT pFileObj)
{
    if (!pFileObj)
        return NULL;
    MK_SHM_FILE_CTX *fctx = (MK_SHM_FILE_CTX *)pFileObj->FsContext;
    if (!fctx || fctx->Magic != MK_SHM_FILE_CTX_MAGIC || fctx->FileObj != pFileObj)
        return NULL;
    MK_SHM_CHANNEL *ch = fctx->Channel;
    if (!ch || _InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) != SHM_CH_ACTIVE)
        return NULL;

    _InterlockedIncrement(&ch->InFlight);
    if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) != SHM_CH_ACTIVE)
    {
        _InterlockedDecrement(&ch->InFlight);
        return NULL;
    }
    return ch;
}

static VOID ReleaseChannelRef(MK_SHM_CHANNEL *ch)
{
    if (ch)
        _InterlockedDecrement(&ch->InFlight);
}

static VOID WorkerThreadRoutine(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (uv && uv->Func.KeSetPriorityThread && uv->KernelBase.QuadPart)
    {
        // 仅适度提升实时反应，绝不设为 31 锁死调度器
    }

    ULONG64 lastWork100ns = QueryNow100ns();
    while (_InterlockedCompareExchange(&s_WorkerStopFlag, 0, 0) == 0)
    {
        BOOLEAN didWork = FALSE;
        ULONG spinBudgetUs = 120U;
        PKEVENT externalWake = NULL;

        for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
        {
            MK_SHM_CHANNEL *ch = &s_Channels[c];
            if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) != SHM_CH_ACTIVE)
                continue;
            if (!(ch->RegFlags & MK_SHM_REG_FLAG_WORKER))
                continue;

            _InterlockedIncrement(&ch->InFlight);
            if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
            {
                MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)ch->KernelVa;
                if (hdr->SpinBudgetUs <= 2000U)
                    spinBudgetUs = hdr->SpinBudgetUs;
                if (ch->pWakeEvent)
                    externalWake = ch->pWakeEvent;
                if (hdr->DoorbellFlag != 0)
                    _InterlockedExchange((volatile LONG *)&hdr->DoorbellFlag, 0);
                if (hdr->WorkerState != MK_SHM_WORKER_RUNNING)
                    _InterlockedExchange((volatile LONG *)&hdr->WorkerState, MK_SHM_WORKER_RUNNING);

                // 优先级严格由 Lane 0 -> Lane 3 排空
                for (ULONG l = 0; l < ch->LaneCount; l++)
                {
                    MK_SHM_LANE_CTRL *ctrl = (MK_SHM_LANE_CTRL *)(ch->KernelVa + ch->Lanes[l].LaneOffset);
                    if (ReadVolatileU64(&ctrl->Req.ReqSeq) != ctrl->Rsp.AckSeq)
                    {
                        BOOLEAN lastBurst = (ctrl->Req.Flags & MK_SHM_FLAG_LAST_IN_BURST) != 0;
                        ExecuteLaneRequest(ch, l);
                        didWork = TRUE;
                        lastWork100ns = lastBurst ? 0ULL : QueryNow100ns();
                    }
                }
            }
            _InterlockedDecrement(&ch->InFlight);
        }

        if (didWork)
            continue;

        ULONG64 now100 = QueryNow100ns();
        if (spinBudgetUs > 0 && lastWork100ns != 0 && (now100 - lastWork100ns) < ((ULONG64)spinBudgetUs * 10ULL))
        {
            _mm_pause();
            continue;
        }

        // 进入冷休眠前先标 SLEEPING 并内存屏障复查，彻底杜绝 Lost Wakeup
        BOOLEAN pendingFound = FALSE;
        for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
        {
            MK_SHM_CHANNEL *ch = &s_Channels[c];
            if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE &&
                (ch->RegFlags & MK_SHM_REG_FLAG_WORKER))
            {
                _InterlockedIncrement(&ch->InFlight);
                if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
                {
                    MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)ch->KernelVa;
                    _InterlockedExchange((volatile LONG *)&hdr->WorkerState, MK_SHM_WORKER_SLEEPING);
                    _ReadWriteBarrier();
                    for (ULONG l = 0; l < ch->LaneCount; l++)
                    {
                        MK_SHM_LANE_CTRL *ctrl = (MK_SHM_LANE_CTRL *)(ch->KernelVa + ch->Lanes[l].LaneOffset);
                        if (ReadVolatileU64(&ctrl->Req.ReqSeq) != ctrl->Rsp.AckSeq)
                            pendingFound = TRUE;
                    }
                    if (pendingFound)
                        _InterlockedExchange((volatile LONG *)&hdr->WorkerState, MK_SHM_WORKER_RUNNING);
                }
                _InterlockedDecrement(&ch->InFlight);
            }
        }
        if (pendingFound)
            continue;

        if (uv && uv->Func.KeWaitForMultipleObjects)
        {
            PVOID objs[3] = {&s_WorkerStopEvent, &s_WorkerWakeEvent, externalWake};
            ULONG cnt = externalWake ? 3U : 2U;
            LARGE_INTEGER waitTimeout = {};
            waitTimeout.QuadPart = -10000LL * 50LL; // 50ms 安全兜底防止外部事件未传
            uv->Func.KeWaitForMultipleObjects(cnt, objs, WaitAny, Executive, KernelMode, FALSE,
                                              externalWake ? NULL : &waitTimeout, NULL);
        }
        else
        {
            ShmDelayMs(1);
        }
        lastWork100ns = QueryNow100ns();
    }

    for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
    {
        MK_SHM_CHANNEL *ch = &s_Channels[c];
        if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
        {
            _InterlockedIncrement(&ch->InFlight);
            if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
            {
                MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)ch->KernelVa;
                _InterlockedExchange((volatile LONG *)&hdr->WorkerState, MK_SHM_WORKER_STOPPED);
            }
            _InterlockedDecrement(&ch->InFlight);
        }
    }
    if (s_pfnPsTerminateSystemThread)
    {
        s_pfnPsTerminateSystemThread(STATUS_SUCCESS);
    }
}

static NTSTATUS EnsureWorkerStarted(VOID)
{
    if (_InterlockedCompareExchange(&s_WorkerStarted, 1, 0) != 0)
        return STATUS_SUCCESS;

    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.PsCreateSystemThread || !uv->Func.KeInitializeEvent ||
        !uv->Func.ObReferenceObjectByHandle || !uv->Func.ZwClose || !uv->Func.pPsThreadType)
    {
        _InterlockedExchange(&s_WorkerStarted, 0);
        return STATUS_NOT_SUPPORTED;
    }

    _InterlockedExchange(&s_WorkerStopFlag, 0);
    uv->Func.KeInitializeEvent(&s_WorkerStopEvent, NotificationEvent, FALSE);
    uv->Func.KeInitializeEvent(&s_WorkerWakeEvent, SynchronizationEvent, FALSE);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hThread = NULL;
    NTSTATUS st = uv->Func.PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, &oa, NULL, NULL, WorkerThreadRoutine, NULL);
    if (!NT_SUCCESS(st) || !hThread)
    {
        _InterlockedExchange(&s_WorkerStarted, 0);
        return st;
    }

    PVOID pThread = NULL;
    if (NT_SUCCESS(uv->Func.ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *uv->Func.pPsThreadType, KernelMode,
                                                      &pThread, NULL)))
    {
        s_WorkerThreadObj = (PETHREAD)pThread;
    }
    uv->Func.ZwClose(hThread);
    return STATUS_SUCCESS;
}

NTSTATUS SingleShm::Initialize(_In_ PDRIVER_OBJECT pDriverObj, _In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!pDriverObj || !UserVar)
        return STATUS_INVALID_PARAMETER;

    ShmZeroMem(s_Channels, sizeof(s_Channels));
    ShmZeroMem(s_FileCtxPool, sizeof(s_FileCtxPool));
    KeInitializeSpinLock(&s_ShmLock);

    if (UserVar->KernelBase.QuadPart)
    {
        ULONG_PTR evtTypePtr = 0;
        if (Utils::GetModuleExport((ULONG_PTR)UserVar->KernelBase.QuadPart, str_ExEventObjectType, &evtTypePtr) &&
            evtTypePtr)
        {
            s_pExEventObjectType = (POBJECT_TYPE *)evtTypePtr;
        }
        ULONG_PTR termThreadPtr = 0;
        if (Utils::GetModuleExport((ULONG_PTR)UserVar->KernelBase.QuadPart, str_PsTerminateSystemThread,
                                   &termThreadPtr) &&
            termThreadPtr)
        {
            s_pfnPsTerminateSystemThread = (FuncTypeDef_PsTerminateSystemThread)termThreadPtr;
        }
    }

    ShmZeroMem(&s_FastIoDispatch, sizeof(s_FastIoDispatch));
    s_FastIoDispatch.SizeOfFastIoDispatch = sizeof(FAST_IO_DISPATCH);
    s_FastIoDispatch.FastIoDeviceControl = SingleShm::FastIoDeviceControl;
    pDriverObj->FastIoDispatch = &s_FastIoDispatch;
    s_pRegisteredDrv = pDriverObj;
    return STATUS_SUCCESS;
}

VOID SingleShm::Shutdown(VOID)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (s_pRegisteredDrv)
    {
        s_pRegisteredDrv->FastIoDispatch = NULL;
        s_pRegisteredDrv = NULL;
    }

    if (_InterlockedCompareExchange(&s_WorkerStarted, 0, 0) != 0)
    {
        _InterlockedExchange(&s_WorkerStopFlag, 1);
        if (uv && uv->Func.KeSetEvent)
            uv->Func.KeSetEvent(&s_WorkerStopEvent, IO_NO_INCREMENT, FALSE);
        if (s_WorkerThreadObj && uv && uv->Func.KeWaitForSingleObject)
        {
            uv->Func.KeWaitForSingleObject(s_WorkerThreadObj, Executive, KernelMode, FALSE, NULL);
            if (uv->Func.ObfDereferenceObject)
                uv->Func.ObfDereferenceObject(s_WorkerThreadObj);
            s_WorkerThreadObj = NULL;
        }
        _InterlockedExchange(&s_WorkerStarted, 0);
    }

    for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
    {
        MK_SHM_CHANNEL *ch = &s_Channels[c];
        LONG prev = _InterlockedCompareExchange(&ch->ActiveState, SHM_CH_CLOSING, SHM_CH_ACTIVE);
        if (prev == SHM_CH_ACTIVE)
        {
            DestroyChannelResources(ch);
        }
    }
    ShmZeroMem(s_FileCtxPool, sizeof(s_FileCtxPool));
}

static MK_SHM_FILE_CTX *AllocFileCtx(PFILE_OBJECT pFileObj, MK_SHM_CHANNEL *ch, ULONG isOwner)
{
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&s_ShmLock, &oldIrql);
    MK_SHM_FILE_CTX *picked = NULL;
    for (ULONG i = 0; i < MK_SHM_MAX_FILE_CTXS; i++)
    {
        if (s_FileCtxPool[i].Used == 0)
        {
            s_FileCtxPool[i].Used = 1;
            s_FileCtxPool[i].Magic = MK_SHM_FILE_CTX_MAGIC;
            s_FileCtxPool[i].IsOwner = isOwner;
            s_FileCtxPool[i].Channel = ch;
            s_FileCtxPool[i].FileObj = pFileObj;
            picked = &s_FileCtxPool[i];
            break;
        }
    }
    KeReleaseSpinLock(&s_ShmLock, oldIrql);
    return picked;
}

NTSTATUS SingleShm::HandleRegisterIoctl(_In_ PFILE_OBJECT pFileObj, _In_reads_bytes_(inLen) const VOID *inBuf,
                                         _In_ ULONG inLen, _Out_writes_bytes_(outLen) VOID *outBuf, _In_ ULONG outLen,
                                         _Out_ PULONG_PTR pBytesReturned)
{
    *pBytesReturned = 0;
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !pFileObj || !inBuf || inLen < sizeof(MK_SHM_REGISTER_REQ) || !outBuf ||
        outLen < sizeof(MK_SHM_REGISTER_RSP))
        return STATUS_BUFFER_TOO_SMALL;
    if (!uv->Func.ProbeForWrite || !uv->Func.IoAllocateMdl || !uv->Func.MmProbeAndLockPages ||
        !uv->Func.MmMapLockedPagesSpecifyCache || !uv->Func.MmUnlockPages || !uv->Func.IoFreeMdl ||
        !uv->Func.IoGetCurrentProcess)
        return STATUS_DEVICE_NOT_READY;

    MK_SHM_REGISTER_REQ req = *(const MK_SHM_REGISTER_REQ *)inBuf;
    if (req.UserAddress < 0x10000ULL || (req.UserAddress & 0xFFFULL) != 0 ||
        req.TotalBytes < MK_SHM_MIN_TOTAL_BYTES || req.TotalBytes > MK_SHM_MAX_TOTAL_BYTES ||
        (req.TotalBytes & 0xFFFU) != 0)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (req.UserAddress > 0x00007FFFFFFF0000ULL - req.TotalBytes)
        return STATUS_ACCESS_VIOLATION;

    // 若此 FileObject 已绑定通道则先拒绝重复注册
    if (pFileObj->FsContext != NULL)
        return STATUS_ALREADY_REGISTERED;

    // 抢占空闲 Channel 槽
    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&s_ShmLock, &oldIrql);
    MK_SHM_CHANNEL *ch = NULL;
    for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
    {
        if (s_Channels[c].ActiveState == SHM_CH_FREE)
        {
            s_Channels[c].ActiveState = SHM_CH_CLOSING; // 占位初始化
            ch = &s_Channels[c];
            break;
        }
    }
    KeReleaseSpinLock(&s_ShmLock, oldIrql);
    if (!ch)
        return STATUS_INSUFFICIENT_RESOURCES;

    PMDL pMdl = NULL;
    PUCHAR kVa = NULL;
    BOOLEAN mdlLocked = FALSE;
    NTSTATUS status = STATUS_SUCCESS;

    __try
    {
        uv->Func.ProbeForWrite((PVOID)(ULONG_PTR)req.UserAddress, req.TotalBytes, PAGE_SIZE);
        pMdl = uv->Func.IoAllocateMdl((PVOID)(ULONG_PTR)req.UserAddress, req.TotalBytes, FALSE, FALSE, NULL);
        if (!pMdl)
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else
        {
            uv->Func.MmProbeAndLockPages(pMdl, UserMode, IoModifyAccess);
            mdlLocked = TRUE;
            kVa = (PUCHAR)uv->Func.MmMapLockedPagesSpecifyCache(pMdl, KernelMode, MmCached, NULL, FALSE,
                                                                 NormalPagePriority | MdlMappingNoExecute);
            if (!kVa)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = GetExceptionCode();
    }

    if (!NT_SUCCESS(status) || !kVa)
    {
        if (mdlLocked && pMdl)
            uv->Func.MmUnlockPages(pMdl);
        if (pMdl)
            uv->Func.IoFreeMdl(pMdl);
        _InterlockedExchange(&ch->ActiveState, SHM_CH_FREE);
        return NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status;
    }

    // 初始化共享头与 Lane 分布
    MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)kVa;
    ShmZeroMem(kVa, req.TotalBytes);
    hdr->Magic = MK_SHM_MAGIC;
    hdr->Version = MK_SHM_VERSION;
    hdr->TotalBytes = req.TotalBytes;
    hdr->RegFlags = req.Flags;
    hdr->SpinBudgetUs = (req.Flags & MK_SHM_REG_FLAG_WORKER) ? 120U : 0U;

    const ULONG desiredData[MK_SHM_LANE_COUNT] = {
        MK_SHM_LANE0_DATA_BYTES,
        MK_SHM_LANE1_DATA_BYTES,
        MK_SHM_LANE2_DATA_BYTES,
        MK_SHM_LANE3_DATA_BYTES,
    };

    ULONG cursor = MK_SHM_PAGE_SIZE;
    ULONG laneCount = 0;
    for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
    {
        ULONG rem = (req.TotalBytes > cursor) ? (req.TotalBytes - cursor) : 0;
        if (rem < MK_SHM_PAGE_SIZE * 2U)
            break;
        ULONG dBytes = desiredData[l];
        if (rem - MK_SHM_PAGE_SIZE < dBytes)
            dBytes = (rem - MK_SHM_PAGE_SIZE) & ~0xFFFU;
        if (dBytes < MK_SHM_PAGE_SIZE)
            break;

        ch->Lanes[l].LaneOffset = cursor;
        ch->Lanes[l].LaneBytes = MK_SHM_PAGE_SIZE + dBytes;
        ch->Lanes[l].DataOffset = MK_SHM_PAGE_SIZE;
        ch->Lanes[l].DataBytes = dBytes;
        hdr->Lanes[l] = ch->Lanes[l];
        cursor += ch->Lanes[l].LaneBytes;
        laneCount++;
    }

    if (laneCount == 0)
    {
        uv->Func.MmUnmapLockedPages(kVa, pMdl);
        uv->Func.MmUnlockPages(pMdl);
        uv->Func.IoFreeMdl(pMdl);
        _InterlockedExchange(&ch->ActiveState, SHM_CH_FREE);
        return STATUS_BUFFER_TOO_SMALL;
    }
    hdr->LaneCount = laneCount;

    // 按需校验并持有事件句柄 (严格传 *s_pExEventObjectType 防止伪句柄类型混淆)
    PKEVENT pWake = NULL;
    PKEVENT pDone[MK_SHM_LANE_COUNT] = {};
    POBJECT_TYPE evtType = (s_pExEventObjectType && *s_pExEventObjectType) ? *s_pExEventObjectType : NULL;
    if (evtType && uv->Func.ObReferenceObjectByHandle)
    {
        if (req.WakeEventHandle != 0)
        {
            PVOID obj = NULL;
            if (NT_SUCCESS(uv->Func.ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)req.WakeEventHandle,
                                                              EVENT_MODIFY_STATE | SYNCHRONIZE, evtType, UserMode,
                                                              &obj, NULL)))
                pWake = (PKEVENT)obj;
        }
        for (ULONG l = 0; l < laneCount; l++)
        {
            if (req.DoneEventHandles[l] != 0)
            {
                PVOID obj = NULL;
                if (NT_SUCCESS(uv->Func.ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)req.DoneEventHandles[l],
                                                                  EVENT_MODIFY_STATE | SYNCHRONIZE, evtType, UserMode,
                                                                  &obj, NULL)))
                    pDone[l] = (PKEVENT)obj;
            }
        }
    }

    ch->OwnerFileObj = pFileObj;
    ch->OwnerProc = uv->Func.IoGetCurrentProcess();
    if (ch->OwnerProc && uv->Func.ObfReferenceObject)
        uv->Func.ObfReferenceObject(ch->OwnerProc);
    ch->pMdl = pMdl;
    ch->KernelVa = kVa;
    ch->TotalBytes = req.TotalBytes;
    ch->RegFlags = req.Flags;
    ch->LaneCount = laneCount;
    ch->pWakeEvent = pWake;
    for (ULONG l = 0; l < laneCount; l++)
        ch->pDoneEvents[l] = pDone[l];
    ch->InFlight = 0;
    {
        ULONG64 seq = (ULONG64)_InterlockedIncrement64(&s_NextCookie);
        ULONG64 seed[4] = {seq, __rdtsc(), (ULONG64)(ULONG_PTR)pFileObj, (ULONG64)(ULONG_PTR)ch->OwnerProc};
        ULONG64 c = Utils::SipHash24(g_SipHashKey, (const UCHAR *)seed, sizeof(seed));
        ch->Cookie = (c != 0) ? c : seq;
    }

    MK_SHM_FILE_CTX *fctx = AllocFileCtx(pFileObj, ch, 1U);
    if (!fctx)
    {
        _InterlockedExchange(&ch->ActiveState, SHM_CH_CLOSING);
        DestroyChannelResources(ch);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    pFileObj->FsContext = fctx;

    if (req.Flags & MK_SHM_REG_FLAG_WORKER)
    {
        NTSTATUS wSt = EnsureWorkerStarted();
        if (NT_SUCCESS(wSt))
            hdr->WorkerState = MK_SHM_WORKER_RUNNING;
    }

    _ReadWriteBarrier();
    _InterlockedExchange(&ch->ActiveState, SHM_CH_ACTIVE);

    MK_SHM_REGISTER_RSP *rsp = (MK_SHM_REGISTER_RSP *)outBuf;
    rsp->ChannelCookie = ch->Cookie;
    rsp->MaxBatchItems = MK_SHM_MAX_BATCH_ITEMS;
    rsp->LaneCount = laneCount;
    *pBytesReturned = sizeof(MK_SHM_REGISTER_RSP);
    return STATUS_SUCCESS;
}

NTSTATUS SingleShm::HandleBindIoctl(_In_ PFILE_OBJECT pFileObj, _In_reads_bytes_(inLen) const VOID *inBuf,
                                    _In_ ULONG inLen)
{
    if (!pFileObj || !inBuf || inLen < sizeof(MK_SHM_BIND_REQ))
        return STATUS_BUFFER_TOO_SMALL;
    if (pFileObj->FsContext != NULL)
        return STATUS_ALREADY_REGISTERED;

    const MK_SHM_BIND_REQ req = *(const MK_SHM_BIND_REQ *)inBuf;
    if (req.ChannelCookie == 0)
        return STATUS_INVALID_PARAMETER;

    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&s_ShmLock, &oldIrql);
    MK_SHM_CHANNEL *matched = NULL;
    for (ULONG c = 0; c < MK_SHM_MAX_CHANNELS; c++)
    {
        if (s_Channels[c].ActiveState == SHM_CH_ACTIVE && s_Channels[c].Cookie == req.ChannelCookie)
        {
            matched = &s_Channels[c];
            break;
        }
    }
    KeReleaseSpinLock(&s_ShmLock, oldIrql);

    if (!matched)
        return STATUS_NOT_FOUND;

    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.IoGetCurrentProcess &&
        matched->OwnerProc != g_pGlobalUserVar->Func.IoGetCurrentProcess())
    {
        return STATUS_ACCESS_DENIED;
    }

    MK_SHM_FILE_CTX *fctx = AllocFileCtx(pFileObj, matched, 0U);
    if (!fctx)
        return STATUS_INSUFFICIENT_RESOURCES;
    pFileObj->FsContext = fctx;
    return STATUS_SUCCESS;
}

NTSTATUS SingleShm::HandleUnregisterIoctl(_In_ PFILE_OBJECT pFileObj)
{
    CleanupByFileObject(pFileObj);
    return STATUS_SUCCESS;
}

NTSTATUS SingleShm::HandleCommitIoctl(_In_ PFILE_OBJECT pFileObj, _In_ ULONG LaneIndex)
{
    MK_SHM_CHANNEL *ch = AcquireChannelForFile(pFileObj);
    if (!ch)
        return STATUS_DEVICE_NOT_CONNECTED;
    ExecuteLaneRequest(ch, LaneIndex);
    ReleaseChannelRef(ch);
    return STATUS_SUCCESS;
}

VOID SingleShm::CleanupByFileObject(_In_ PFILE_OBJECT pFileObj)
{
    if (!pFileObj)
        return;

    MK_SHM_FILE_CTX *fctx = NULL;
    MK_SHM_CHANNEL *ownerChToDestroy = NULL;

    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&s_ShmLock, &oldIrql);
    fctx = (MK_SHM_FILE_CTX *)pFileObj->FsContext;
    if (fctx && fctx->Magic == MK_SHM_FILE_CTX_MAGIC && fctx->FileObj == pFileObj)
    {
        MK_SHM_CHANNEL *ch = fctx->Channel;
        if (fctx->IsOwner && ch && ch->OwnerFileObj == pFileObj)
        {
            if (_InterlockedCompareExchange(&ch->ActiveState, SHM_CH_CLOSING, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
                ownerChToDestroy = ch;
        }
        pFileObj->FsContext = NULL;
        fctx->Magic = 0;
        fctx->Channel = NULL;
        fctx->FileObj = NULL;
        fctx->Used = 0;
    }
    KeReleaseSpinLock(&s_ShmLock, oldIrql);

    if (ownerChToDestroy)
    {
        DestroyChannelResources(ownerChToDestroy);
    }
}

BOOLEAN NTAPI SingleShm::FastIoDeviceControl(_In_ PFILE_OBJECT FileObject, _In_ BOOLEAN Wait,
                                             _In_opt_ PVOID InputBuffer, _In_ ULONG InputBufferLength,
                                             _Out_opt_ PVOID OutputBuffer, _In_ ULONG OutputBufferLength,
                                             _In_ ULONG IoControlCode, _Out_ PIO_STATUS_BLOCK IoStatus,
                                             _In_ PDEVICE_OBJECT DeviceObject)
{
    UNREFERENCED_PARAMETER(Wait);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(DeviceObject);

    if (!IoStatus)
        return FALSE;

    // 极速无缓冲多核直通门铃: IOCTL_MK_SHM_COMMIT_LANE0..3 (0x920..0x923, METHOD_NEITHER)
    if (IoControlCode == IOCTL_MK_SHM_COMMIT_LANE0 || IoControlCode == IOCTL_MK_SHM_COMMIT_LANE1 ||
        IoControlCode == IOCTL_MK_SHM_COMMIT_LANE2 || IoControlCode == IOCTL_MK_SHM_COMMIT_LANE3)
    {
        if (!SingleAuth::FastCheckAuthorized(FileObject))
        {
            IoStatus->Status = STATUS_ACCESS_DENIED;
            IoStatus->Information = 0;
            return TRUE;
        }
        ULONG laneIdx = (IoControlCode - IOCTL_MK_SHM_COMMIT_LANE0) >> 2;
        MK_SHM_CHANNEL *ch = AcquireChannelForFile(FileObject);
        if (!ch)
        {
            IoStatus->Status = STATUS_DEVICE_NOT_CONNECTED;
            IoStatus->Information = 0;
            return TRUE;
        }
        ExecuteLaneRequest(ch, laneIdx);
        ReleaseChannelRef(ch);
        IoStatus->Status = STATUS_SUCCESS;
        IoStatus->Information = 0;
        return TRUE;
    }

    return FALSE;
}
