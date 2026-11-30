#pragma once

#include "../Core/ShmAbi.h"
#include "loader_common.h"
#include <atomic>
#include <cstdint>
#include <cstring>
#include <intrin.h>

#ifndef MK_CTL_SECTION_NAME
#define MK_CTL_SECTION_NAME L"Global\\MsNetEpCtl_7F2A"
#define MK_CTL_REQ_EVT_NAME L"Global\\MsNetEpReq_7F2A"
#define MK_CTL_ACK_EVT_NAME L"Global\\MsNetEpAck_7F2A"
#define MK_CTL_MUTEX_NAME   L"Global\\MsNetEpMux_7F2A"
#endif

// Loader 端无 IOCTL 共享内存通道 POD 上下文 (纯命名信箱 + 每通道独立内核 Thread + 同步事件)
struct MK_LOADER_SHM_CTX
{
    HANDLE CtrlSection;
    MK_SHM_CTRL_MAILBOX *CtrlView;
    HANDLE CtrlReqEvent;
    HANDLE CtrlAckEvent;
    HANDLE CtrlMutex;
    HANDLE WakeEvents[MK_SHM_LANE_COUNT];
    HANDLE DoneEvents[MK_SHM_LANE_COUNT];
    bool Active;
    bool DriverStopped;
    uint8_t *Base;
    uint32_t TotalBytes;
    uint32_t LaneCount;
    uint64_t Cookie;
    uint64_t BootId;
    uint64_t SessionCryptKey;
    uint64_t LastDriverChallenge;
    ULONGLONG LastHeartbeatMs;
    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
    uint64_t LaneSeq[MK_SHM_LANE_COUNT];
};

// 纯静态类：MapleDrv 零设备对象/零 IOCTL 4-Lane 共享内存客户端
class ShmClient
{
  public:
    static inline uint32_t AlignUp8(uint32_t v) { return (v + 7U) & ~7U; }

    // 探测内核 Control Mailbox 是否就绪
    static bool IsDriverReady(uint64_t *outBootId = nullptr)
    {
        HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, MK_CTL_SECTION_NAME);
        if (!hMap)
            return false;
        auto *mb = static_cast<const MK_SHM_CTRL_MAILBOX *>(
            MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, MK_SHM_PAGE_SIZE));
        bool ready = false;
        if (mb)
        {
            MemoryBarrier();
            if (mb->Magic == MK_SHM_CTRL_MAGIC && mb->Version == MK_SHM_CTRL_VERSION &&
                mb->DriverState == MK_DRV_STATE_READY)
            {
                ready = true;
                if (outBootId)
                    *outBootId = mb->DriverBootId;
            }
            UnmapViewOfFile(mb);
        }
        CloseHandle(hMap);
        return ready;
    }

    // 检查活跃通道中的驱动运行状态；若驱动已卸载则返回 false 并置位 DriverStopped
    static bool IsChannelAlive(MK_LOADER_SHM_CTX *ctx)
    {
        if (!ctx || !ctx->Active || !ctx->Base)
            return false;
        const auto *hdr = reinterpret_cast<const MK_SHM_GLOBAL_HEADER *>(ctx->Base);
        const uint32_t st = *reinterpret_cast<const volatile uint32_t *>(&hdr->DriverState);
        if (st != MK_DRV_STATE_READY)
        {
            ctx->DriverStopped = true;
            return false;
        }
        if (ctx->CtrlView)
        {
            const uint32_t mst = *reinterpret_cast<const volatile uint32_t *>(&ctx->CtrlView->DriverState);
            if (mst != MK_DRV_STATE_READY || ctx->CtrlView->DriverBootId != ctx->BootId)
            {
                ctx->DriverStopped = true;
                return false;
            }
        }
        return true;
    }

    static bool Open(MK_LOADER_SHM_CTX *ctx, const DRV_BOOT_CONFIG_EX *pBootConfigEx = nullptr, uint32_t regFlags = 0)
    {
        if (!ctx)
            return false;
        ZeroCtx(ctx);

        ctx->CtrlSection = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, MK_CTL_SECTION_NAME);
        if (!ctx->CtrlSection)
        {
            LOG_ERR("[SHM] OpenFileMappingW(%ls) failed (GLE=%lu)", MK_CTL_SECTION_NAME, GetLastError());
            return false;
        }

        ctx->CtrlView = static_cast<MK_SHM_CTRL_MAILBOX *>(
            MapViewOfFile(ctx->CtrlSection, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, MK_SHM_PAGE_SIZE));
        if (!ctx->CtrlView)
        {
            LOG_ERR("[SHM] MapViewOfFile failed (GLE=%lu)", GetLastError());
            Close(ctx);
            return false;
        }

        if (ctx->CtrlView->Magic != MK_SHM_CTRL_MAGIC || ctx->CtrlView->Version != MK_SHM_CTRL_VERSION ||
            ctx->CtrlView->DriverState != MK_DRV_STATE_READY)
        {
            LOG_ERR("[SHM] CtrlView state invalid (Magic=0x%X, Ver=%u, State=%u)",
                    ctx->CtrlView->Magic, ctx->CtrlView->Version, ctx->CtrlView->DriverState);
            Close(ctx);
            return false;
        }
        ctx->BootId = ctx->CtrlView->DriverBootId;

        ctx->CtrlReqEvent = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, MK_CTL_REQ_EVT_NAME);
        ctx->CtrlAckEvent = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, MK_CTL_ACK_EVT_NAME);
        if (!ctx->CtrlReqEvent || !ctx->CtrlAckEvent)
        {
            LOG_ERR("[SHM] OpenEventW failed (Req=%p, Ack=%p, GLE=%lu)",
                    ctx->CtrlReqEvent, ctx->CtrlAckEvent, GetLastError());
            Close(ctx);
            return false;
        }

        ctx->CtrlMutex = CreateMutexW(nullptr, FALSE, MK_CTL_MUTEX_NAME);

        const uint32_t totalBytes =
            MK_SHM_PAGE_SIZE +
            (MK_SHM_PAGE_SIZE + MK_SHM_LANE0_DATA_BYTES) +
            (MK_SHM_PAGE_SIZE + MK_SHM_LANE1_DATA_BYTES) +
            (MK_SHM_PAGE_SIZE + MK_SHM_LANE2_DATA_BYTES) +
            (MK_SHM_PAGE_SIZE + MK_SHM_LANE3_DATA_BYTES);

        void *mem = VirtualAlloc(nullptr, totalBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem)
        {
            Close(ctx);
            return false;
        }
        memset(mem, 0, totalBytes);
        ctx->Base = static_cast<uint8_t *>(mem);
        ctx->TotalBytes = totalBytes;

        for (uint32_t l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            ctx->WakeEvents[l] = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            ctx->DoneEvents[l] = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            if (!ctx->WakeEvents[l] || !ctx->DoneEvents[l])
            {
                Close(ctx);
                return false;
            }
        }

        const uint32_t pid = GetCurrentProcessId();
        uint8_t effToken[16]{};
        if (pBootConfigEx)
        {
            memcpy(effToken, pBootConfigEx->Base.SessionToken, 16);
        }
        else
        {
            const uint64_t k1 = 0x8899AABBCCDDEEFFULL;
            const uint64_t k2 = ~k1;
            memcpy(&effToken[0], &k1, 8);
            memcpy(&effToken[8], &k2, 8);
        }
        uint64_t sessKey = SipHash24(g_SipHashKey, effToken, sizeof(effToken));
        if (sessKey == 0)
            sessKey = 0x517CC1B727220A95ULL;
        ctx->SessionCryptKey = sessKey;
        ctx->LastDriverChallenge = 0;
        ctx->LastHeartbeatMs = 0;

        const uint32_t devToken = CalcCurrentDynamicToken(pid, pBootConfigEx);

        if (ctx->CtrlMutex)
            WaitForSingleObject(ctx->CtrlMutex, 5000);

        MK_SHM_CTRL_MAILBOX *mb = ctx->CtrlView;
        ResetEvent(ctx->CtrlAckEvent);

        const uint64_t nextSeq = (*reinterpret_cast<const volatile uint64_t *>(&mb->CmdSeq)) + 1ULL;
        mb->Cmd = MK_CTRL_CMD_CONNECT;
        mb->ClientPid = pid;
        mb->DevToken = devToken;
        mb->RegFlags = regFlags;
        mb->ChannelCookie = 0;
        mb->ShmAddress = reinterpret_cast<uint64_t>(mem);
        mb->ShmTotalBytes = totalBytes;
        mb->LaneCount = MK_SHM_LANE_COUNT;
        for (uint32_t l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            mb->WakeEventHandles[l] = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ctx->WakeEvents[l]));
            mb->DoneEventHandles[l] = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ctx->DoneEvents[l]));
        }
        std::atomic_thread_fence(std::memory_order_release);
        *reinterpret_cast<volatile uint64_t *>(&mb->CmdSeq) = nextSeq;
        MemoryBarrier();
        SetEvent(ctx->CtrlReqEvent);

        const bool ackOk = WaitMailboxAck(mb, ctx->CtrlAckEvent, nextSeq, 5000);
        SecureZeroMemory(const_cast<DRV_USER_PAYLOAD_ANCHOR *>(&g_UserAnchor), sizeof(g_UserAnchor));
        const int32_t st = ackOk ? mb->Status : -1;
        const uint64_t outCookie = ackOk ? mb->OutCookie : 0;
        const uint32_t outLanes = ackOk ? mb->OutLaneCount : 0;

        if (ctx->CtrlMutex)
            ReleaseMutex(ctx->CtrlMutex);

        const auto *hdr = reinterpret_cast<const MK_SHM_GLOBAL_HEADER *>(mem);
        if (!ackOk || st != 0 || outCookie == 0 || outLanes == 0 || outLanes > MK_SHM_LANE_COUNT ||
            hdr->Magic != MK_SHM_MAGIC || hdr->Version != MK_SHM_VERSION ||
            hdr->LaneCount == 0 || hdr->LaneCount > MK_SHM_LANE_COUNT)
        {
            LOG_ERR("[SHM] CONNECT ack failed (ackOk=%d, status=0x%08X, cookie=0x%llX, outLanes=%u, hdrMagic=0x%X, hdrLanes=%u)",
                    ackOk ? 1 : 0, (uint32_t)st, outCookie, outLanes, hdr->Magic, hdr->LaneCount);
            Close(ctx);
            return false;
        }

        ctx->Cookie = outCookie;
        ctx->LaneCount = hdr->LaneCount;
        for (uint32_t l = 0; l < ctx->LaneCount; l++)
        {
            ctx->Lanes[l] = hdr->Lanes[l];
            ctx->LaneSeq[l] = 0;
        }
        ctx->Active = true;
        if (!AuthHeartbeat(ctx))
        {
            LOG_ERR("[SHM] Initial AuthHeartbeat failed (ENABLE_AUTH check rejected session).");
            Close(ctx);
            return false;
        }
        return true;
    }

    static bool PingAndActivateBootConfig(const DRV_BOOT_CONFIG_EX *pBootConfigEx = nullptr)
    {
        MK_LOADER_SHM_CTX ctx{};
        if (!Open(&ctx, pBootConfigEx, 0))
            return false;
        Close(&ctx);
        return true;
    }

    static void Close(MK_LOADER_SHM_CTX *ctx)
    {
        if (!ctx)
            return;
        ctx->Active = false;

        if (ctx->CtrlView && ctx->Cookie != 0 &&
            ctx->CtrlView->DriverState == MK_DRV_STATE_READY &&
            ctx->CtrlView->DriverBootId == ctx->BootId &&
            ctx->CtrlReqEvent && ctx->CtrlAckEvent)
        {
            if (ctx->CtrlMutex)
                WaitForSingleObject(ctx->CtrlMutex, 2000);

            MK_SHM_CTRL_MAILBOX *mb = ctx->CtrlView;
            ResetEvent(ctx->CtrlAckEvent);
            const uint64_t nextSeq = (*reinterpret_cast<const volatile uint64_t *>(&mb->CmdSeq)) + 1ULL;
            mb->Cmd = MK_CTRL_CMD_DISCONNECT;
            mb->ClientPid = GetCurrentProcessId();
            mb->ChannelCookie = ctx->Cookie;
            std::atomic_thread_fence(std::memory_order_release);
            *reinterpret_cast<volatile uint64_t *>(&mb->CmdSeq) = nextSeq;
            MemoryBarrier();
            SetEvent(ctx->CtrlReqEvent);
            WaitMailboxAck(mb, ctx->CtrlAckEvent, nextSeq, 2000);

            if (ctx->CtrlMutex)
                ReleaseMutex(ctx->CtrlMutex);
        }

        for (uint32_t l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (ctx->WakeEvents[l])
            {
                CloseHandle(ctx->WakeEvents[l]);
                ctx->WakeEvents[l] = nullptr;
            }
            if (ctx->DoneEvents[l])
            {
                CloseHandle(ctx->DoneEvents[l]);
                ctx->DoneEvents[l] = nullptr;
            }
            ctx->LaneSeq[l] = 0;
        }

        if (ctx->CtrlMutex)
        {
            CloseHandle(ctx->CtrlMutex);
            ctx->CtrlMutex = nullptr;
        }
        if (ctx->CtrlReqEvent)
        {
            CloseHandle(ctx->CtrlReqEvent);
            ctx->CtrlReqEvent = nullptr;
        }
        if (ctx->CtrlAckEvent)
        {
            CloseHandle(ctx->CtrlAckEvent);
            ctx->CtrlAckEvent = nullptr;
        }
        if (ctx->CtrlView)
        {
            UnmapViewOfFile(ctx->CtrlView);
            ctx->CtrlView = nullptr;
        }
        if (ctx->CtrlSection)
        {
            CloseHandle(ctx->CtrlSection);
            ctx->CtrlSection = nullptr;
        }

        ctx->Cookie = 0;
        ctx->BootId = 0;
        ctx->SessionCryptKey = 0;
        ctx->LastDriverChallenge = 0;
        ctx->LastHeartbeatMs = 0;
        ctx->LaneCount = 0;

        if (ctx->Base)
        {
            VirtualFree(ctx->Base, 0, MEM_RELEASE);
            ctx->Base = nullptr;
        }
        ctx->TotalBytes = 0;
    }

    static bool Commit(MK_LOADER_SHM_CTX *ctx, uint32_t laneIdx, const MK_SHM_LANE_REQ *req, MK_SHM_LANE_RSP *outRsp,
                       uint64_t *outCallUs = nullptr, uint32_t timeoutMs = 5000)
    {
        if (!IsChannelAlive(ctx) || laneIdx >= ctx->LaneCount || !req || !ctx->WakeEvents[laneIdx])
            return false;

        if (req->Op != MK_SHM_OP_AUTH_HEARTBEAT && req->Op != MK_SHM_OP_NOP &&
            req->Op != MK_SHM_OP_CLOSE_INPUT_DEVICE && ctx->LastHeartbeatMs != 0 &&
            (GetTickCount64() - ctx->LastHeartbeatMs) >= 25000ULL)
        {
            if (!AuthHeartbeat(ctx))
                return false;
        }

        auto *hdr = reinterpret_cast<const MK_SHM_GLOBAL_HEADER *>(ctx->Base);
        auto *ctrl = reinterpret_cast<MK_SHM_LANE_CTRL *>(ctx->Base + ctx->Lanes[laneIdx].LaneOffset);
        const uint64_t seq = ++ctx->LaneSeq[laneIdx];

        if (ctx->DoneEvents[laneIdx])
            ResetEvent(ctx->DoneEvents[laneIdx]);

        ctrl->Req.Op = req->Op;
        ctrl->Req.Flags = req->Flags;
        ctrl->Req.Cr3 = req->Cr3;
        ctrl->Req.Pid = req->Pid;
        ctrl->Req.Va = req->Va;
        ctrl->Req.Size = req->Size;
        ctrl->Req.AuxParam = req->AuxParam;
        memcpy(ctrl->Req.Inline, req->Inline, sizeof(ctrl->Req.Inline));
        std::atomic_thread_fence(std::memory_order_release);
        *reinterpret_cast<volatile uint64_t *>(&ctrl->Req.ReqSeq) = seq;
        MemoryBarrier();

        const uint32_t ws = *reinterpret_cast<const volatile uint32_t *>(&ctrl->WorkerState);
        if (ws != MK_SHM_WORKER_RUNNING)
            SetEvent(ctx->WakeEvents[laneIdx]);

        LARGE_INTEGER freq{}, t0{}, t1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);

        bool completed = false;
        const bool expectSlow = (req->Flags & MK_SHM_FLAG_NEED_DONE_EVT) != 0;
        if (!expectSlow)
        {
            for (int spin = 0; spin < 1200; spin++)
            {
                if (*reinterpret_cast<const volatile uint64_t *>(&ctrl->Rsp.AckSeq) == seq)
                {
                    completed = true;
                    break;
                }
                if (*reinterpret_cast<const volatile uint32_t *>(&hdr->DriverState) != MK_DRV_STATE_READY)
                {
                    ctx->DriverStopped = true;
                    break;
                }
                _mm_pause();
            }
        }

        if (!completed && !ctx->DriverStopped && ctx->DoneEvents[laneIdx])
        {
            InterlockedExchange(reinterpret_cast<volatile LONG *>(&ctrl->WaiterState), 1);
            MemoryBarrier();
            const DWORD deadline = GetTickCount() + timeoutMs;
            while (*reinterpret_cast<const volatile uint64_t *>(&ctrl->Rsp.AckSeq) != seq)
            {
                if (*reinterpret_cast<const volatile uint32_t *>(&hdr->DriverState) != MK_DRV_STATE_READY)
                {
                    ctx->DriverStopped = true;
                    break;
                }
                if (*reinterpret_cast<const volatile uint32_t *>(&ctrl->WorkerState) == MK_SHM_WORKER_SLEEPING)
                    SetEvent(ctx->WakeEvents[laneIdx]);

                const bool isApcOp = (req->Op == MK_SHM_OP_SET_WINDOW_TOPMOST);
                if (isApcOp)
                    WaitForSingleObjectEx(ctx->DoneEvents[laneIdx], 5, TRUE);
                else
                    WaitForSingleObject(ctx->DoneEvents[laneIdx], 20);
                if (static_cast<int32_t>(GetTickCount() - deadline) >= 0)
                    break;
            }
            InterlockedExchange(reinterpret_cast<volatile LONG *>(&ctrl->WaiterState), 0);
            completed = (*reinterpret_cast<const volatile uint64_t *>(&ctrl->Rsp.AckSeq) == seq);
        }

        QueryPerformanceCounter(&t1);
        if (outCallUs)
        {
            *outCallUs = (freq.QuadPart > 0)
                             ? static_cast<uint64_t>(((t1.QuadPart - t0.QuadPart) * 1000000ULL) / freq.QuadPart)
                             : 0ULL;
        }

        std::atomic_thread_fence(std::memory_order_acquire);
        if (!completed || ctrl->Rsp.AckSeq != seq)
            return false;

        if (outRsp)
            *outRsp = ctrl->Rsp;
        return ctrl->Rsp.Status == 0;
    }

    static bool AuthHeartbeat(MK_LOADER_SHM_CTX *ctx)
    {
        if (!ctx || !ctx->Active)
            return false;
        const uint32_t pid = GetCurrentProcessId();
        const bool isInitial = (ctx->LastDriverChallenge == 0);
        const uint64_t clientCh =
            __rdtsc() ^ (static_cast<uint64_t>(GetTickCount64()) << 13) ^ (static_cast<uint64_t>(pid) << 33) ^ 0xA55AA55A5AA55AA5ULL;
        const uint64_t clientRsp =
            isInitial ? 0ULL : ComputeRoleResponse(ctx->SessionCryptKey, ctx->LastDriverChallenge, pid, 0x21443243U);

        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_AUTH_HEARTBEAT;
        req.Flags = MK_SHM_FLAG_NEED_DONE_EVT;
        req.Pid = pid;
        MK_SHM_AUTH_HEARTBEAT_REQ hb{};
        hb.ClientChallenge = clientCh ? clientCh : 1ULL;
        hb.ClientResponse = clientRsp;
        memcpy(req.Inline, &hb, sizeof(hb));

        MK_SHM_LANE_RSP rsp{};
        if (!Commit(ctx, 2u, &req, &rsp) || rsp.Val0 == 0)
            return false;
        const uint64_t expectedDrvRsp =
            ComputeRoleResponse(ctx->SessionCryptKey, hb.ClientChallenge, pid, 0x21433244U);
        if (rsp.Val1 != expectedDrvRsp)
            return false;
        ctx->LastDriverChallenge = rsp.Val0;
        ctx->LastHeartbeatMs = GetTickCount64();
        return true;
    }

    static bool QueryCr3(MK_LOADER_SHM_CTX *ctx, uint64_t pid, uint64_t *outCr3, uint64_t *outBase)
    {
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_QUERY_CR3;
        req.Pid = pid;
        MK_SHM_LANE_RSP rsp{};
        if (!Commit(ctx, 2u, &req, &rsp) || rsp.Val0 == 0)
            return false;
        if (outCr3)
            *outCr3 = rsp.Val0;
        if (outBase)
            *outBase = rsp.Val1;
        return true;
    }

    static bool ReadVirt(MK_LOADER_SHM_CTX *ctx, uint64_t cr3, uint64_t pid, uint64_t va, void *outBuf, uint32_t size,
                         uint32_t flags = 0, uint64_t *outCallUs = nullptr)
    {
        if (!ctx || !ctx->Active || !outBuf || size == 0 || size > ctx->Lanes[0].DataBytes)
            return false;
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_READ_VIRT;
        req.Flags = flags;
        req.Cr3 = cr3;
        req.Pid = pid;
        req.Va = va;
        req.Size = size;
        MK_SHM_LANE_RSP rsp{};
        if (!Commit(ctx, 0u, &req, &rsp, outCallUs) || rsp.OutBytes != size)
            return false;
        const uint8_t *dataPtr = ctx->Base + ctx->Lanes[0].LaneOffset + ctx->Lanes[0].DataOffset;
        memcpy(outBuf, dataPtr, size);
        return true;
    }

    static bool WriteVirt(MK_LOADER_SHM_CTX *ctx, uint64_t cr3, uint64_t pid, uint64_t va, const void *data, uint32_t size)
    {
        if (!ctx || !ctx->Active || !data || size == 0 || size > ctx->Lanes[2].DataBytes)
            return false;
        uint8_t *dataPtr = ctx->Base + ctx->Lanes[2].LaneOffset + ctx->Lanes[2].DataOffset;
        memcpy(dataPtr, data, size);
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_WRITE_VIRT;
        req.Cr3 = cr3;
        req.Pid = pid;
        req.Va = va;
        req.Size = size;
        return Commit(ctx, 2u, &req, nullptr);
    }

    static bool ReadBatch(MK_LOADER_SHM_CTX *ctx, uint64_t cr3, uint64_t pid, const MK_SHM_BATCH_ITEM *items,
                          uint32_t count, uint32_t *outOkFlags, uint8_t *outData, uint32_t dataCap)
    {
        if (!ctx || !ctx->Active || !items || count == 0 || count > MK_SHM_MAX_BATCH_ITEMS || !outOkFlags || !outData)
            return false;

        const uint32_t itemsBytes = AlignUp8(count * static_cast<uint32_t>(sizeof(MK_SHM_BATCH_ITEM)));
        const uint32_t okBytes = count * static_cast<uint32_t>(sizeof(uint32_t));
        uint32_t totalData = 0;
        for (uint32_t i = 0; i < count; i++)
            totalData += items[i].Size;
        if (totalData > dataCap || (itemsBytes + okBytes + totalData) > ctx->Lanes[0].DataBytes)
            return false;

        uint8_t *laneData = ctx->Base + ctx->Lanes[0].LaneOffset + ctx->Lanes[0].DataOffset;
        memcpy(laneData, items, count * sizeof(MK_SHM_BATCH_ITEM));

        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_READ_BATCH;
        req.Cr3 = cr3;
        req.Pid = pid;
        req.Size = count;
        MK_SHM_LANE_RSP rsp{};
        if (!Commit(ctx, 0u, &req, &rsp) || rsp.OutBytes != (itemsBytes + okBytes + totalData))
            return false;

        memcpy(outOkFlags, laneData + itemsBytes, okBytes);
        memcpy(outData, laneData + itemsBytes + okBytes, totalData);
        return true;
    }

    static bool ReadChainBatch(MK_LOADER_SHM_CTX *ctx, uint64_t cr3, uint64_t pid, const MK_SHM_CHAIN_ITEM *items,
                               uint32_t count, uint32_t *outOkFlags, uint8_t *outData, uint32_t dataCap)
    {
        if (!ctx || !ctx->Active || !items || count == 0 || count > MK_SHM_MAX_CHAIN_ITEMS || !outOkFlags || !outData)
            return false;

        const uint32_t itemsBytes = AlignUp8(count * static_cast<uint32_t>(sizeof(MK_SHM_CHAIN_ITEM)));
        const uint32_t okBytes = count * static_cast<uint32_t>(sizeof(uint32_t));
        uint32_t totalData = 0;
        for (uint32_t i = 0; i < count; i++)
            totalData += items[i].ReadSize;
        if (totalData > dataCap || (itemsBytes + okBytes + totalData) > ctx->Lanes[0].DataBytes)
            return false;

        uint8_t *laneData = ctx->Base + ctx->Lanes[0].LaneOffset + ctx->Lanes[0].DataOffset;
        memcpy(laneData, items, count * sizeof(MK_SHM_CHAIN_ITEM));

        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_READ_CHAIN_BATCH;
        req.Cr3 = cr3;
        req.Pid = pid;
        req.Size = count;
        MK_SHM_LANE_RSP rsp{};
        if (!Commit(ctx, 0u, &req, &rsp) || rsp.OutBytes != (itemsBytes + okBytes + totalData))
            return false;

        memcpy(outOkFlags, laneData + itemsBytes, okBytes);
        memcpy(outData, laneData + itemsBytes + okBytes, totalData);
        return true;
    }

    static bool SendKey(MK_LOADER_SHM_CTX *ctx, const void *keyReq16, uint32_t holdMs = 0, uint16_t flags = 0)
    {
        if (!keyReq16)
            return false;
        const bool needWait = (holdMs > 0) || ((flags & 0x8000u) != 0);
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_SEND_KEY_NOWAIT;
        req.Flags = needWait ? MK_SHM_FLAG_NEED_DONE_EVT : 0U;
        memcpy(req.Inline, keyReq16, 16);
        const uint32_t timeoutMs = needWait ? (holdMs + 5000U) : 5000U;
        return Commit(ctx, 2u, &req, nullptr, nullptr, timeoutMs);
    }

    static bool SendMouse(MK_LOADER_SHM_CTX *ctx, const void *mouseReq24, bool waitDone = false)
    {
        if (!mouseReq24)
            return false;
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_SEND_MOUSE_NOWAIT;
        req.Flags = waitDone ? MK_SHM_FLAG_NEED_DONE_EVT : 0U;
        memcpy(req.Inline, mouseReq24, 24);
        return Commit(ctx, 2u, &req, nullptr);
    }

    static bool CloseInputDevice(MK_LOADER_SHM_CTX *ctx)
    {
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_CLOSE_INPUT_DEVICE;
        return Commit(ctx, 2u, &req, nullptr);
    }

    static bool SetWindowTopmost(MK_LOADER_SHM_CTX *ctx, HWND targetHwnd, uint32_t flags,
                                 int32_t *outNtStatus = nullptr)
    {
        if (outNtStatus)
            *outNtStatus = static_cast<int32_t>(0xC00000A3u);
        if (!ctx || !ctx->Active || !targetHwnd || !IsWindow(targetHwnd))
            return false;

        IsGUIThread(TRUE);
        static uint32_t s_scSetWindowPos = 0;
        static uint32_t s_scCallHwndLock = 0;
        static uint32_t s_hwndLockRoutine = 0;
        if (s_scSetWindowPos == 0)
        {
            auto extractSyscall = [](const uint8_t *fn) -> uint32_t {
                if (!fn)
                    return 0;
                for (int i = 0; i <= 8; i++)
                {
                    if (fn[i] == 0x4C && fn[i + 1] == 0x8B && fn[i + 2] == 0xD1 && fn[i + 3] == 0xB8)
                        return *reinterpret_cast<const uint32_t *>(fn + i + 4);
                }
                return 0;
            };
            if (HMODULE hWin32u = LoadLibraryW(L"win32u.dll"))
            {
                s_scSetWindowPos = extractSyscall(reinterpret_cast<const uint8_t *>(GetProcAddress(hWin32u, "NtUserSetWindowPos")));
                s_scCallHwndLock = extractSyscall(reinterpret_cast<const uint8_t *>(GetProcAddress(hWin32u, "NtUserCallHwndLock")));
            }
            if (HMODULE hUser32 = LoadLibraryW(L"user32.dll"))
            {
                const uint8_t *fn = reinterpret_cast<const uint8_t *>(GetProcAddress(hUser32, "SetForegroundWindow"));
                if (fn)
                {
                    for (int i = 0; i <= 42; i++)
                    {
                        if (fn[i] == 0xBA)
                        {
                            uint32_t val = *reinterpret_cast<const uint32_t *>(fn + i + 1);
                            if (val > 0 && val < 0x400)
                            {
                                s_hwndLockRoutine = val;
                                break;
                            }
                        }
                    }
                }
            }
        }

        MK_SET_WINDOW_TOPMOST_REQ treq{};
        treq.hWnd = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(targetHwnd));
        treq.Flags = flags;
        treq.CallerTid = GetCurrentThreadId();
        treq.SyscallSetWindowPos = s_scSetWindowPos;
        treq.SyscallCallHwndLock = ((flags & MK_WND_FLAG_FOREGROUND) && s_hwndLockRoutine != 0) ? s_scCallHwndLock : 0u;
        treq.HwndLockRoutine = s_hwndLockRoutine;

        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_SET_WINDOW_TOPMOST;
        req.Flags = MK_SHM_FLAG_NEED_DONE_EVT;
        memcpy(req.Inline, &treq, sizeof(treq));

        MK_SHM_LANE_RSP rsp{};
        const bool ok = Commit(ctx, 2u, &req, &rsp, nullptr, 5000u);
        if (outNtStatus)
            *outNtStatus = rsp.Status;
        return ok;
    }

    static void QueryStats(const MK_LOADER_SHM_CTX *ctx, uint64_t *opsDone, uint64_t *itemsDone,
                           uint64_t *l1Hits, uint64_t *l2Hits, uint64_t *walks)
    {
        if (!ctx || !ctx->Base)
            return;
        const auto *hdr = reinterpret_cast<const MK_SHM_GLOBAL_HEADER *>(ctx->Base);
        if (opsDone)
            *opsDone = hdr->TotalOpsDone;
        if (itemsDone)
            *itemsDone = hdr->TotalItemsDone;
        if (l1Hits)
            *l1Hits = hdr->CacheL1Hits;
        if (l2Hits)
            *l2Hits = hdr->CacheL2Hits;
        if (walks)
            *walks = hdr->CacheWalks;
    }

  private:
    static inline uint64_t ComputeRoleResponse(uint64_t sessionCryptKey, uint64_t challenge, uint32_t pid, uint32_t tag32)
    {
        uint8_t key16[16]{};
        const uint64_t k0 = sessionCryptKey;
        const uint64_t k1 = sessionCryptKey ^ 0x9E3779B97F4A7C15ULL;
        for (int i = 0; i < 8; i++)
        {
            key16[i] = static_cast<uint8_t>((k0 >> (i * 8)) & 0xFFU) ^ g_SipHashKey[i];
            key16[8 + i] = static_cast<uint8_t>((k1 >> (i * 8)) & 0xFFU) ^ g_SipHashKey[8 + i];
        }
        uint8_t msg[16]{};
        memcpy(msg, &challenge, 8);
        memcpy(msg + 8, &tag32, 4);
        memcpy(msg + 12, &pid, 4);
        uint64_t res = SipHash24(key16, msg, sizeof(msg));
        SecureZeroMemory(key16, sizeof(key16));
        return res;
    }

    static bool WaitMailboxAck(const MK_SHM_CTRL_MAILBOX *mb, HANDLE hAckEvt, uint64_t seq, uint32_t timeoutMs)
    {
        const DWORD deadline = GetTickCount() + timeoutMs;
        while (*reinterpret_cast<const volatile uint64_t *>(&mb->AckSeq) != seq)
        {
            if (*reinterpret_cast<const volatile uint32_t *>(&mb->DriverState) != MK_DRV_STATE_READY)
                return false;
            WaitForSingleObject(hAckEvt, 25);
            if (*reinterpret_cast<const volatile uint64_t *>(&mb->AckSeq) == seq)
                break;
            if (static_cast<int32_t>(GetTickCount() - deadline) >= 0)
                return false;
        }
        return true;
    }

    static void ZeroCtx(MK_LOADER_SHM_CTX *ctx)
    {
        memset(ctx, 0, sizeof(*ctx));
    }
};
