#pragma once

#include "../SingleMode/SingleShmAbi.h"
#include <atomic>
#include <cstdint>
#include <cstring>

#ifndef MK_LOADER_DEVICE_PATH
#define MK_LOADER_DEVICE_PATH L"\\\\?\\GLOBALROOT\\Device\\MsNetEndpoint"
#endif

// Loader 端共享内存通道 POD 上下文 (零堆动态容器成员，严格由 SingleShmClient 静态方法管理)
struct MK_LOADER_SHM_CTX
{
    HANDLE MainHandle;
    HANDLE LaneHandles[MK_SHM_LANE_COUNT];
    bool OwnsMainHandle;
    bool Active;
    uint8_t *Base;
    uint32_t TotalBytes;
    uint32_t LaneCount;
    uint64_t Cookie;
    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
    uint64_t LaneSeq[MK_SHM_LANE_COUNT];
};

// 纯静态类：SingleMode 4-Lane 共享内存 + FastIo 多核直通门铃客户端 (严格零降级、零旧 IOCTL 回退)
class SingleShmClient
{
  public:
    static inline uint32_t AlignUp8(uint32_t v) { return (v + 7U) & ~7U; }

    static HANDLE OpenRawDevice()
    {
        return CreateFileW(MK_LOADER_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    static bool Open(MK_LOADER_SHM_CTX *ctx, HANDLE existingMainHandle = INVALID_HANDLE_VALUE, uint32_t regFlags = 0)
    {
        if (!ctx)
            return false;
        ZeroCtx(ctx);

        if (existingMainHandle != INVALID_HANDLE_VALUE)
        {
            ctx->MainHandle = existingMainHandle;
            ctx->OwnsMainHandle = false;
        }
        else
        {
            ctx->MainHandle = OpenRawDevice();
            if (ctx->MainHandle == INVALID_HANDLE_VALUE)
                return false;
            ctx->OwnsMainHandle = true;
        }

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

        MK_SHM_REGISTER_REQ req{};
        req.UserAddress = reinterpret_cast<uint64_t>(mem);
        req.TotalBytes = totalBytes;
        req.Flags = regFlags;

        MK_SHM_REGISTER_RSP rsp{};
        DWORD br = 0;
        const BOOL regOk =
            DeviceIoControl(ctx->MainHandle, IOCTL_MK_SHM_REGISTER, &req, sizeof(req), &rsp, sizeof(rsp), &br, nullptr);
        const auto *hdr = reinterpret_cast<const MK_SHM_GLOBAL_HEADER *>(mem);
        if (!regOk || br < sizeof(rsp) || rsp.ChannelCookie == 0 ||
            hdr->Magic != MK_SHM_MAGIC || hdr->Version != MK_SHM_VERSION ||
            hdr->LaneCount == 0 || hdr->LaneCount > MK_SHM_LANE_COUNT)
        {
            if (regOk && rsp.ChannelCookie != 0)
            {
                DWORD br2 = 0;
                DeviceIoControl(ctx->MainHandle, IOCTL_MK_SHM_UNREGISTER, nullptr, 0, nullptr, 0, &br2, nullptr);
            }
            Close(ctx);
            return false;
        }

        ctx->Cookie = rsp.ChannelCookie;
        ctx->LaneCount = hdr->LaneCount;

        // 强制全数打开独立 Lane 句柄并执行 IOCTL_MK_SHM_BIND，拒绝任何退化降级
        for (uint32_t l = 0; l < ctx->LaneCount; l++)
        {
            ctx->Lanes[l] = hdr->Lanes[l];
            ctx->LaneSeq[l] = 0;
            HANDLE hL = OpenRawDevice();
            if (hL == INVALID_HANDLE_VALUE)
            {
                Close(ctx);
                return false;
            }
            MK_SHM_BIND_REQ breq{ctx->Cookie};
            DWORD bbr = 0;
            if (!DeviceIoControl(hL, IOCTL_MK_SHM_BIND, &breq, sizeof(breq), nullptr, 0, &bbr, nullptr))
            {
                CloseHandle(hL);
                Close(ctx);
                return false;
            }
            ctx->LaneHandles[l] = hL;
        }

        ctx->Active = true;
        return true;
    }

    static void Close(MK_LOADER_SHM_CTX *ctx)
    {
        if (!ctx)
            return;
        ctx->Active = false;

        for (uint32_t l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (ctx->LaneHandles[l] != INVALID_HANDLE_VALUE && ctx->LaneHandles[l] != nullptr)
                CloseHandle(ctx->LaneHandles[l]);
            ctx->LaneHandles[l] = INVALID_HANDLE_VALUE;
            ctx->LaneSeq[l] = 0;
        }

        if (ctx->MainHandle != INVALID_HANDLE_VALUE && ctx->MainHandle != nullptr)
        {
            if (ctx->Cookie != 0)
            {
                DWORD br = 0;
                DeviceIoControl(ctx->MainHandle, IOCTL_MK_SHM_UNREGISTER, nullptr, 0, nullptr, 0, &br, nullptr);
            }
            if (ctx->OwnsMainHandle)
                CloseHandle(ctx->MainHandle);
        }
        ctx->MainHandle = INVALID_HANDLE_VALUE;
        ctx->OwnsMainHandle = false;
        ctx->Cookie = 0;
        ctx->LaneCount = 0;

        if (ctx->Base)
        {
            VirtualFree(ctx->Base, 0, MEM_RELEASE);
            ctx->Base = nullptr;
        }
        ctx->TotalBytes = 0;
    }

    static bool Commit(MK_LOADER_SHM_CTX *ctx, uint32_t laneIdx, const MK_SHM_LANE_REQ *req, MK_SHM_LANE_RSP *outRsp,
                       uint64_t *outCallUs = nullptr)
    {
        if (!ctx || !ctx->Active || !ctx->Base || laneIdx >= ctx->LaneCount ||
            ctx->LaneHandles[laneIdx] == INVALID_HANDLE_VALUE || !req)
            return false;

        auto *ctrl = reinterpret_cast<MK_SHM_LANE_CTRL *>(ctx->Base + ctx->Lanes[laneIdx].LaneOffset);
        const uint64_t seq = ++ctx->LaneSeq[laneIdx];

        ctrl->Req.Op = req->Op;
        ctrl->Req.Flags = req->Flags;
        ctrl->Req.Cr3 = req->Cr3;
        ctrl->Req.Pid = req->Pid;
        ctrl->Req.Va = req->Va;
        ctrl->Req.Size = req->Size;
        ctrl->Req.AuxParam = req->AuxParam;
        memcpy(ctrl->Req.Inline, req->Inline, sizeof(ctrl->Req.Inline));
        std::atomic_thread_fence(std::memory_order_release);
        ctrl->Req.ReqSeq = seq;

        LARGE_INTEGER freq{}, t0{}, t1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);

        DWORD br = 0;
        const BOOL ok = DeviceIoControl(ctx->LaneHandles[laneIdx], IOCTL_MK_SHM_COMMIT_LANE(laneIdx), nullptr, 0,
                                        nullptr, 0, &br, nullptr);
        QueryPerformanceCounter(&t1);
        if (outCallUs)
        {
            *outCallUs = (freq.QuadPart > 0)
                             ? static_cast<uint64_t>(((t1.QuadPart - t0.QuadPart) * 1000000ULL) / freq.QuadPart)
                             : 0ULL;
        }

        std::atomic_thread_fence(std::memory_order_acquire);
        if (!ok || ctrl->Rsp.AckSeq != seq)
            return false;

        if (outRsp)
            *outRsp = ctrl->Rsp;
        return ctrl->Rsp.Status == 0;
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

    static bool SendKeyNoWait(MK_LOADER_SHM_CTX *ctx, const void *keyReq16)
    {
        if (!keyReq16)
            return false;
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_SEND_KEY_NOWAIT;
        memcpy(req.Inline, keyReq16, 16);
        return Commit(ctx, 2u, &req, nullptr);
    }

    static bool SendMouseNoWait(MK_LOADER_SHM_CTX *ctx, const void *mouseReq24)
    {
        if (!mouseReq24)
            return false;
        MK_SHM_LANE_REQ req{};
        req.Op = MK_SHM_OP_SEND_MOUSE_NOWAIT;
        memcpy(req.Inline, mouseReq24, 24);
        return Commit(ctx, 2u, &req, nullptr);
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
    static void ZeroCtx(MK_LOADER_SHM_CTX *ctx)
    {
        memset(ctx, 0, sizeof(*ctx));
        ctx->MainHandle = INVALID_HANDLE_VALUE;
        for (uint32_t i = 0; i < MK_SHM_LANE_COUNT; i++)
            ctx->LaneHandles[i] = INVALID_HANDLE_VALUE;
    }
};
