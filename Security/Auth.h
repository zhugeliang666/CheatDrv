#pragma once
#include "Common.h"
#include "ShmAbi.h"

// ============================================================
// Auth: MapleDrv 独立零耦合内核鉴权与共享内存挑战心跳类
// 严格遵循 ADR-0030 (纯静态类) 与 ADR-0034 (100% Zero-IAT)
// ============================================================
class Auth
{
  public:
    static constexpr ULONG64 kAuthInvariantMagic = 0x6D70323032364155ULL; // 'mp2026AU'
    static constexpr ULONG64 kHeartbeatTimeout100ns = 60ULL * 10000000ULL;

    static VOID Initialize(VOID);
    static VOID Reset(VOID);

    // 动态 Token 校验 (ENABLE_AUTH=0 时直接放行)
    static ULONG CalcToken(IN ULONGLONG counter, IN ULONG pid);
    static BOOLEAN ValidateDynamicToken(IN ULONG token, IN ULONG pid);

    // 共享内存会话授权激活与查询 (零 FileObject / 零 IOCTL)
    static BOOLEAN ActivatePrimarySession(IN ULONG pid, IN ULONG64 cookie, IN const DRV_BOOT_CONFIG_EX *cfgEx);
    static ULONG AuthorizedPid(VOID) { return (ULONG)s_AuthorizedPid; }
    static ULONG64 AuthorizedCookie(VOID) { return s_AuthorizedCookie; }

    // 共享内存通道双向密码学挑战应答心跳
    static NTSTATUS HandleShmHeartbeat(IN ULONG pid, IN const MK_SHM_AUTH_HEARTBEAT_REQ *req,
                                       OUT MK_U64 *outDrvChallenge, OUT MK_U64 *outDrvResponse,
                                       OUT MK_U32 *outFlags);

    // ExecuteLaneRequest 无锁热路径校验 (< 5ns)
    static __forceinline BOOLEAN FastVerifySession(IN ULONG ownerPid, IN ULONG64 channelCookie)
    {
#if !ENABLE_AUTH
        UNREFERENCED_PARAMETER(ownerPid);
        UNREFERENCED_PARAMETER(channelCookie);
        return TRUE;
#else
        if ((s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
            return FALSE;
        if (ownerPid == 0 || ownerPid != (ULONG)s_AuthorizedPid || channelCookie == 0 ||
            channelCookie != s_AuthorizedCookie)
            return FALSE;
        if (_InterlockedCompareExchange(&s_HeartbeatOk, 1, 1) != 1)
            return FALSE;
        ULONG64 now100ns = ReadInterruptTime100ns();
        ULONG64 last100ns = (ULONG64)s_LastHeartbeat100ns;
        if (last100ns == 0 || (now100ns > last100ns && (now100ns - last100ns) > kHeartbeatTimeout100ns))
            return FALSE;
        return TRUE;
#endif
    }

  private:
    static __forceinline ULONG64 ReadInterruptTime100ns(VOID)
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

    static volatile ULONG64 s_AuthInvariantA;
    static volatile ULONG64 s_AuthInvariantB;
    static volatile LONG s_AuthorizedPid;
    static ULONG64 s_AuthorizedCookie;
    static volatile LONG s_HeartbeatOk;
    static volatile LONG s_HandshakeInitialized;
    static volatile LONG64 s_LastHeartbeat100ns;
    static ULONG64 s_SessionCryptKey;
    static ULONG64 s_CurrentDriverChallenge;
    static ULONG64 s_ChallengeSeq;
    static ULONG s_GoldenCodeHash;
    static CHAR s_CardKey[64];
};
