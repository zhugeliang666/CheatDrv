#pragma once
#include "Common.h"
#include "SingleShmAbi.h"

// ============================================================
// SingleAuth: SingleMode 独立零耦合内核鉴权与共享内存挑战心跳类
// 严格遵循 ADR-0030 (纯静态类) 与 ADR-0034 (100% Zero-IAT)
// ============================================================
class SingleAuth
{
  public:
    static constexpr ULONG64 kAuthInvariantMagic = 0x6D70323032364155ULL; // 'mp2026AU'
    static constexpr ULONG64 kHandleTagXor = 0x5A3C96A53C5AA53CULL;
    static constexpr ULONG64 kHeartbeatTimeout100ns = 60ULL * 10000000ULL;

    static VOID Initialize(VOID);
    static VOID Reset(VOID);

    // 动态 Token 校验 (NO_AUTH=1 时直接放行)
    static ULONG CalcToken(IN ULONGLONG counter, IN ULONG pid);
    static BOOLEAN ValidateDynamicToken(IN ULONG token, IN ULONG pid);

    // 句柄授权与吊销 (凭证写入 FileObject->FsContext2，绝不冲突 FsContext)
    static BOOLEAN ActivatePrimarySession(IN PFILE_OBJECT fo, IN ULONG pid, IN const DRV_BOOT_CONFIG_EX *cfgEx);
    static BOOLEAN AuthorizeAuxHandle(IN PFILE_OBJECT fo, IN ULONG pid);
    static VOID RevokeHandle(IN PFILE_OBJECT fo);
    static BOOLEAN VerifyIoctlAuthorized(IN PFILE_OBJECT fo);

    // 共享内存通道双向密码学挑战应答心跳 (零新增 IOCTL)
    static NTSTATUS HandleShmHeartbeat(IN ULONG pid, IN const MK_SHM_AUTH_HEARTBEAT_REQ *req,
                                       OUT MK_U64 *outDrvChallenge, OUT MK_U64 *outDrvResponse,
                                       OUT MK_U32 *outFlags);

    // FastIo / ExecuteLaneRequest 无锁热路径校验 (< 5ns)
    static __forceinline BOOLEAN FastCheckAuthorized(IN PFILE_OBJECT fo)
    {
#if NO_AUTH
        UNREFERENCED_PARAMETER(fo);
        return TRUE;
#else
        if (!fo || !g_pGlobalUserVar || !g_pGlobalUserVar->Func.PsGetCurrentProcessId)
            return FALSE;
        if ((s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
            return FALSE;
        ULONG pid = (ULONG)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetCurrentProcessId();
        if (pid == 0 || pid != (ULONG)s_AuthorizedPid)
            return FALSE;
        ULONG_PTR expected = MakeHandleTag(fo, pid);
        return ((ULONG_PTR)fo->FsContext2 == expected) ? TRUE : FALSE;
#endif
    }

    static __forceinline BOOLEAN FastVerifySession(VOID)
    {
#if NO_AUTH
        return TRUE;
#else
        if ((s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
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

    static __forceinline ULONG_PTR MakeHandleTag(IN PFILE_OBJECT fo, IN ULONG pid)
    {
        return (ULONG_PTR)(s_HandleSecret ^ (ULONG64)(ULONG_PTR)fo ^ (((ULONG64)pid) << 17) ^ kHandleTagXor);
    }

    static ULONG64 s_HandleSecret;
    static volatile ULONG64 s_AuthInvariantA;
    static volatile ULONG64 s_AuthInvariantB;
    static volatile LONG s_AuthorizedPid;
    static volatile LONG s_HeartbeatOk;
    static volatile LONG s_HandshakeInitialized;
    static volatile LONG64 s_LastHeartbeat100ns;
    static ULONG64 s_SessionCryptKey;
    static ULONG64 s_CurrentDriverChallenge;
    static ULONG64 s_ChallengeSeq;
    static ULONG s_GoldenCodeHash;
    static PFILE_OBJECT s_PrimaryFileObj;
    static CHAR s_CardKey[64];
};
