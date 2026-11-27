#include "SingleAuth.h"
#include "Utils.h"
#include <intrin.h>

ULONG64 SingleAuth::s_HandleSecret = 0;
volatile ULONG64 SingleAuth::s_AuthInvariantA = 0;
volatile ULONG64 SingleAuth::s_AuthInvariantB = 0;
volatile LONG SingleAuth::s_AuthorizedPid = 0;
volatile LONG SingleAuth::s_HeartbeatOk = 0;
volatile LONG SingleAuth::s_HandshakeInitialized = 0;
volatile LONG64 SingleAuth::s_LastHeartbeat100ns = 0;
ULONG64 SingleAuth::s_SessionCryptKey = 0;
ULONG64 SingleAuth::s_CurrentDriverChallenge = 0;
ULONG64 SingleAuth::s_ChallengeSeq = 0;
ULONG SingleAuth::s_GoldenCodeHash = 0;
PFILE_OBJECT SingleAuth::s_PrimaryFileObj = NULL;
CHAR SingleAuth::s_CardKey[64] = {};

static VOID DeriveSessionSipKey(IN ULONG64 sessionCryptKey, OUT UCHAR outKey16[16])
{
    ULONG64 k0 = sessionCryptKey;
    ULONG64 k1 = sessionCryptKey ^ 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 8; i++)
    {
        outKey16[i] = (UCHAR)((k0 >> (i * 8)) & 0xFFU) ^ g_SipHashKey[i];
        outKey16[8 + i] = (UCHAR)((k1 >> (i * 8)) & 0xFFU) ^ g_SipHashKey[8 + i];
    }
}

static ULONG64 ComputeRoleResponse(IN ULONG64 sessionCryptKey, IN ULONG64 challenge, IN ULONG pid, IN ULONG tag32)
{
    UCHAR key16[16] = {};
    DeriveSessionSipKey(sessionCryptKey, key16);
    UCHAR msg[16] = {};
    for (int i = 0; i < 8; i++)
        msg[i] = (UCHAR)((challenge >> (i * 8)) & 0xFFU);
    msg[8] = (UCHAR)(tag32 & 0xFFU);
    msg[9] = (UCHAR)((tag32 >> 8) & 0xFFU);
    msg[10] = (UCHAR)((tag32 >> 16) & 0xFFU);
    msg[11] = (UCHAR)((tag32 >> 24) & 0xFFU);
    msg[12] = (UCHAR)(pid & 0xFFU);
    msg[13] = (UCHAR)((pid >> 8) & 0xFFU);
    msg[14] = (UCHAR)((pid >> 16) & 0xFFU);
    msg[15] = (UCHAR)((pid >> 24) & 0xFFU);
    ULONG64 res = Utils::SipHash24(key16, msg, sizeof(msg));
    RtlSecureZeroMemory(key16, sizeof(key16));
    return res;
}

VOID SingleAuth::Initialize(VOID)
{
    Reset();
    s_HandleSecret = __rdtsc() ^ (ULONG64)(ULONG_PTR)g_pGlobalUserVar ^ 0xB492A3F15C6E8127ULL;
    if (s_HandleSecret == 0)
        s_HandleSecret = 0xB492A3F15C6E8127ULL;
    s_GoldenCodeHash = Utils::CalcAdler32((const UCHAR *)&SingleAuth::HandleShmHeartbeat, 64);
}

VOID SingleAuth::Reset(VOID)
{
    _InterlockedExchange(&s_HeartbeatOk, 0);
    _InterlockedExchange(&s_HandshakeInitialized, 0);
    _InterlockedExchange(&s_AuthorizedPid, 0);
    s_AuthInvariantA = 0;
    s_AuthInvariantB = 0;
    s_LastHeartbeat100ns = 0;
    s_SessionCryptKey = 0;
    s_CurrentDriverChallenge = 0;
    s_ChallengeSeq = 0;
    s_PrimaryFileObj = NULL;
    RtlSecureZeroMemory(s_CardKey, sizeof(s_CardKey));
}

ULONG SingleAuth::CalcToken(IN ULONGLONG counter, IN ULONG pid)
{
    UCHAR msg[16] = {};
    for (int i = 0; i < 8; i++)
        msg[i] = (UCHAR)((counter >> (i * 8)) & 0xFFU);
    for (int i = 0; i < 4; i++)
        msg[8 + i] = (UCHAR)((pid >> (i * 8)) & 0xFFU);
    ULONG salt = g_pGlobalUserVar ? g_pGlobalUserVar->Salt4 : 0x4D43484EU;
    for (int i = 0; i < 4; i++)
        msg[12 + i] = (UCHAR)((salt >> (i * 8)) & 0xFFU);
    return (ULONG)(Utils::SipHash24(g_SipHashKey, msg, sizeof(msg)) & 0xFFFFFFFFULL);
}

BOOLEAN SingleAuth::ValidateDynamicToken(IN ULONG token, IN ULONG pid)
{
#if NO_AUTH
    UNREFERENCED_PARAMETER(token);
    UNREFERENCED_PARAMETER(pid);
    return TRUE;
#else
    if (!g_pGlobalUserVar || !g_pGlobalUserVar->Func.KeQuerySystemTimePrecise || pid == 0)
        return FALSE;

    LARGE_INTEGER sysTime = {};
    g_pGlobalUserVar->Func.KeQuerySystemTimePrecise(&sysTime);
    ULONGLONG sec = (ULONGLONG)sysTime.QuadPart / 10000000ULL;
    if (sec >= 11644473600ULL)
        sec -= 11644473600ULL;
    ULONG step = (g_pGlobalUserVar->Step != 0) ? (ULONG)g_pGlobalUserVar->Step : 30U;
    ULONGLONG counter = sec / step;

    for (LONGLONG d = -1; d <= 1; d++)
    {
        if (d < 0 && counter == 0)
            continue;
        if (CalcToken((ULONGLONG)((LONGLONG)counter + d), pid) == token)
            return TRUE;
    }
    return FALSE;
#endif
}

BOOLEAN SingleAuth::ActivatePrimarySession(IN PFILE_OBJECT fo, IN ULONG pid, IN const DRV_BOOT_CONFIG_EX *cfgEx)
{
    if (!fo || pid == 0 || !cfgEx || cfgEx->Base.Magic != DRV_BOOT_CONFIG_MAGIC)
        return FALSE;

    BOOLEAN nonZeroToken = FALSE;
    for (int i = 0; i < 16; i++)
    {
        if (cfgEx->Base.SessionToken[i] != 0)
        {
            nonZeroToken = TRUE;
            break;
        }
    }
    if (!nonZeroToken)
        return FALSE;

    ULONG64 sessKey = Utils::SipHash24(g_SipHashKey, cfgEx->Base.SessionToken, 16);
    if (sessKey == 0)
        sessKey = 0x517CC1B727220A95ULL;

    ULONG64 seed = __rdtsc() ^ (ULONG64)(ULONG_PTR)fo ^ ((ULONG64)pid << 21);
    s_SessionCryptKey = sessKey;
    s_AuthInvariantA = seed;
    s_AuthInvariantB = seed ^ kAuthInvariantMagic;
    _InterlockedExchange(&s_AuthorizedPid, (LONG)pid);
    _InterlockedExchange(&s_HandshakeInitialized, 0);
    // 强制在注册 SHM 后先通过首轮 MK_SHM_OP_AUTH_HEARTBEAT 才放行内存读写业务 Op
    _InterlockedExchange(&s_HeartbeatOk, 0);
    s_LastHeartbeat100ns = (LONG64)ReadInterruptTime100ns();
    s_CurrentDriverChallenge = 0;
    s_PrimaryFileObj = fo;

    for (SIZE_T i = 0; i < sizeof(s_CardKey); i++)
        s_CardKey[i] = cfgEx->CardKey[i];
    s_CardKey[sizeof(s_CardKey) - 1] = '\0';

    fo->FsContext2 = (PVOID)MakeHandleTag(fo, pid);
    return TRUE;
}

BOOLEAN SingleAuth::AuthorizeAuxHandle(IN PFILE_OBJECT fo, IN ULONG pid)
{
#if NO_AUTH
    if (fo && pid != 0)
        fo->FsContext2 = (PVOID)MakeHandleTag(fo, pid);
    return TRUE;
#else
    if (!fo || pid == 0)
        return FALSE;
    if ((s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
        return FALSE;
    if (pid != (ULONG)s_AuthorizedPid)
        return FALSE;
    fo->FsContext2 = (PVOID)MakeHandleTag(fo, pid);
    return TRUE;
#endif
}

VOID SingleAuth::RevokeHandle(IN PFILE_OBJECT fo)
{
    if (!fo)
        return;
    fo->FsContext2 = NULL;
    if (s_PrimaryFileObj == fo)
    {
        Reset();
    }
}

BOOLEAN SingleAuth::VerifyIoctlAuthorized(IN PFILE_OBJECT fo)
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
    return ((ULONG_PTR)fo->FsContext2 == MakeHandleTag(fo, pid)) ? TRUE : FALSE;
#endif
}

NTSTATUS SingleAuth::HandleShmHeartbeat(IN ULONG pid, IN const MK_SHM_AUTH_HEARTBEAT_REQ *req,
                                          OUT MK_U64 *outDrvChallenge, OUT MK_U64 *outDrvResponse,
                                          OUT MK_U32 *outFlags)
{
    if (outDrvChallenge)
        *outDrvChallenge = 0;
    if (outDrvResponse)
        *outDrvResponse = 0;
    if (outFlags)
        *outFlags = 0;
    if (!req)
        return STATUS_INVALID_PARAMETER;

#if NO_AUTH
    ULONG64 key = s_SessionCryptKey ? s_SessionCryptKey : 0x517CC1B727220A95ULL;
    ULONG64 drvResp = ComputeRoleResponse(key, req->ClientChallenge, pid, 0x21433244U); // 'D2C!'
    ULONG64 nextCh = __rdtsc() ^ (ReadInterruptTime100ns() << 7) ^ (++s_ChallengeSeq);
    if (nextCh == 0)
        nextCh = 1;
    if (outDrvChallenge)
        *outDrvChallenge = nextCh;
    if (outDrvResponse)
        *outDrvResponse = drvResp;
    if (outFlags)
        *outFlags = 0x3U; // bit0=HeartbeatOk, bit1=NoAuthMode
    return STATUS_SUCCESS;
#else
    if (pid == 0 || pid != (ULONG)s_AuthorizedPid || (s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
        return STATUS_ACCESS_DENIED;

    MK_U32 flags = 0;
    if ((__readdr(7) & 0xFFULL) != 0)
    {
        flags |= 0x4U;
        Reset();
        if (outFlags)
            *outFlags = flags;
        return STATUS_ACCESS_DENIED;
    }

    if (s_GoldenCodeHash != 0)
    {
        ULONG curHash = Utils::CalcAdler32((const UCHAR *)&SingleAuth::HandleShmHeartbeat, 64);
        if (curHash != s_GoldenCodeHash)
        {
            flags |= 0x8U;
            Reset();
            if (outFlags)
                *outFlags = flags;
            return STATUS_ACCESS_DENIED;
        }
    }

    if (_InterlockedCompareExchange(&s_HandshakeInitialized, 1, 1) == 1)
    {
        ULONG64 expectedClientResp =
            ComputeRoleResponse(s_SessionCryptKey, s_CurrentDriverChallenge, pid, 0x21443243U); // 'C2D!'
        if (req->ClientResponse != expectedClientResp)
        {
            Reset();
            if (outFlags)
                *outFlags = flags;
            return STATUS_ACCESS_DENIED;
        }
    }

    ULONG64 now100ns = ReadInterruptTime100ns();
    ULONG64 drvResp = ComputeRoleResponse(s_SessionCryptKey, req->ClientChallenge, pid, 0x21433244U); // 'D2C!'
    UCHAR entropy[24] = {};
    ULONG64 tsc = __rdtsc();
    ULONG64 seq = ++s_ChallengeSeq;
    for (int i = 0; i < 8; i++)
    {
        entropy[i] = (UCHAR)((tsc >> (i * 8)) & 0xFFU);
        entropy[8 + i] = (UCHAR)((now100ns >> (i * 8)) & 0xFFU);
        entropy[16 + i] = (UCHAR)((seq >> (i * 8)) & 0xFFU);
    }
    UCHAR key16[16] = {};
    DeriveSessionSipKey(s_SessionCryptKey, key16);
    ULONG64 nextChallenge = Utils::SipHash24(key16, entropy, sizeof(entropy));
    RtlSecureZeroMemory(key16, sizeof(key16));
    if (nextChallenge == 0)
        nextChallenge = 0x123456789ABCDEF0ULL;

    s_CurrentDriverChallenge = nextChallenge;
    s_LastHeartbeat100ns = (LONG64)now100ns;
    _InterlockedExchange(&s_HandshakeInitialized, 1);
    _InterlockedExchange(&s_HeartbeatOk, 1);

    if (outDrvChallenge)
        *outDrvChallenge = nextChallenge;
    if (outDrvResponse)
        *outDrvResponse = drvResp;
    if (outFlags)
        *outFlags = 0x1U; // bit0=HeartbeatOk
    return STATUS_SUCCESS;
#endif
}
