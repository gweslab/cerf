#include "cgl_channel.h"

#include <string.h>

static CRITICAL_SECTION s_lock;
static volatile CglWord* s_regs;
static BYTE*             s_stage;
static BYTE*             s_slot_base;
static UINT              s_slot;
static UINT              s_cursor;
static DWORD             s_refresh_rate;

void CglChannelLockInit(void) {
    InitializeCriticalSection(&s_lock);
}

void CglLock(void) {
    EnterCriticalSection(&s_lock);
}

void CglUnlock(void) {
    LeaveCriticalSection(&s_lock);
}

BOOL CglChannelReady(void) {
    return s_slot_base != NULL;
}

DWORD CglRefreshRate(void) {
    return s_refresh_rate;
}

static BOOL OpenWindow(CglWord pid) {
    cv::CerfGlesOpenReply reply;
    HDC                   dc;
    int                   ok;
    dc = GetDC(NULL);
    ok = ExtEscape(dc, (int)cv::kGlesEscOpen, sizeof(pid), (LPCSTR)&pid, sizeof(reply), (LPSTR)&reply);
    ReleaseDC(NULL, dc);
    if (ok <= 0 || reply.slot_size != cv::kGlesSlotSize) return FALSE;
    s_regs         = (volatile CglWord*)reply.regs_va;
    s_stage        = (BYTE*)reply.stage_va;
    s_refresh_rate = reply.refresh_rate;
    return TRUE;
}

BOOL CglChannelOpen(void) {
    const CglWord pid = GetCurrentProcessId();
    CglWord       slot;
    if (s_slot_base) return TRUE;
    if (!s_regs && !OpenWindow(pid)) return FALSE;
    s_regs[cv::kGlesRegClaim / 4u] = pid;
    slot = s_regs[cv::kGlesRegClaimResult / 4u];
    if (slot == cv::kGlesNoSlot) return FALSE;
    s_slot      = slot;
    s_slot_base = s_stage + slot * cv::kGlesSlotSize;
    s_cursor    = 0u;
    return TRUE;
}

static void Kick(void) {
    s_regs[cv::kGlesRegKickBase / 4u + s_slot] = s_cursor;
    s_cursor = 0u;
}

static CglWord* Reserve(UINT words) {
    CglWord* out;
    if (s_cursor + words * 4u > cv::kGlesCmdBytes) Kick();
    out = (CglWord*)(s_slot_base + s_cursor);
    s_cursor += words * 4u;
    return out;
}

void CglOp(UINT op, UINT type, UINT count, const CglWord* args) {
    CglWord* out = Reserve(count + 1u);
    UINT     i;
    out[0] = cv::GlesHeader(op, type, count);
    for (i = 0; i < count; ++i) out[1u + i] = args[i];
}

void CglOp0(UINT op) {
    CglOp(op, cv::kGlesArgInt, 0u, NULL);
}

void CglOp1(UINT op, UINT type, CglWord a) {
    CglOp(op, type, 1u, &a);
}

void CglOp2(UINT op, UINT type, CglWord a, CglWord b) {
    CglWord args[2];
    args[0] = a;
    args[1] = b;
    CglOp(op, type, 2u, args);
}

void CglOp3(UINT op, UINT type, CglWord a, CglWord b, CglWord c) {
    CglWord args[3];
    args[0] = a;
    args[1] = b;
    args[2] = c;
    CglOp(op, type, 3u, args);
}

void CglOp4(UINT op, UINT type, CglWord a, CglWord b, CglWord c, CglWord d) {
    CglWord args[4];
    args[0] = a;
    args[1] = b;
    args[2] = c;
    args[3] = d;
    CglOp(op, type, 4u, args);
}

static UINT ChunkRoom(void) {
    if (s_cursor + 12u > cv::kGlesCmdBytes) Kick();
    return (cv::kGlesCmdBytes - s_cursor - 8u) & ~3u;
}

static BYTE* BeginChunk(UINT length) {
    CglWord* header = (CglWord*)(s_slot_base + s_cursor);
    header[0] = cv::GlesHeader(cv::kGlesOpData, cv::kGlesArgInt, 1u);
    header[1] = length;
    s_cursor += 8u + ((length + 3u) & ~3u);
    return (BYTE*)(header + 2);
}

void CglData(const void* bytes, UINT length) {
    const BYTE* src = (const BYTE*)bytes;
    while (length != 0u) {
        const UINT room  = ChunkRoom();
        const UINT chunk = length < room ? length : room;
        memcpy(BeginChunk(chunk), src, chunk);
        src += chunk;
        length -= chunk;
    }
}

void CglDataStrided(const BYTE* base, UINT element, UINT stride, UINT count) {
    if (stride == element) {
        CglData(base, element * count);
        return;
    }
    while (count != 0u) {
        const UINT room  = ChunkRoom();
        UINT       fit   = room / element;
        BYTE*      dst;
        UINT       i;
        if (fit == 0u) {
            Kick();
            continue;
        }
        if (fit > count) fit = count;
        dst = BeginChunk(fit * element);
        for (i = 0; i < fit; ++i) {
            memcpy(dst, base, element);
            dst += element;
            base += stride;
        }
        count -= fit;
    }
}

const BYTE* CglSubmit(void) {
    Kick();
    return s_slot_base + cv::kGlesReplyOffset;
}

void CglWaitIdle(void) {
    if (!s_slot_base) return;
    CglLock();
    CglOp0(cv::kGlesOpFinish);
    CglSubmit();
    CglUnlock();
}

CglWord CglReplyWord(const BYTE* reply, UINT index) {
    return ((const CglWord*)reply)[index];
}

UINT CglReplyBytes(void) {
    return cv::kGlesReplyBytes;
}
