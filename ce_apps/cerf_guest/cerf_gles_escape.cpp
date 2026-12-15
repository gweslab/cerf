#include "cerf_gles_escape.h"

#include "cerf_caller_vm.h"
#include "cerf_ddgpe.h"
#include "cerf_os_version.h"
#include "main.h"

#include "cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h"
#include "cerfcore/peripherals/cerf_virt/cerf_virt_gles.h"

#define CERF_GLES_MAX_SURFACES      64u
#define CERF_GLES_PROCESS_VM_MAJOR  6u

typedef struct {
    GPESurf* surf;
    ULONG    pid;
} CerfGlesSurfaceEntry;

typedef struct {
    volatile ULONG*      regs;
    ULONG                stage_va;
    CerfGlesSurfaceEntry surfaces[CERF_GLES_MAX_SURFACES];
} CerfGlesState;

static CerfGlesState s_gles;

static CerfGlesState* Gles(void) { return &s_gles; }

static BOOL CerfGlesProcessAlive(ULONG pid) {
    const HANDLE process = OpenProcess(0, FALSE, pid);
    if (!process) return FALSE;
    CloseHandle(process);
    return TRUE;
}

static BOOL CerfGlesMap(CerfGlesState* g) {
    if (!g->regs)
        g->regs = (volatile ULONG*)CerfMapFbWindow(g_CerfVirtBase + cerfcore::CerfVirt::kGlesRegsOffset,
                                                   cerfcore::CerfVirt::kGlesRegsSize);
    if (!g->stage_va)
        g->stage_va = (ULONG)(ULONG_PTR)CerfMapFbWindow(g_CerfVirtBase + cerfcore::CerfVirt::kGlesStageOffset,
                                                        cerfcore::CerfVirt::kGlesStageSize);
    if (!g->regs || !g->stage_va) {
        CERF_LOG("cerf_guest: GL channel map FAILED");
        return FALSE;
    }
    return TRUE;
}

static void CerfGlesReclaim(CerfGlesState* g) {
    ULONG i;
    for (i = 0; i < cerfcore::CerfVirt::kGlesSlotCount; ++i) {
        const ULONG owner = g->regs[(cerfcore::CerfVirt::kGlesRegOwnerBase / 4u) + i];
        if (owner == 0u || CerfGlesProcessAlive(owner)) continue;
        g->regs[cerfcore::CerfVirt::kGlesRegRelease / 4u] = i;
        CERF_LOG_X("cerf_guest: GL slot reclaimed from exited pid", owner);
    }
    for (i = 0; i < CERF_GLES_MAX_SURFACES; ++i) {
        CerfGlesSurfaceEntry* e = &g->surfaces[i];
        if (!e->surf || CerfGlesProcessAlive(e->pid)) continue;
        delete e->surf;
        e->surf = NULL;
        e->pid  = 0;
    }
}

static BOOL CerfGlesCallerView(CerfGlesState* g, cerfcore::CerfVirt::CerfGlesOpenReply* reply) {
    void* regs;
    void* stage;
    if (CerfOsMajor() < CERF_GLES_PROCESS_VM_MAJOR) {
        reply->regs_va  = (ULONG)(ULONG_PTR)g->regs;
        reply->stage_va = g->stage_va;
        return TRUE;
    }
    regs = CerfCallerMapView((void*)g->regs, cerfcore::CerfVirt::kGlesRegsSize);
    if (!regs) return FALSE;
    stage = CerfCallerMapView((void*)(ULONG_PTR)g->stage_va, cerfcore::CerfVirt::kGlesStageSize);
    if (!stage) {
        CerfCallerUnmapView(regs);
        return FALSE;
    }
    reply->regs_va  = (ULONG)(ULONG_PTR)regs;
    reply->stage_va = (ULONG)(ULONG_PTR)stage;
    return TRUE;
}

static ULONG CerfGlesOpen(CerfGlesState* g, ULONG cjOut, PVOID pvOut) {
    cerfcore::CerfVirt::CerfGlesOpenReply* reply = (cerfcore::CerfVirt::CerfGlesOpenReply*)pvOut;
    if (!pvOut || cjOut < sizeof(*reply) || !CerfGlesMap(g)) return 0;
    CerfGlesReclaim(g);
    if (!CerfGlesCallerView(g, reply)) {
        CERF_LOG("cerf_guest: GL channel view for the caller FAILED");
        return 0;
    }
    reply->slot_size    = cerfcore::CerfVirt::kGlesSlotSize;
    reply->refresh_rate = g_FbRefreshRate;
    return 1;
}

static EGPEFormat CerfGlesSurfaceFormat(ULONG format) {
    if (format == cerfcore::CerfVirt::kGlesFormatRgb565 || format == cerfcore::CerfVirt::kGlesFormatDepth16)
        return gpe16Bpp;
    return gpe32Bpp;
}

static ULONG CerfGlesSurfaceAlloc(CerfDDGPE* gpe, CerfGlesState* g, ULONG cjIn, PVOID pvIn, ULONG cjOut,
                                  PVOID pvOut) {
    const cerfcore::CerfVirt::CerfGlesSurfaceRequest* req = (const cerfcore::CerfVirt::CerfGlesSurfaceRequest*)pvIn;
    cerfcore::CerfVirt::CerfGlesSurfaceReply*         out = (cerfcore::CerfVirt::CerfGlesSurfaceReply*)pvOut;
    GPESurf* surf = NULL;
    ULONG    pa   = 0;
    ULONG    i;
    if (!pvIn || cjIn < sizeof(*req) || !pvOut || cjOut < sizeof(*out)) return 0;
    if (req->format < cerfcore::CerfVirt::kGlesFormatRgb565 ||
        req->format > cerfcore::CerfVirt::kGlesFormatDepth24Stencil8 || req->width == 0 || req->height == 0)
        return 0;
    for (i = 0; i < CERF_GLES_MAX_SURFACES && g->surfaces[i].surf; ++i) {}
    if (i == CERF_GLES_MAX_SURFACES) {
        CERF_LOG("cerf_guest: GL surface table full");
        return 0;
    }
    if (FAILED(gpe->AllocSurface(&surf, (int)req->width, (int)req->height, CerfGlesSurfaceFormat(req->format),
                                 GPE_REQUIRE_VIDEO_MEMORY)) || !surf)
        return 0;
    if (!gpe->SurfaceFbPa(surf, &pa)) {
        delete surf;
        return 0;
    }
    CERF_LOG_X("cerf_guest: GL surface format", req->format);
    CERF_LOG_X("cerf_guest: GL surface width << 16 | height", (req->width << 16) | (req->height & 0xFFFFu));
    g->surfaces[i].surf = surf;
    g->surfaces[i].pid  = req->pid;
    out->handle = i + 1u;
    out->pa     = pa;
    out->stride = (ULONG)surf->Stride();
    return 1;
}

static GPESurf* CerfGlesSurface(CerfGlesState* g, ULONG handle) {
    if (handle == 0 || handle > CERF_GLES_MAX_SURFACES) return NULL;
    return g->surfaces[handle - 1u].surf;
}

static ULONG CerfGlesSurfaceFree(CerfGlesState* g, ULONG cjIn, PVOID pvIn) {
    ULONG    handle;
    GPESurf* surf;
    if (!pvIn || cjIn < sizeof(ULONG)) return 0;
    handle = *(const ULONG*)pvIn;
    surf   = CerfGlesSurface(g, handle);
    if (!surf) return 0;
    delete surf;
    g->surfaces[handle - 1u].surf = NULL;
    g->surfaces[handle - 1u].pid  = 0;
    return 1;
}

static ULONG CerfGlesPresent(CerfDDGPE* gpe, CerfGlesState* g, ULONG cjIn, PVOID pvIn) {
    const cerfcore::CerfVirt::CerfGlesPresent* p = (const cerfcore::CerfVirt::CerfGlesPresent*)pvIn;
    const ULONG header = sizeof(*p) - sizeof(p->rects);
    GPESurf*    surf;
    ULONG       i;
    if (!pvIn || cjIn < header) return 0;
    if (p->rect_count > cerfcore::CerfVirt::kGlesPresentMaxRects ||
        cjIn < header + p->rect_count * sizeof(p->rects[0]))
        return 0;
    surf = CerfGlesSurface(g, p->surface);
    if (!surf) return 0;
    for (i = 0; i < p->rect_count; ++i) {
        RECT dst, src;
        dst.left   = max((LONG)p->rects[i].left, (LONG)p->origin_x);
        dst.top    = max((LONG)p->rects[i].top, (LONG)p->origin_y);
        dst.right  = min((LONG)p->rects[i].right, (LONG)(p->origin_x + surf->Width()));
        dst.bottom = min((LONG)p->rects[i].bottom, (LONG)(p->origin_y + surf->Height()));
        if (dst.left >= dst.right || dst.top >= dst.bottom) continue;
        src.left   = dst.left - p->origin_x;
        src.top    = dst.top - p->origin_y;
        src.right  = dst.right - p->origin_x;
        src.bottom = dst.bottom - p->origin_y;
        if (gpe->BltExpanded(gpe->PrimarySurface(), surf, NULL, &dst, &src, 0, 0, 0xCCCCu) != S_OK) return 0;
    }
    return 1;
}

BOOL CerfGlesEscapeSupported(ULONG code) {
    return code >= cerfcore::CerfVirt::kGlesEscOpen && code <= cerfcore::CerfVirt::kGlesEscPresent;
}

BOOL CerfGlesEscape(CerfDDGPE* gpe, ULONG iEsc, ULONG cjIn, PVOID pvIn, ULONG cjOut, PVOID pvOut, ULONG* ret) {
    CerfGlesState* g = Gles();
    if (!CerfGlesEscapeSupported(iEsc)) return FALSE;
    if (iEsc == cerfcore::CerfVirt::kGlesEscOpen) {
        *ret = CerfGlesOpen(g, cjOut, pvOut);
        return TRUE;
    }
    if (!g->regs) {
        *ret = 0;
        return TRUE;
    }
    switch (iEsc) {
        case cerfcore::CerfVirt::kGlesEscSurfaceAlloc: *ret = CerfGlesSurfaceAlloc(gpe, g, cjIn, pvIn, cjOut, pvOut); break;
        case cerfcore::CerfVirt::kGlesEscSurfaceFree:  *ret = CerfGlesSurfaceFree(g, cjIn, pvIn); break;
        default:                                       *ret = CerfGlesPresent(gpe, g, cjIn, pvIn); break;
    }
    return TRUE;
}
