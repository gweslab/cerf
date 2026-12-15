#include <windows.h>
#include <winddi.h>

#include "include/cerf_gpe.h"
#include "include/cerf_ddi.h"
#include "cerf_debug_log.h"

EGPEFormat CerfEGPEFormatOfBpp(ULONG bpp) {
    switch (bpp) {
    case 1:  return gpe1Bpp;
    case 2:  return gpe2Bpp;
    case 4:  return gpe4Bpp;
    case 8:  return gpe8Bpp;
    case 16: return gpe16Bpp;
    case 24: return gpe24Bpp;
    case 32: return gpe32Bpp;
    default: return gpeUndefined;
    }
}

int CerfEGPEFormatStride(int width, EGPEFormat fmt) {
    return ((CerfEGPEFormatBpp(fmt) * width + 31) >> 5) << 2;
}

EGPEFormat CerfIFormatToEGPE(ULONG iFormat) {
    static const EGPEFormat table[10] = {
        gpeDeviceCompatible, gpe1Bpp, gpe4Bpp, gpe8Bpp, gpe16Bpp,
        gpe24Bpp, gpe32Bpp, gpeUndefined, gpeUndefined, gpe2Bpp
    };
    return (iFormat < 10) ? table[iFormat] : gpeUndefined;
}

ULONG CerfEGPEToIFormat(EGPEFormat fmt) {
    switch (fmt) {
    case gpe1Bpp:  return BMF_1BPP;
    case gpe2Bpp:  return BMF_2BPP;
    case gpe4Bpp:  return BMF_4BPP;
    case gpe8Bpp:  return BMF_8BPP;
    case gpe16Bpp: return BMF_16BPP;
    case gpe24Bpp: return BMF_24BPP;
    case gpe32Bpp: return BMF_32BPP;
    default:       return 0;
    }
}

void GPESurf::Init(int width, int height, void* pBits, int stride, EGPEFormat format) {
    m_Format.m_pPalette       = NULL;
    m_Format.m_PaletteEntries = 0;
    m_Format.m_OwnsPalette    = FALSE;
    m_Format.m_iUniq          = 0;
    m_pVirtAddr            = (ADDRESS)pBits;
    m_nStrideBytes         = (ULONG)stride;
    m_eFormat              = format;
    m_fInVideoMemory       = 0;
    m_fInUserMemory        = FALSE;
    m_nWidth               = width;
    m_nHeight              = height;
    m_nOffsetInVideoMemory = 0;
    m_iRotate              = DMDO_0;
    m_ScreenWidth          = width;
    m_ScreenHeight         = height;
    m_BytesPixel           = CerfEGPEFormatBpp(format) / 8;
    m_nHandle              = 0;
}

GPESurf::~GPESurf() {}

extern "C" HLOCAL RemoteLocalAlloc(UINT uFlags, UINT uBytes);
extern "C" HLOCAL RemoteLocalFree(HLOCAL hMem);

DDGPESurf::DDGPESurf(int width, int height, EGPEFormat format)
    : GPESurf(width, height, NULL, CerfEGPEFormatStride(width, format), format),
      m_pixelFormat(CerfFormatToDDGPE(format)),
      m_colorKeyLow(0), m_colorKeyHigh(0), m_ownsRemote(0), m_physicalAddress(0),
      m_surfaceBytes((ULONG)CerfEGPEFormatStride(width, format) * (ULONG)height),
      m_modified(FALSE), m_yuvCode(0), m_cbOffset(0), m_crOffset(0), m_chromaStride(0) {
    AllocateRemote(m_surfaceBytes);
}

DDGPESurf::DDGPESurf(int width, int height, int stride, ULONG bytes, EGPEFormat format)
    : GPESurf(width, height, NULL, stride, format),
      m_pixelFormat(CerfFormatToDDGPE(format)),
      m_colorKeyLow(0), m_colorKeyHigh(0), m_ownsRemote(0), m_physicalAddress(0),
      m_surfaceBytes(bytes),
      m_modified(FALSE), m_yuvCode(0), m_cbOffset(0), m_crOffset(0), m_chromaStride(0) {
    AllocateRemote(bytes);
}

void DDGPESurf::AllocateRemote(ULONG bytes) {
    if (!bytes) return;
    m_pVirtAddr  = (ADDRESS)RemoteLocalAlloc(LMEM_FIXED, bytes);
    m_ownsRemote = 1;
}

DDGPESurf::~DDGPESurf() {
    if (m_ownsRemote && m_pVirtAddr) {
        RemoteLocalFree((void*)m_pVirtAddr);
        m_pVirtAddr = 0;
    }
}

SurfaceHeap::SurfaceHeap(ULONG size, ULONG base)
    : m_head(NULL), m_next(NULL), m_address(base), m_size(size), m_used(0),
      m_isRoot(1) {
}

SurfaceHeap::~SurfaceHeap() {
    if (!m_isRoot) return;
    SurfaceHeap* n = m_next;
    while (n) {
        SurfaceHeap* next = n->m_next;
        delete n;
        n = next;
    }
    m_next = NULL;
}

SurfaceHeap* SurfaceHeap::Alloc(ULONG bytes) {
    const ULONG want = (bytes + 3u) & ~3u;
    if (want == 0) return NULL;

    for (SurfaceHeap* n = this; n; n = n->m_next) {
        if (n->m_used || n->m_size < want) continue;
        if (n->m_size > want) {
            SurfaceHeap* rest = new SurfaceHeap(n->m_size - want, n->m_address + want);
            if (!rest) return NULL;
            rest->m_isRoot = 0;
            rest->m_head   = this;
            rest->m_next   = n->m_next;
            n->m_next      = rest;
            n->m_size      = want;
        }
        n->m_used = 1;
        n->m_head = this;
        return n;
    }
    return NULL;
}

void SurfaceHeap::Free() {
    m_used = 0;
    SurfaceHeap* root = m_head ? m_head : this;
    for (SurfaceHeap* n = root; n; n = n->m_next) {
        while (n->m_next && !n->m_used && !n->m_next->m_used) {
            SurfaceHeap* dead = n->m_next;
            n->m_size += dead->m_size;
            n->m_next  = dead->m_next;
            delete dead;
        }
    }
}

ULONG SurfaceHeap::Available() {
    ULONG free_bytes = 0;
    for (SurfaceHeap* n = this; n; n = n->m_next) {
        if (!n->m_used) free_bytes += n->m_size;
    }
    return free_bytes;
}

GPE::GPE()
    : m_pPrimarySurface(NULL), m_pMode(NULL), m_nScreenWidth(0), m_nScreenHeight(0),
      m_hSurf(0) {
}

GPE::~GPE() {
    if (m_pPrimarySurface) {
        delete m_pPrimarySurface;
        m_pPrimarySurface = NULL;
    }
}

void CerfRequireExtent(int v, int who) {
    if (v > 0) return;
    CERF_LOG_X("cerf_guest: extent owner", (ULONG)who);
    CERF_LOG_X("cerf_guest: reported extent", (ULONG)v);
    CERF_FATAL("cerf_guest: surface reports no extent - halting");
}

void CerfRectClamp(RECTL* r, const RECTL* bound) {
    if (bound->left   > r->left)   r->left   = bound->left;
    if (bound->top    > r->top)    r->top    = bound->top;
    if (bound->right  < r->right)  r->right  = bound->right;
    if (bound->bottom < r->bottom) r->bottom = bound->bottom;
}

void CerfEffectiveClip(RECTL* out, const RECTL* clip, GPESurf* dst) {
    CerfRequireExtent(dst->Width(), kCerfExtentDstWidth);
    CerfRequireExtent(dst->Height(), kCerfExtentDstHeight);
    const LONG w = (LONG)dst->Width();
    const LONG h = (LONG)dst->Height();
    out->left   = 0;
    out->top    = 0;
    out->right  = w;
    out->bottom = h;
    if (clip) CerfRectClamp(out, clip);
}

static ColorConverter s_direct_color_converter;

void CerfUseDirectColorConversion(GPEBltParms* parms) {
    parms->pConvert        = &ColorConverter::Convert;
    parms->pColorConverter = &s_direct_color_converter;
}

void CerfColorRefsFromEntries(const PALETTEENTRY* table, ULONG count, ULONG* colorrefs) {
    ULONG i;
    for (i = 0; i < count; ++i)
        colorrefs[i] = (ULONG)table[i].peRed | ((ULONG)table[i].peGreen << 8) | ((ULONG)table[i].peBlue << 16);
}

void CerfAttachFormatPalette(GPESurf* surf, ULONG* palette, int entries, BOOL owned) {
    GPEFormat* format        = surf->FormatPtr();
    format->m_pPalette       = palette;
    format->m_PaletteEntries = entries;
    format->m_OwnsPalette    = owned;
}

void CerfDetachFormatPalette(GPESurf* surf) {
    GPEFormat* format = surf->FormatPtr();
    if (format->m_OwnsPalette && format->m_pPalette) delete[] format->m_pPalette;
    format->m_pPalette       = NULL;
    format->m_PaletteEntries = 0;
    format->m_OwnsPalette    = FALSE;
}

static bool CerfAttachDevicePalette(GPE* gpe, GPESurf* dst, ULONG colorrefs[256]) {
    PALETTEENTRY*  palette = NULL;
    unsigned short count   = 0;
    gpe->GetPalette(&palette, &count);
    if (!palette || count == 0 || dst->FormatPtr()->m_pPalette) return false;
    CerfColorRefsFromEntries(palette, count, colorrefs);
    CerfAttachFormatPalette(dst, colorrefs, (int)count, FALSE);
    return true;
}

static void CerfIndexedSourceLookup(GPEBltParms* parms, ULONG lookup[256]) {
    const GPEFormat* source = parms->pSrc->FormatPtr();
    if (parms->pDst->Format() == gpe16Bpp)
        CerfRealizeColorTable(PAL_BITFIELDS, 3, CerfRgbMasks(16), source->m_pPalette, (ULONG)source->m_PaletteEntries,
                              lookup);
    else
        CerfRealizeColorTable(PAL_BGR, 0, NULL, source->m_pPalette, (ULONG)source->m_PaletteEntries, lookup);
    parms->pLookup = lookup;
}

static void CerfPrepareFormatConversion(GPE* gpe, GPEBltParms* parms, ULONG colorrefs[256], bool* attached) {
    *attached = false;
    if (!parms->pSrc || parms->pSrc->Format() == parms->pDst->Format()) return;
    if (CerfEGPEFormatBpp(parms->pSrc->Format()) < 16) {
        if (CerfEGPEFormatBpp(parms->pDst->Format()) >= 16) CerfIndexedSourceLookup(parms, colorrefs);
        return;
    }
    CerfUseDirectColorConversion(parms);
    if (CerfEGPEFormatBpp(parms->pDst->Format()) < 16) *attached = CerfAttachDevicePalette(gpe, parms->pDst, colorrefs);
}

SCODE GPE::BltExpanded(GPESurf* pDst, GPESurf* pSrc, GPESurf* pPattern,
                       const RECT* prclDst, const RECT* prclSrc, ULONG solidColor,
                       ULONG bltFlags, ULONG rop4) {
    GPEBltParms parms;
    memset(&parms, 0, sizeof(parms));
    parms.pDst       = pDst;
    parms.pSrc       = pSrc;
    parms.pBrush     = pPattern;
    parms.prclDst    = (RECTL*)prclDst;
    parms.prclSrc    = (RECTL*)prclSrc;
    parms.solidColor = (COLOR)solidColor;
    parms.bltFlags   = bltFlags;
    parms.rop4       = (ROP4)rop4;
    parms.xPositive  = 1;
    parms.yPositive  = 1;
    parms.blendFunction.SourceConstantAlpha = 0xFF;

    ULONG colorrefs[256];
    bool  attached = false;
    CerfPrepareFormatConversion(this, &parms, colorrefs, &attached);
    SCODE sc = BltPrepare(&parms);
    if (SUCCEEDED(sc)) sc = (this->*parms.pBlt)(&parms);
    if (SUCCEEDED(sc)) sc = BltComplete(&parms);
    if (attached) CerfDetachFormatPalette(pDst);
    return sc;
}

SCODE GPE::SetPalette(const PALETTEENTRY*, unsigned short, unsigned short) {
    return S_OK;
}

SCODE GPE::GetPalette(PALETTEENTRY** ppPalette, unsigned short* pcEntries) {
    if (ppPalette) *ppPalette = NULL;
    if (pcEntries) *pcEntries = 0;
    return S_OK;
}

void GPE::SetVisibleSurface(GPESurf*, BOOL) {
}

ULONG GPE::GetGraphicsCaps() {
    return 0;
}

BOOL GPE::IsPaletteSettable() {
    return m_pMode && m_pMode->Bpp == 8;
}

BOOL GPE::GetScreenDimensions(GPEScreenProps*) {
    return FALSE;
}

ULONG GPE::DrvEscape(SURFOBJ*, ULONG, ULONG, PVOID, ULONG, PVOID) {
    return 0;
}

#define CERF_DDRAW_LCL_DRIVER_SLOT 0x10

void DDGPESurf::SetDDGPESurf(LPDDRAWI_DDRAWSURFACE_LCL lcl) {
    if (!lcl) return;
    *(ULONG_PTR*)((BYTE*)lcl + CERF_DDRAW_LCL_DRIVER_SLOT) = (ULONG_PTR)this;
}

DDGPESurf* DDGPESurf::GetDDGPESurf(LPDDRAWI_DDRAWSURFACE_LCL lcl) {
    if (!lcl) return NULL;
    return (DDGPESurf*)*(ULONG_PTR*)((BYTE*)lcl + CERF_DDRAW_LCL_DRIVER_SLOT);
}
