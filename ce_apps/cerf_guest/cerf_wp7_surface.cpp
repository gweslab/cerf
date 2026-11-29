#include "cerf_wp7_surface.h"
#include "cerf_ddgpe.h"
#include "cerf_wp7_coredll.h"
#include "cerf_wp7_gsl.h"

class CerfWp7GpuSurf : public DDGPESurf {
public:
    CerfWp7GpuSurf(int width, int height, int stride, EGPEFormat format, const CerfWp7GslMemory& mem,
                   ULONG pa, ULONG bytes)
        : DDGPESurf(width, height, mem.host, stride, format, CerfFormatToDDGPE(format)), m_mem(mem) {
        m_fInVideoMemory = TRUE;
        SetPhysicalMemory(pa, bytes);
    }
    virtual ~CerfWp7GpuSurf() { CerfWp7GslFree(&m_mem); }
    virtual ULONG GpuAddress() const { return m_mem.gpu; }

private:
    CerfWp7GslMemory m_mem;
};

BOOL CerfWp7GpuRgbFormat(EGPEFormat format) {
    return format == gpe16Bpp || format == gpe24Bpp || format == gpe32Bpp;
}

SCODE CerfWp7AllocGpuSurface(GPESurf** ppSurf, int width, int height, int stride, ULONG bytes,
                             EGPEFormat format, DWORD gsl_flags) {
    CerfWp7GslMemory mem;
    *ppSurf = NULL;
    if (!CerfWp7GslAlloc(bytes, gsl_flags, &mem)) return E_OUTOFMEMORY;
    const ULONG pa = (gsl_flags & CERF_WP7_GSL_CONTIGUOUS) ? CerfWp7FirstPagePa(mem.host) : 0u;
    CerfWp7GpuSurf* s = new CerfWp7GpuSurf(width, height, stride, format, mem, pa, bytes);
    if (!s) {
        CerfWp7GslFree(&mem);
        return E_OUTOFMEMORY;
    }
    *ppSurf = s;
    return S_OK;
}
