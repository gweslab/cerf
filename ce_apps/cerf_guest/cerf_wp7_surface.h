#pragma once

#include <windows.h>
#include "include/cerf_gpe.h"

BOOL  CerfWp7GpuRgbFormat(EGPEFormat format);
SCODE CerfWp7AllocGpuSurface(GPESurf** ppSurf, int width, int height, int stride, ULONG bytes,
                             EGPEFormat format, DWORD gsl_flags);
