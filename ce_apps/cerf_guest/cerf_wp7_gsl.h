#pragma once

#include <windows.h>

#define CERF_WP7_GSL_SURFACE_FLAGS       0x000C0A00u
#define CERF_WP7_GSL_TILED_SURFACE_FLAGS 0x000D0A00u
#define CERF_WP7_GSL_CONTIGUOUS          0x20000000u

typedef struct {
    void* host;
    DWORD gpu;
    DWORD size;
    DWORD priv;
} CerfWp7GslMemory;

void CerfWp7GslProcessAttach(void);
BOOL CerfWp7GslAlloc(DWORD bytes, DWORD flags, CerfWp7GslMemory* out);
void CerfWp7GslFree(CerfWp7GslMemory* mem);
