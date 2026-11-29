#include "cerf_wp7_gsl.h"
#include "cerf_coredll_proc.h"
#include "cerf_debug_log.h"

#define CERF_WP7_GSL_DEVICE_3D     1
#define CERF_WP7_GSL_TIMESTAMP_RET 3
#define CERF_WP7_GSL_FREE_ON_RET   2

typedef HMODULE (WINAPI* PFN_CerfLoadLibraryW)(LPCWSTR);
typedef FARPROC (WINAPI* PFN_CerfGetProcAddressW)(HMODULE, LPCWSTR);
typedef int   (*PFN_CerfGslLibraryOpen)(int);
typedef int   (*PFN_CerfGslDeviceOpen)(int, int);
typedef int   (*PFN_CerfGslMemoryAlloc)(int, DWORD, DWORD, CerfWp7GslMemory*);
typedef DWORD (*PFN_CerfGslReadTimestamp)(int, int);
typedef int   (*PFN_CerfGslFreeOnTimestamp)(int, CerfWp7GslMemory*, DWORD, int);

typedef struct {
    PFN_CerfGslMemoryAlloc     alloc;
    PFN_CerfGslReadTimestamp   read_timestamp;
    PFN_CerfGslFreeOnTimestamp free_on_timestamp;
    int                        device;
    BOOL                       open;
} CerfWp7Gsl;

static CerfWp7Gsl       s_gsl;
static CRITICAL_SECTION s_gsl_cs;
static BOOL             s_gsl_loaded;

void CerfWp7GslProcessAttach(void) {
    InitializeCriticalSection(&s_gsl_cs);
}

static FARPROC CerfWp7GslProc(PFN_CerfGetProcAddressW get_proc, HMODULE lib, LPCWSTR name) {
    FARPROC p = get_proc(lib, name);
    if (!p) CERF_FATAL("cerf_guest: libgsluser lacks a call the WP7 surface allocation needs - halting");
    return p;
}

static void CerfWp7GslLoad(void) {
    PFN_CerfLoadLibraryW    load     = (PFN_CerfLoadLibraryW)CerfCoredllProc(L"LoadLibraryW");
    PFN_CerfGetProcAddressW get_proc = (PFN_CerfGetProcAddressW)CerfCoredllProc(L"GetProcAddressW");
    HMODULE                 lib;
    PFN_CerfGslLibraryOpen  library_open;
    PFN_CerfGslDeviceOpen   device_open;
    if (!load || !get_proc) CERF_FATAL("cerf_guest: coredll lacks LoadLibraryW/GetProcAddressW - halting");
    lib = load(L"libgsluser.dll");
    if (!lib) CERF_FATAL("cerf_guest: WP7 libgsluser.dll did not load - halting");
    library_open               = (PFN_CerfGslLibraryOpen)CerfWp7GslProc(get_proc, lib, L"gsl_library_open");
    device_open                = (PFN_CerfGslDeviceOpen)CerfWp7GslProc(get_proc, lib, L"gsl_device_open");
    s_gsl.alloc                = (PFN_CerfGslMemoryAlloc)CerfWp7GslProc(get_proc, lib, L"gsl_memory_alloc");
    s_gsl.read_timestamp       = (PFN_CerfGslReadTimestamp)CerfWp7GslProc(get_proc, lib, L"gsl_cp_readtimestamp");
    s_gsl.free_on_timestamp    = (PFN_CerfGslFreeOnTimestamp)CerfWp7GslProc(get_proc, lib,
                                                                            L"gsl_cp_freememontimestamp");
    s_gsl.open = library_open(0) == 0;
    if (!s_gsl.open) {
        CERF_LOG("cerf_guest: WP7 gsl_library_open failed - no GPU surfaces");
        return;
    }
    s_gsl.device = device_open(CERF_WP7_GSL_DEVICE_3D, 0);
    CERF_LOG_X("cerf_guest: WP7 GSL device", (ULONG)s_gsl.device);
}

static BOOL CerfWp7GslReady(void) {
    EnterCriticalSection(&s_gsl_cs);
    if (!s_gsl_loaded) {
        CerfWp7GslLoad();
        s_gsl_loaded = TRUE;
    }
    LeaveCriticalSection(&s_gsl_cs);
    return s_gsl.open;
}

BOOL CerfWp7GslAlloc(DWORD bytes, DWORD flags, CerfWp7GslMemory* out) {
    memset(out, 0, sizeof(*out));
    if (!CerfWp7GslReady()) return FALSE;
    if (s_gsl.alloc(CERF_WP7_GSL_DEVICE_3D, bytes, flags, out) != 0) {
        CERF_LOG_X("cerf_guest: WP7 gsl_memory_alloc failed, bytes", bytes);
        return FALSE;
    }
    return TRUE;
}

void CerfWp7GslFree(CerfWp7GslMemory* mem) {
    const DWORD now = s_gsl.read_timestamp(s_gsl.device, CERF_WP7_GSL_TIMESTAMP_RET);
    s_gsl.free_on_timestamp(s_gsl.device, mem, now, CERF_WP7_GSL_FREE_ON_RET);
}
