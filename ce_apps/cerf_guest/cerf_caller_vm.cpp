#include "cerf_caller_vm.h"

#include "cerf_coredll_proc.h"
#include "cerf_debug_log.h"

typedef DWORD  (WINAPI* PFN_CerfCallerVm)(void);
typedef LPVOID (WINAPI* PFN_CerfVirtualAllocEx)(HANDLE, LPVOID, DWORD, DWORD, DWORD);
typedef BOOL   (WINAPI* PFN_CerfVirtualCopyEx)(HANDLE, LPVOID, HANDLE, LPVOID, DWORD, DWORD);
typedef BOOL   (WINAPI* PFN_CerfVirtualFreeEx)(HANDLE, LPVOID, DWORD, DWORD);

typedef struct {
    PFN_CerfCallerVm       caller_vm;
    PFN_CerfVirtualAllocEx alloc;
    PFN_CerfVirtualCopyEx  copy;
    PFN_CerfVirtualFreeEx  release;
    BOOL                   resolved;
} CerfCallerVmApi;

static CerfCallerVmApi s_CallerVm;

static const CerfCallerVmApi* CerfCallerVm(void) {
    CerfCallerVmApi* api = &s_CallerVm;
    if (api->resolved) return api;
    api->caller_vm = (PFN_CerfCallerVm)CerfCoredllProc(L"GetCallerVMProcessId");
    api->alloc     = (PFN_CerfVirtualAllocEx)CerfCoredllProc(L"VirtualAllocEx");
    api->copy      = (PFN_CerfVirtualCopyEx)CerfCoredllProc(L"VirtualCopyEx");
    api->release   = (PFN_CerfVirtualFreeEx)CerfCoredllProc(L"VirtualFreeEx");
    if (!api->caller_vm || !api->alloc || !api->copy || !api->release)
        CERF_FATAL("cerf_guest: coredll lacks the caller address space calls - halting");
    api->resolved = TRUE;
    return api;
}

void* CerfCallerMapView(void* driver_va, ULONG bytes) {
    const CerfCallerVmApi* api    = CerfCallerVm();
    const HANDLE           caller = (HANDLE)api->caller_vm();
    LPVOID                 va     = api->alloc(caller, NULL, bytes, MEM_RESERVE, PAGE_NOACCESS);
    if (!va) return NULL;
    if (!api->copy(caller, va, GetCurrentProcess(), driver_va, bytes, PAGE_READWRITE | PAGE_NOCACHE)) {
        api->release(caller, va, 0, MEM_RELEASE);
        return NULL;
    }
    return va;
}

BOOL CerfCallerUnmapView(void* caller_va) {
    const CerfCallerVmApi* api = CerfCallerVm();
    return api->release((HANDLE)api->caller_vm(), caller_va, 0, MEM_RELEASE);
}
