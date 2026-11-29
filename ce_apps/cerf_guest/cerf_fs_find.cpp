#include "cerf_fs_driver.h"

#include <windows.h>

using namespace cerfcore::CerfVirt;

static void HostFindClose(unsigned long tid) {
    ServerPB* pb = CerfFsPb();
    pb->fFindTransactionID = tid;
    CerfFsCall(pb, kServerFindClose);
}

static void FillFindData(WIN32_FIND_DATAW* fd, ServerPB* pb) {
    int n;
    memset(fd, 0, sizeof(*fd));
    fd->dwFileAttributes = pb->fFileAttributes;
    CerfFsDosToFiletime(pb->fFileCreateTimeDate, &fd->ftCreationTime);
    CerfFsDosToFiletime(pb->fFileTimeDate, &fd->ftLastWriteTime);
    fd->ftLastAccessTime = fd->ftLastWriteTime;
    fd->nFileSizeLow = pb->fSize;
    /* devemu_wm5 nk.exe 0x8009A12C OpenExe: oe.bIsOID =
       GetFileInformationByHandle(hf, &bhfi) && bhfi.dwOID != 0xFFFFFFFF. */
    fd->dwOID = (DWORD)-1;
    n = pb->fLfn.fNameLength / sizeof(WCHAR);
    if (n > MAX_PATH - 1) n = MAX_PATH - 1;
    memcpy(fd->cFileName, pb->fLfn.fName, n * sizeof(WCHAR));
    fd->cFileName[n] = 0;
}

HANDLE CerfFsFindFirstFileW(CerfVol* vol, HANDLE hProc, PCWSTR spec,
                            PWIN32_FIND_DATAW fd) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    HANDLE h = INVALID_HANDLE_VALUE;
    CerfFind* sc;
    int n;
    (void)vol;

    sc = (CerfFind*)LocalAlloc(LPTR, sizeof(CerfFind));
    if (!sc) {
        CerfFsResultToBool(ERROR_OUTOFMEMORY);
        return INVALID_HANDLE_VALUE;
    }
    sc->tid = (unsigned long)sc;

    CerfFsLock();
    pb->fIndex = 0;
    pb->fFindTransactionID = sc->tid;
    n = lstrlenW(spec);
    if (n > (int)kMaxLfn) n = (int)kMaxLfn;
    memcpy(pb->fLfn.fName, spec, n * sizeof(WCHAR));
    pb->fLfn.fName[n] = 0;
    pb->fLfn.fNameLength = (unsigned short)(n * sizeof(WCHAR));

    e = CerfFsCall(pb, kServerGetInfo);
    if (e == kErrorNoError) {
        FillFindData(fd, pb);
        h = CerfFsMakeHandle(CerfFsFindApi(), sc, hProc);
        if (h == INVALID_HANDLE_VALUE) {
            HostFindClose(sc->tid);
            e = ERROR_OUTOFMEMORY;
        }
    }
    CerfFsUnlock();
    if (h == INVALID_HANDLE_VALUE) {
        LocalFree(sc);
        CerfFsResultToBool(e);
    }
    return h;
}

BOOL CerfFsFindNextFileW(CerfFind* s, PWIN32_FIND_DATAW fd) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    CerfFsLock();
    pb->fIndex = 1;
    pb->fFindTransactionID = s->tid;
    e = CerfFsCall(pb, kServerGetInfo);
    if (e == kErrorNoError) FillFindData(fd, pb);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsFindClose(CerfFind* s) {
    CerfFsLock();
    HostFindClose(s->tid);
    CerfFsUnlock();
    LocalFree(s);
    return TRUE;
}
