#include "cerf_fs_driver.h"

#include <windows.h>

using namespace cerfcore::CerfVirt;

static void SetName(ServerPB* pb, PCWSTR name) {
    int n = lstrlenW(name);
    if (n > (int)kMaxLfn) n = (int)kMaxLfn;
    memcpy(pb->fLfn.fName, name, n * sizeof(WCHAR));
    pb->fLfn.fName[n] = 0;
    pb->fLfn.fNameLength = (unsigned short)(n * sizeof(WCHAR));
}

BOOL CerfFsCreateDirectoryW(CerfVol* vol, PCWSTR path, LPSECURITY_ATTRIBUTES sa) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    (void)vol; (void)sa;
    CerfFsLock();
    SetName(pb, path);
    e = CerfFsCall(pb, kServerMkDir);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsRemoveDirectoryW(CerfVol* vol, PCWSTR path) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    (void)vol;
    CerfFsLock();
    SetName(pb, path);
    e = CerfFsCall(pb, kServerRmDir);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsDeleteFileW(CerfVol* vol, PCWSTR name) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    (void)vol;
    CerfFsLock();
    SetName(pb, name);
    e = CerfFsCall(pb, kServerDelete);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsMoveFileW(CerfVol* vol, PCWSTR oldn, PCWSTR newn) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    int n2;
    (void)vol;
    CerfFsLock();
    SetName(pb, oldn);
    n2 = lstrlenW(newn);
    if (n2 > (int)kMaxLfn) n2 = (int)kMaxLfn;
    memcpy(pb->fLfn.fName2, newn, n2 * sizeof(WCHAR));
    pb->fLfn.fName2[n2] = 0;
    pb->fLfn.fName2Length = (unsigned short)(n2 * sizeof(WCHAR));
    e = CerfFsCall(pb, kServerRename);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsDeleteAndRenameFileW(CerfVol* vol, PCWSTR oldn, PCWSTR newn) {
    if (CerfFsDeleteFileW(vol, oldn))
        return CerfFsMoveFileW(vol, newn, oldn);
    return FALSE;
}

DWORD CerfFsGetFileAttributesW(CerfVol* vol, PCWSTR name) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    DWORD r = (DWORD)-1;
    (void)vol;
    CerfFsLock();
    pb->fIndex = -1;
    pb->fFindTransactionID = 0xFFFFFFFFu;
    SetName(pb, name);
    e = CerfFsCall(pb, kServerGetInfo);
    if (e == kErrorNoError) r = pb->fFileAttributes;
    CerfFsUnlock();
    if (r == (DWORD)-1) CerfFsResultToBool(e);
    return r;
}

BOOL CerfFsSetFileAttributesW(CerfVol* vol, PCWSTR name, DWORD attrs) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    (void)vol;
    CerfFsLock();
    SetName(pb, name);
    pb->fFileAttributes = (unsigned short)attrs;
    pb->fFileTimeDate = 0;
    e = CerfFsCall(pb, kServerSetAttributes);
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}

BOOL CerfFsGetDiskFreeSpaceW(CerfVol* vol, PCWSTR path, PDWORD pSectorsPerCluster,
                             PDWORD pBytesPerSector, PDWORD pFreeClusters,
                             PDWORD pClusters) {
    ServerPB* pb = CerfFsPb();
    unsigned long e;
    (void)vol; (void)path;
    CerfFsLock();
    e = CerfFsCall(pb, kServerGetSpace);
    if (e == kErrorNoError) {
        *pBytesPerSector    = 512;
        *pSectorsPerCluster = 64;
        *pFreeClusters      = pb->fSize;
        *pClusters          = pb->fPosition;
    }
    CerfFsUnlock();
    return CerfFsResultToBool(e);
}
