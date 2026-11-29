#include "cerf_coredll_proc.h"
#include "cerf_fs_driver.h"
#include "cerf_os_version.h"
#include "cerf_regs_map.h"

#include <windows.h>
#include <pkfuncs.h>

#include "cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h"

using namespace cerfcore::CerfVirt;

#define AFS_VERSION        0x00000004
#define AFS_VERSION_LEGACY 0x00000003
#define HT_FILE        7
#define HT_FIND        8
#define HT_AFSVOLUME   16
#define OID_FIRST_AFS  0

extern "C" {
int  RegisterAFSName(LPCWSTR pName);
BOOL DeregisterAFS(int index);
BOOL DeregisterAFSName(int index);
}

typedef BOOL (*PFN_RegisterAFS)(int, HANDLE, DWORD, DWORD, DWORD);
typedef BOOL (*PFN_SetHandleOwner)(HANDLE, HANDLE);

static PFN_SetHandleOwner CerfSetHandleOwner(void) {
    static BOOL               resolved = FALSE;
    static PFN_SetHandleOwner proc     = NULL;
    if (!resolved) {
        proc     = (PFN_SetHandleOwner)CerfCoredllProc(L"SetHandleOwner");
        resolved = TRUE;
    }
    return proc;
}

static BOOL CerfRegisterAFS(int iAFS, HANDLE hApi, DWORD ctx) {
    PFN_RegisterAFS ex;
    PFN_RegisterAFS reg;
    ex = (PFN_RegisterAFS)CerfCoredllProc(L"RegisterAFSEx");
    if (ex) {
        if (ex(iAFS, hApi, ctx, AFS_VERSION, 0)) return TRUE;
        if (ex(iAFS, hApi, ctx, AFS_VERSION_LEGACY, 0)) {
            CERF_LOG("cerf_guest: foldershare AFS registered at legacy version");
            return TRUE;
        }
        return FALSE;
    }
    reg = (PFN_RegisterAFS)CerfCoredllProc(L"RegisterAFS");
    if (reg) {
        if (reg(iAFS, hApi, ctx, AFS_VERSION, 0)) return TRUE;
        if (reg(iAFS, hApi, ctx, AFS_VERSION_LEGACY, 0)) {
            CERF_LOG("cerf_guest: foldershare AFS registered at legacy version");
            return TRUE;
        }
    }
    return FALSE;
}

#define CERF_AFS_METHODS       24
#define CERF_AFS_BASE_METHODS  17
#define CERF_AFS_FFCN_METHODS  22
#define CERF_AFS_FFCN          17
#define CERF_FILE_METHODS      14
#define CERF_FIND_METHODS      3

typedef struct {
    HANDLE           hAFSAPI;
    CerfVol          vol;
    ServerPB*  pb;
    unsigned char*   iobuf;
    CRITICAL_SECTION cs;
    BOOL             inited;
    SHELLFILECHANGEFUNC_t notify;
    HANDLE           hFileApi;
    HANDLE           hFindApi;
    USHORT           afsCount;
    BOOL             seekTakesOffset;
} CerfAfsState;

static CerfAfsState s_afs_state;

static CerfAfsState* Afs(void) { return &s_afs_state; }

HANDLE CerfFsFileApi(void) { return Afs()->hFileApi; }
BOOL   CerfFsSeekTakesOffset(void) { return Afs()->seekTakesOffset; }
HANDLE CerfFsFindApi(void) { return Afs()->hFindApi; }

ServerPB* CerfFsPb(void)    { return Afs()->pb; }
unsigned char*  CerfFsIoBuf(void) { return Afs()->iobuf; }
void CerfFsLock(void)   { EnterCriticalSection(&Afs()->cs); }
void CerfFsUnlock(void) { LeaveCriticalSection(&Afs()->cs); }

int CerfFsResultToBool(unsigned long result) {
    if (result == kErrorNoError) return 1;
    if (result == kErrorDiskFull) result = ERROR_DISK_FULL;
    SetLastError(result);
    return 0;
}

BOOL CerfFsCloseVolume(CerfVol* vol)               { (void)vol; return TRUE; }

BOOL CerfFsCloseAllFiles(CerfVol* vol, HANDLE hProc) { (void)vol; (void)hProc; return TRUE; }
void CerfFsNotify(CerfVol* vol, DWORD dwFlags)     { (void)vol; (void)dwFlags; }
BOOL CerfFsRegisterFileSystemFunction(CerfVol* vol, SHELLFILECHANGEFUNC_t pfn) {
    (void)vol; Afs()->notify = pfn; return TRUE;
}

static BOOL CerfFsAfsReserved10(CerfVol* vol) {
    (void)vol;
    CERF_LOG("cerf_guest: AFS method 10 called");
    return FALSE;
}
static BOOL CerfFsAfsOidGetInfo(CerfVol* vol, DWORD oid, void* pInfo) {
    (void)vol; (void)pInfo;
    CERF_LOG_X("cerf_guest: AFS OidGetInfo oid", oid);
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static BOOL CerfFsAfsNotSupported(CerfVol* vol) {
    (void)vol;
    CERF_LOG("cerf_guest: AFS not-supported method called");
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static const PFNVOID g_afsMethods[CERF_AFS_METHODS] = {
    (PFNVOID)CerfFsCloseVolume,
    (PFNVOID)NULL,
    (PFNVOID)CerfFsCreateDirectoryW,
    (PFNVOID)CerfFsRemoveDirectoryW,
    (PFNVOID)CerfFsGetFileAttributesW,
    (PFNVOID)CerfFsSetFileAttributesW,
    (PFNVOID)CerfFsCreateFileW,
    (PFNVOID)CerfFsDeleteFileW,
    (PFNVOID)CerfFsMoveFileW,
    (PFNVOID)CerfFsFindFirstFileW,
    (PFNVOID)CerfFsAfsReserved10,
    (PFNVOID)CerfFsAfsOidGetInfo,
    (PFNVOID)CerfFsDeleteAndRenameFileW,
    (PFNVOID)CerfFsCloseAllFiles,
    (PFNVOID)CerfFsGetDiskFreeSpaceW,
    (PFNVOID)CerfFsNotify,
    (PFNVOID)CerfFsRegisterFileSystemFunction,
    (PFNVOID)CerfFsFindFirstChangeNotificationW,
    (PFNVOID)NULL,
    (PFNVOID)NULL,
    (PFNVOID)NULL,
    (PFNVOID)CerfFsAfsNotSupported,
    (PFNVOID)CerfFsAfsNotSupported,
    (PFNVOID)CerfFsAfsNotSupported,
};

static const PFNVOID g_fileMethods[CERF_FILE_METHODS] = {
    (PFNVOID)CerfFsCloseFile,
    (PFNVOID)NULL,
    (PFNVOID)CerfFsReadFile,
    (PFNVOID)CerfFsWriteFile,
    (PFNVOID)CerfFsGetFileSize,
    (PFNVOID)CerfFsSetFilePointer,
    (PFNVOID)CerfFsGetFileInformationByHandle,
    (PFNVOID)CerfFsFlushFileBuffers,
    (PFNVOID)CerfFsGetFileTime,
    (PFNVOID)CerfFsSetFileTime,
    (PFNVOID)CerfFsSetEndOfFile,
    (PFNVOID)CerfFsFileIoControl,
    (PFNVOID)CerfFsReadFileWithSeek,
    (PFNVOID)CerfFsWriteFileWithSeek,
};

static const PFNVOID g_findMethods[CERF_FIND_METHODS] = {
    (PFNVOID)CerfFsFindClose,
    (PFNVOID)NULL,
    (PFNVOID)CerfFsFindNextFileW,
};

static const DWORD g_afsSig32[CERF_AFS_METHODS] = {
    0x000, 0x000, 0x014, 0x004, 0x004, 0x004, 0x410, 0x004,
    0x014, 0x050, 0x000, 0x010, 0x014, 0x000, 0x554, 0x000, 0x000,
    0x010,
    0x000, 0x000, 0x000,
    0x5110,
    0x000, 0x000,
};
static const DWORD g_fileSig32[CERF_FILE_METHODS] = {
    0x000, 0x000, 0x144, 0x144, 0x004, 0x010, 0x004, 0x000,
    0x054, 0x054, 0x000, 0x5110, 0x144, 0x144,
};
static const DWORD g_findSig32[CERF_FIND_METHODS] = {
    0x000, 0x000, 0x004,
};

static const ULONGLONG g_afsSig64[CERF_AFS_METHODS] = {
    FNSIG1(DW),
    FNSIG1(DW),
    FNSIG5(DW, I_WSTR, I_WSTR, I_PTR, DW),
    FNSIG2(DW, I_WSTR),
    FNSIG2(DW, I_WSTR),
    FNSIG3(DW, I_WSTR, DW),
    FNSIG11(DW, DW, I_WSTR, DW, DW, PTR, DW, DW, DW, I_PTR, DW),
    FNSIG2(DW, I_WSTR),
    FNSIG3(DW, I_WSTR, I_WSTR),
    FNSIG5(DW, DW, I_WSTR, IO_PTR, DW),
    FNSIG0(),
    FNSIG0(),
    FNSIG3(DW, I_WSTR, I_WSTR),
    FNSIG2(DW, DW),
    FNSIG6(DW, I_WSTR, O_PDW, O_PDW, O_PDW, O_PDW),
    FNSIG2(DW, DW),
    FNSIG2(DW, DW),
    FNSIG5(DW, DW, I_WSTR, DW, DW),
    FNSIG0(),
    FNSIG0(),
    FNSIG0(),
    FNSIG9(DW, DW, DW, IO_PTR, DW, IO_PTR, DW, O_PDW, IO_PDW),
    FNSIG5(DW, I_WSTR, DW, I_PTR, DW),
    FNSIG6(DW, I_WSTR, DW, O_PTR, DW, O_PDW),
};

static const ULONGLONG g_fileSig64[CERF_FILE_METHODS] = {
    FNSIG1(DW),
    FNSIG0(),
    FNSIG5(DW, O_PTR, DW, O_PDW, IO_PDW),
    FNSIG5(DW, I_PTR, DW, O_PDW, IO_PDW),
    FNSIG2(DW, O_PDW),
    FNSIG4(DW, DW, IO_PDW, DW),
    FNSIG3(DW, O_PTR, DW),
    FNSIG1(DW),
    FNSIG4(DW, O_PI64, O_PI64, O_PI64),
    FNSIG4(DW, IO_PI64, IO_PI64, IO_PI64),
    FNSIG1(DW),
    FNSIG8(DW, DW, IO_PTR, DW, IO_PTR, DW, O_PDW, IO_PDW),
    FNSIG7(DW, O_PTR, DW, O_PDW, IO_PDW, DW, DW),
    FNSIG7(DW, I_PTR, DW, O_PDW, IO_PDW, DW, DW),
};
static const ULONGLONG g_findSig64[CERF_FIND_METHODS] = {
    FNSIG1(DW),
    FNSIG0(),
    FNSIG2(DW, PTR),
};

typedef BOOL   (*PFN_RegisterDirectMethods)(HANDLE, const PFNVOID*);

static BOOL CerfCreateApiSets(void) {
    CerfAfsState* af = Afs();
    const ULONG os_major = CerfOsMajor();
    BOOL wide;
    BOOL ffcn;
    PFN_CreateAPISet pCreateAPISet = (PFN_CreateAPISet)CerfCoredllProc(L"CreateAPISet");
    if (!pCreateAPISet) {
        CERF_LOG("cerf_guest: foldershare CreateAPISet unresolved");
        return FALSE;
    }

    wide = (os_major >= 6);

    /* smartbook_g138_ce4_2 coredll.dll 0x3F7C460 AFS_FindFirstChangeNotificationW:
       traps AFS method 17 (0xF0010044), the highest AFS stub in that coredll. */
    ffcn = !wide && CerfCoredllProc(L"AFS_FindFirstChangeNotificationW") != NULL;
    af->afsCount = ffcn ? CERF_AFS_FFCN_METHODS : CERF_AFS_BASE_METHODS;
    CERF_LOG_X("cerf_guest: foldershare AFS method count", af->afsCount);
    af->seekTakesOffset = CerfCoredllProc(L"ReadFileWithSeek") != NULL;
    CERF_LOG_X("cerf_guest: foldershare seek read takes offset", af->seekTakesOffset);

    if (wide) {
        af->hAFSAPI  = pCreateAPISet("CFSV", af->afsCount,      g_afsMethods,  g_afsSig64);
        af->hFileApi = pCreateAPISet("CFSF", CERF_FILE_METHODS, g_fileMethods, g_fileSig64);
        af->hFindApi = pCreateAPISet("CFSS", CERF_FIND_METHODS, g_findMethods, g_findSig64);
    } else {
        af->hAFSAPI  = pCreateAPISet("CFSV", af->afsCount,      g_afsMethods,  (const ULONGLONG*)g_afsSig32);
        af->hFileApi = pCreateAPISet("CFSF", CERF_FILE_METHODS, g_fileMethods, (const ULONGLONG*)g_fileSig32);
        af->hFindApi = pCreateAPISet("CFSS", CERF_FIND_METHODS, g_findMethods, (const ULONGLONG*)g_findSig32);
    }
    if (!af->hAFSAPI || !af->hFileApi || !af->hFindApi) {
        CERF_LOG("cerf_guest: foldershare CreateAPISet FAILED");
        return FALSE;
    }
    CERF_LOG_X("cerf_guest: CFSV(AFS) apiset handle", (DWORD)af->hAFSAPI);
    CERF_LOG_X("cerf_guest: CFSF(file) apiset handle", (DWORD)af->hFileApi);
    CERF_LOG_X("cerf_guest: CFSS(find) apiset handle", (DWORD)af->hFindApi);

    CERF_LOG_X("cerf_guest: RegisterAPISet HT_FILE ok",
               RegisterAPISet(af->hFileApi, HT_FILE | REGISTER_APISET_TYPE));
    CERF_LOG_X("cerf_guest: RegisterAPISet HT_FIND ok",
               RegisterAPISet(af->hFindApi, HT_FIND | REGISTER_APISET_TYPE));

    if (os_major >= 6) {
        PFN_RegisterDirectMethods pRDM =
            (PFN_RegisterDirectMethods)CerfCoredllProc(L"RegisterDirectMethods");
        if (pRDM) {
            CERF_LOG_X("cerf_guest: RegisterAPISet HT_AFSVOLUME ok",
                       RegisterAPISet(af->hAFSAPI, HT_AFSVOLUME | REGISTER_APISET_TYPE));
            CERF_LOG_X("cerf_guest: RegisterDirectMethods AFS ok",  pRDM(af->hAFSAPI, g_afsMethods));
            CERF_LOG_X("cerf_guest: RegisterDirectMethods file ok", pRDM(af->hFileApi, g_fileMethods));
        }
    }
    return TRUE;
}

HANDLE CerfFsMakeHandle(HANDLE apiSet, void* ctx, HANDLE hProc) {
    HANDLE h = CreateAPIHandle(apiSet, ctx);
    if (!h) return INVALID_HANDLE_VALUE;
    if (hProc == NULL) {
        PFN_SetHandleOwner set_owner = CerfSetHandleOwner();
        hProc = GetCurrentProcess();
        if (hProc && set_owner) set_owner(h, hProc);
    }
    return h;
}

static void CerfReadMountName(volatile ULONG* ch, WCHAR* out, int cap) {
    const volatile unsigned short* name =
        (const volatile unsigned short*)((volatile BYTE*)ch + kFsMountPoint);
    int i;
    for (i = 0; i < cap - 1; ++i) {
        WCHAR c = (WCHAR)name[i];
        if (!c) break;
        out[i] = c;
    }
    out[i] = 0;
}

static BOOL CerfBindSlot(int iAFS) {
    CerfAfsState* af = Afs();
    if (!CerfRegisterAFS(iAFS, af->hAFSAPI, (DWORD)&af->vol)) return FALSE;
    af->vol.iAFS = iAFS;
    CERF_LOG_X("cerf_guest: foldershare mounted iAFS", iAFS);
    return TRUE;
}

static void CerfMount(volatile ULONG* ch) {
    WCHAR base[kFsMountPointMaxWchars], cand[kFsMountPointMaxWchars + 2];
    const WCHAR* n;
    int blen, iAFS, suffix;
    if (Afs()->vol.iAFS != -1) return;
    CerfReadMountName(ch, base, kFsMountPointMaxWchars);
    n = base;
    if (*n == L'\\' || *n == L'/') ++n;
    if (!*n) return;

    SetLastError(0);
    iAFS = RegisterAFSName(n);
    CERF_LOG_X("cerf_guest: foldershare RegisterAFSName base rc", (ULONG)iAFS);
    CERF_LOG_X("cerf_guest: foldershare RegisterAFSName base lasterr",
               GetLastError());
    if (iAFS != -1 && GetLastError() == 0) {
        if (CerfBindSlot(iAFS)) return;
        DeregisterAFSName(iAFS);
        return;
    }
    blen = lstrlenW(n);
    if (blen > (int)kFsMountPointMaxWchars) blen = (int)kFsMountPointMaxWchars;
    memcpy(cand, n, blen * sizeof(WCHAR));
    for (suffix = 2; suffix <= 9; ++suffix) {
        cand[blen] = (WCHAR)(L'0' + suffix);
        cand[blen + 1] = 0;
        SetLastError(0);
        iAFS = RegisterAFSName(cand);
        CERF_LOG_X("cerf_guest: foldershare suffix candidate", (ULONG)suffix);
        CERF_LOG_X("cerf_guest: foldershare suffix rc", (ULONG)iAFS);
        CERF_LOG_X("cerf_guest: foldershare suffix lasterr", GetLastError());
        if (iAFS != -1 && GetLastError() == 0) {
            if (CerfBindSlot(iAFS)) return;
            DeregisterAFSName(iAFS);
        }
    }
    if (CerfBindSlot(OID_FIRST_AFS)) return;
    CERF_LOG("cerf_guest: foldershare mount FAILED (no AFS slot accepted "
             "the volume)");
}

static void CerfUnmount(void) {
    CerfAfsState* af = Afs();
    if (af->vol.iAFS == -1) return;
    DeregisterAFS(af->vol.iAFS);
    if (af->vol.iAFS > OID_FIRST_AFS)
        DeregisterAFSName(af->vol.iAFS);
    CERF_LOG_X("cerf_guest: foldershare unmounted iAFS", af->vol.iAFS);
    af->vol.iAFS = -1;
}

static DWORD WINAPI CerfFsMountThread(LPVOID unused) {
    volatile ULONG* ch = CerfFsMapChannel();
    DWORD last_gen = 0xFFFFFFFFu;
    (void)unused;
    if (!ch) {
        CERF_LOG("cerf_guest: foldershare mount-thread no channel");
        return 0;
    }
    CERF_LOG("cerf_guest: foldershare mount-thread running");
    ch[kFsGuestReady / 4] = 1u;
    for (;;) {
        DWORD gen = ch[kFsGeneration / 4];
        if (gen != last_gen) {
            last_gen = gen;

            CerfUnmount();
            if (ch[kFsEnabled / 4]) CerfMount(ch);
        }
        Sleep(1000);
    }
}

void CerfFsAfsInit(void) {
    CerfAfsState* af = Afs();
    HANDLE t;
    if (af->inited) return;
    af->inited   = TRUE;
    af->vol.iAFS = -1;

    InitializeCriticalSection(&af->cs);
    {
        unsigned char* base = (unsigned char*)CerfMapRegsPage(
            g_CerfVirtBase + cerfcore::CerfVirt::kFsStageOffset, cerfcore::CerfVirt::kFsStageSize);
        if (!base) {
            CERF_LOG("cerf_guest: foldershare stage map FAILED");
            return;
        }
        af->pb    = (ServerPB*)(base + cerfcore::CerfVirt::kFsStagePbOff);
        af->iobuf = base + cerfcore::CerfVirt::kFsStageIoOff;
    }
    memset(af->pb, 0, sizeof(*af->pb));
    af->pb->fStructureSize = sizeof(*af->pb);

    if (!CerfCreateApiSets()) return;
    if (af->afsCount > CERF_AFS_FFCN) CerfFsNotifyInit();

    t = CreateThread(NULL, 0, CerfFsMountThread, NULL, 0, NULL);
    if (t) CloseHandle(t);
    CERF_LOG("cerf_guest: foldershare AFS init complete");
}

