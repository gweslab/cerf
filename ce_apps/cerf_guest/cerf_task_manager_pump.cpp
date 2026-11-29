#include <windows.h>
#include <tlhelp32.h>

#include "cerf_regs_map.h"
#include "cerf_gwes_ready.h"
#include "cerf_shell_watch.h"
#include "cerf_toolhelp.h"
#include "cerf_process_spawn.h"
#include "cerf_task_manager_pump.h"

#include "cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h"
#include "cerfcore/peripherals/cerf_virt/cerf_virt_task_manager_regs.h"

#define CERF_TM_EVENT_RESET  2u
#define CERF_TM_EVENT_SET    3u
#define CERF_TM_TITLE_TIMEOUT_MS 250u

using namespace cerfcore::CerfVirt;

typedef struct {
    volatile ULONG* regs;

    HANDLE        wt_req;
    HANDLE        wt_done;
    volatile HWND wt_hwnd;
    WCHAR         wt_text[kTmWindowTitleWchars];
    volatile LONG wt_busy;

    BOOL  dead;
    BOOL  ready;
    BOOL  reported;
    ULONG last_gen;

    volatile LONG busy;
    ULONG         job_gen;
    ULONG         job_code;
    ULONG         job_pid;
} CerfTmState;

static CerfTmState s_tm;

static CerfTmState* Tm(void) { return &s_tm; }

static void CerfTmRespond(CerfTmState* tm, DWORD gen, DWORD status, DWORD err,
                          DWORD count, DWORD total) {
    tm->regs[kTmRespCmdGen / 4] = gen;
    tm->regs[kTmRespStatus / 4] = status;
    tm->regs[kTmRespErr / 4]    = err;
    tm->regs[kTmRespCount / 4]  = count;
    tm->regs[kTmRespTotal / 4]  = total;
    tm->regs[kTmRespKick / 4]   = 1;
}

static void CerfTmSendRecord(CerfTmState* tm, const ULONG* words, DWORD count,
                             DWORD index) {
    DWORD i;
    for (i = 0; i < count; ++i)
        tm->regs[(kTmRecData + i * 4) / 4] = words[i];
    tm->regs[kTmRecIndex / 4] = index;
    tm->regs[kTmRecKick / 4]  = 1;
}

static void CerfTmDoList(CerfTmState* tm, DWORD gen) {
    PROCESSENTRY32 pe;
    TaskManagerProcRecord rec;
    HANDLE snap;
    DWORD count = 0, total = 0;
    BOOL ok;

    if (!CerfToolhelpReady()) {
        CerfTmRespond(tm, gen, 0, ERROR_NOT_SUPPORTED, 0, 0);
        return;
    }
    snap = CerfToolhelpSnapshotProcesses();
    if (snap == INVALID_HANDLE_VALUE) {
        CerfTmRespond(tm, gen, 0, GetLastError(), 0, 0);
        return;
    }

    pe.dwSize = sizeof(pe);
    ok = CerfToolhelpProcessFirst(snap, &pe);
    while (ok) {
        total++;
        if (count < kTmMaxProcRecords) {
            DWORD i;
            rec.pid           = pe.th32ProcessID;
            rec.parent_pid    = pe.th32ParentProcessID;
            rec.thread_count  = pe.cntThreads;
            rec.base_priority = pe.pcPriClassBase;
            rec.mem_base      = pe.th32MemoryBase;
            for (i = 0; i < kTmProcNameWchars - 1 && pe.szExeFile[i]; ++i)
                rec.name[i] = (uint16_t)pe.szExeFile[i];
            for (; i < kTmProcNameWchars; ++i)
                rec.name[i] = 0;
            CerfTmSendRecord(tm, (const ULONG*)&rec, sizeof(rec) / 4, count);
            count++;
        }
        pe.dwSize = sizeof(pe);
        ok = CerfToolhelpProcessNext(snap, &pe);
    }
    CerfToolhelpCloseSnapshot(snap);
    CerfTmRespond(tm, gen, 1, 0, count, total);
}

static void CerfTmDoKill(CerfTmState* tm, DWORD gen, DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    BOOL ok;
    DWORD err;
    if (!h) {
        CerfTmRespond(tm, gen, 0, GetLastError(), 0, 0);
        return;
    }
    ok  = TerminateProcess(h, 0);
    err = ok ? 0 : GetLastError();
    CloseHandle(h);
    CerfTmRespond(tm, gen, ok ? 1u : 0u, err, 0, 0);
}

static void CerfTmDoSwitchTo(CerfTmState* tm, DWORD gen, DWORD pid) {
    HWND visible = NULL, any = NULL, target;
    DWORD seen = 0;
    HWND w = GetForegroundWindow();
    CERF_LOG_X("cerf_guest: tmpump switch target pid", pid);
    CERF_LOG_X("cerf_guest: tmpump switch fg hwnd", (DWORD)w);
    if (w) w = GetWindow(w, GW_HWNDFIRST);
    for (; w; w = GetWindow(w, GW_HWNDNEXT)) {
        DWORD wpid = 0;
        GetWindowThreadProcessId(w, &wpid);
        seen++;
        if (wpid != pid) continue;
        if (!any) any = w;
        if (IsWindowVisible(w)) {
            visible = w;
            break;
        }
    }
    CERF_LOG_X("cerf_guest: tmpump switch walk seen", seen);
    target = visible ? visible : any;
    if (!target) {
        CerfTmRespond(tm, gen, 0, ERROR_NOT_FOUND, 0, 0);
        return;
    }
    SetForegroundWindow(target);
    CerfTmRespond(tm, gen, 1, 0, 0, 0);
}

static DWORD WINAPI CerfTmTitleWorker(LPVOID param) {
    CerfTmState* tm = (CerfTmState*)param;
    for (;;) {
        HWND  h;
        WCHAR local[kTmWindowTitleWchars];
        DWORD i;
        WaitForSingleObject(tm->wt_req, INFINITE);
        h = tm->wt_hwnd;
        for (i = 0; i < kTmWindowTitleWchars; ++i) local[i] = 0;
        GetWindowTextW(h, local, kTmWindowTitleWchars);
        for (i = 0; i < kTmWindowTitleWchars; ++i) tm->wt_text[i] = local[i];
        EventModify(tm->wt_done, CERF_TM_EVENT_SET);
    }
}

static void CerfTmStartTitleWorker(CerfTmState* tm) {
    HANDLE t;
    tm->wt_req  = CreateEventW(NULL, FALSE, FALSE, NULL);
    tm->wt_done = CreateEventW(NULL, TRUE,  FALSE, NULL);
    if (!tm->wt_req || !tm->wt_done) { tm->wt_req = NULL; tm->wt_done = NULL; return; }
    t = CreateThread(NULL, 0, CerfTmTitleWorker, tm, 0, NULL);
    if (t) CloseHandle(t);
}

static void CerfTmFetchTitle(CerfTmState* tm, HWND h, uint16_t* out, DWORD cch) {
    DWORD i;
    if (cch) out[0] = 0;
    if (!tm->wt_req || !tm->wt_done) return;
    if (tm->wt_busy) {
        if (WaitForSingleObject(tm->wt_done, 0) != WAIT_OBJECT_0) return;
        tm->wt_busy = 0;
    }
    tm->wt_hwnd = h;
    tm->wt_busy = 1;
    EventModify(tm->wt_done, CERF_TM_EVENT_RESET);
    EventModify(tm->wt_req,  CERF_TM_EVENT_SET);
    if (WaitForSingleObject(tm->wt_done, CERF_TM_TITLE_TIMEOUT_MS) == WAIT_OBJECT_0) {
        for (i = 0; i + 1 < cch && i < kTmWindowTitleWchars; ++i) out[i] = (uint16_t)tm->wt_text[i];
        out[i] = 0;
        tm->wt_busy = 0;
    }
}

static void CerfTmDoListWindows(CerfTmState* tm, DWORD gen) {
    TaskManagerWindowRecord rec;
    HWND  w = GetForegroundWindow();
    DWORD count = 0, total = 0;
    if (w) w = GetWindow(w, GW_HWNDFIRST);
    for (; w; w = GetWindow(w, GW_HWNDNEXT)) {
        DWORD pid = 0, tid, i;
        total++;
        if (count >= kTmMaxProcRecords) continue;
        tid           = GetWindowThreadProcessId(w, &pid);
        rec.hwnd      = (DWORD)w;
        rec.pid       = pid;
        rec.thread_id = tid;
        rec.flags     = IsWindowVisible(w) ? kTmWinFlagVisible : 0;
        for (i = 0; i < kTmWindowTitleWchars; ++i) rec.title[i] = 0;
        CerfTmFetchTitle(tm, w, rec.title, kTmWindowTitleWchars);
        CerfTmSendRecord(tm, (const ULONG*)&rec, sizeof(rec) / 4, count);
        count++;
    }
    CerfTmRespond(tm, gen, 1, 0, count, total);
}

static void CerfTmDoSwitchToWin(CerfTmState* tm, DWORD gen, DWORD hwnd) {
    HWND w = (HWND)hwnd;
    if (!w || !IsWindow(w)) {
        CerfTmRespond(tm, gen, 0, ERROR_NOT_FOUND, 0, 0);
        return;
    }
    SetForegroundWindow(w);
    CerfTmRespond(tm, gen, 1, 0, 0, 0);
}

static void CerfTmDoRun(CerfTmState* tm, DWORD gen) {
    WCHAR cmd[kTmRunMaxWchars + 1];
    BOOL ok;
    DWORD err = 0;
    DWORD len = tm->regs[kTmCmdRunLen / 4];
    DWORD i;

    if (len == 0 || len > kTmRunMaxWchars) {
        CerfTmRespond(tm, gen, 0, ERROR_INVALID_PARAMETER, 0, 0);
        return;
    }
    for (i = 0; i < (len + 1) / 2; ++i) {
        ULONG v = tm->regs[(kTmCmdRunText + i * 4) / 4];
        cmd[i * 2] = (WCHAR)(v & 0xFFFFu);
        if (i * 2 + 1 < len) cmd[i * 2 + 1] = (WCHAR)(v >> 16);
    }
    cmd[len] = 0;

    ok = CerfSpawnCommandLine(cmd, &err);
    CERF_LOG_X("cerf_guest: tmpump run result", ok ? 1u : err);
    CerfTmRespond(tm, gen, ok ? 1u : 0u, err, 0, 0);
}

static BOOL CerfTmRequireGwes(CerfTmState* tm, DWORD gen) {
    if (CerfGwesApiSetReady()) return TRUE;
    CERF_LOG("cerf_guest: tmpump window op rejected - gwes api set not registered yet");
    CerfTmRespond(tm, gen, 0, ERROR_NOT_READY, 0, 0);
    return FALSE;
}

static void CerfTmExecute(CerfTmState* tm, ULONG gen, ULONG code, ULONG pid) {
    switch (code) {
        case kTmCmdList:        CerfTmDoList(tm, gen);            break;
        case kTmCmdKill:        CerfTmDoKill(tm, gen, pid);       break;
        case kTmCmdSwitchTo:
            if (CerfTmRequireGwes(tm, gen)) CerfTmDoSwitchTo(tm, gen, pid);
            break;
        case kTmCmdRun:         CerfTmDoRun(tm, gen);             break;
        case kTmCmdListWindows:
            if (CerfTmRequireGwes(tm, gen)) CerfTmDoListWindows(tm, gen);
            break;
        case kTmCmdSwitchToWin:
            if (CerfTmRequireGwes(tm, gen)) CerfTmDoSwitchToWin(tm, gen, pid);
            break;
        default:
            CERF_LOG_X("cerf_guest: tmpump unknown cmd", code);
            CerfTmRespond(tm, gen, 0, ERROR_INVALID_PARAMETER, 0, 0);
            break;
    }
}

static DWORD WINAPI CerfTmCommandWorker(LPVOID param) {
    CerfTmState* tm = (CerfTmState*)param;
    CerfTmExecute(tm, tm->job_gen, tm->job_code, tm->job_pid);
    tm->busy = 0;
    return 0;
}

extern "C" void CerfTaskManagerTick(void) {
    CerfTmState* tm = Tm();
    ULONG  gen;
    HANDLE t;

    if (tm->dead) return;

    if (!tm->ready) {
        tm->regs = (volatile ULONG*)CerfMapRegsPage(
            g_CerfVirtBase + kTaskManagerOffset, kTaskManagerSize);
        if (!tm->regs) {
            CERF_LOG("cerf_guest: tmpump map FAILED");
            tm->dead = TRUE;
            return;
        }
        CerfTmStartTitleWorker(tm);
        tm->ready = TRUE;
        return;
    }

    if (!tm->reported) {
        if (CerfIsApiReadyAvailable() ? !CerfGwesApiSetReady() : !CerfShellWatchIsUp()) return;
        tm->last_gen                  = tm->regs[kTmCmdGen / 4];
        tm->regs[kTmGuestReady / 4]   = 1u;
        tm->reported                  = TRUE;
        CERF_LOG("cerf_guest: tmpump ready");
        return;
    }

    if (tm->busy) return;

    gen = tm->regs[kTmCmdGen / 4];
    if (gen == tm->last_gen) return;

    tm->job_gen  = gen;
    tm->job_code = tm->regs[kTmCmdCode / 4];
    tm->job_pid  = tm->regs[kTmCmdPid / 4];
    tm->last_gen = gen;

    tm->busy = 1;
    t = CreateThread(NULL, 0, CerfTmCommandWorker, tm, 0, NULL);
    if (t) {
        CloseHandle(t);
        return;
    }

    tm->busy = 0;
    CERF_LOG_X("cerf_guest: tmpump command thread FAILED", tm->job_code);
    CerfTmRespond(tm, gen, 0, GetLastError(), 0, 0);
}
