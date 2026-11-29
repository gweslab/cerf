#include "cerf_fs_driver.h"
#include "cerf_regs_map.h"

#include <windows.h>

#include "cerfcore/peripherals/cerf_virt/cerf_virt_addr_map.h"

using namespace cerfcore::CerfVirt;

static volatile ULONG* g_chan = NULL;

volatile ULONG* CerfFsMapChannel(void) {
    if (g_chan) return g_chan;
    g_chan = (volatile ULONG*)CerfMapRegsPage(g_CerfVirtBase + kFolderShareOffset, kFolderShareSize);
    return g_chan;
}

unsigned long CerfFsCall(ServerPB* pb, unsigned long code) {
    unsigned long result;
    volatile ULONG* ch = CerfFsMapChannel();
    if (!ch) return kErrorGeneralFailure;

    ch[kFsServerPbAddr / 4] = (ULONG)pb;
    ch[kFsCode / 4]         = code;
    while (ch[kFsIoPending / 4]) ch[kFsCode / 4] = kServerPollCompletion;
    result = ch[kFsResult / 4];

    pb->fResult = (unsigned short)result;
    return result;
}
