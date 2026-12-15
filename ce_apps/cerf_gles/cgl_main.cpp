#include "cgl_channel.h"
#include "cgl_context.h"

extern "C" BOOL WINAPI DllMain(HANDLE module, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        CglChannelLockInit();
        CglThreadInit();
    }
    return TRUE;
}
