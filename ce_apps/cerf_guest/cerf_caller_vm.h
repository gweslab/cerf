#ifndef CERF_CALLER_VM_H
#define CERF_CALLER_VM_H

#include <windows.h>

void* CerfCallerMapView(void* driver_va, ULONG bytes);
BOOL  CerfCallerUnmapView(void* caller_va);

#endif
