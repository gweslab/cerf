#ifndef CERF_GLES_ESCAPE_H
#define CERF_GLES_ESCAPE_H

#include <windows.h>

class CerfDDGPE;

BOOL CerfGlesEscapeSupported(ULONG code);
BOOL CerfGlesEscape(CerfDDGPE* gpe, ULONG iEsc, ULONG cjIn, PVOID pvIn, ULONG cjOut, PVOID pvOut, ULONG* ret);

#endif
