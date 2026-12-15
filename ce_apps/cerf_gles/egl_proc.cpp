#include "cgl.h"

struct CglProc {
    const char*                             name;
    __eglMustCastToProperFunctionPointerType function;
};

static const CglProc kProcs[] = {
    {"glDrawTexsOES", (__eglMustCastToProperFunctionPointerType)glDrawTexsOES},
    {"glDrawTexiOES", (__eglMustCastToProperFunctionPointerType)glDrawTexiOES},
    {"glDrawTexxOES", (__eglMustCastToProperFunctionPointerType)glDrawTexxOES},
    {"glDrawTexfOES", (__eglMustCastToProperFunctionPointerType)glDrawTexfOES},
    {"glDrawTexsvOES", (__eglMustCastToProperFunctionPointerType)glDrawTexsvOES},
    {"glDrawTexivOES", (__eglMustCastToProperFunctionPointerType)glDrawTexivOES},
    {"glDrawTexxvOES", (__eglMustCastToProperFunctionPointerType)glDrawTexxvOES},
    {"glDrawTexfvOES", (__eglMustCastToProperFunctionPointerType)glDrawTexfvOES},
    {"glCurrentPaletteMatrixOES", (__eglMustCastToProperFunctionPointerType)glCurrentPaletteMatrixOES},
    {"glLoadPaletteFromModelViewMatrixOES",
     (__eglMustCastToProperFunctionPointerType)glLoadPaletteFromModelViewMatrixOES},
    {"glMatrixIndexPointerOES", (__eglMustCastToProperFunctionPointerType)glMatrixIndexPointerOES},
    {"glWeightPointerOES", (__eglMustCastToProperFunctionPointerType)glWeightPointerOES},
    {"glPointSizePointerOES", (__eglMustCastToProperFunctionPointerType)glPointSizePointerOES},
    {"glQueryMatrixxOES", (__eglMustCastToProperFunctionPointerType)glQueryMatrixxOES},
};

static BOOL SameName(const char* a, const char* b) {
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

extern "C" __eglMustCastToProperFunctionPointerType EGLAPIENTRY eglGetProcAddress(const char* name) {
    UINT i;
    if (!name) return NULL;
    for (i = 0; i < sizeof(kProcs) / sizeof(kProcs[0]); ++i)
        if (SameName(kProcs[i].name, name)) return kProcs[i].function;
    return NULL;
}
