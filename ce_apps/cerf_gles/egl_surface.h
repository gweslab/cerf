#ifndef EGL_SURFACE_H
#define EGL_SURFACE_H

#include "cgl_context.h"

CglSurface* CglSurfaceFromHandle(EGLSurface surface);
void        CglMarkSurfaceDestroyed(CglSurface* surface);
void        CglReleaseSurface(CglSurface* surface);
BOOL        CglFitWindowSurface(CglSurface* surface);

#endif
