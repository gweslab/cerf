#ifndef EGL_DISPLAY_H
#define EGL_DISPLAY_H

#include "cgl_context.h"

BOOL       CglDisplayCheck(EGLDisplay dpy);
EGLDisplay CglDisplayHandle(void);
EGLBoolean CglEglFail(EGLint error);
EGLBoolean CglEglSucceed(void);
void*      CglEglFailNull(EGLint error);

BOOL       CglTrackSurface(CglSurface* surface);
BOOL       CglSurfaceLive(CglSurface* surface);
void       CglUntrackSurface(CglSurface* surface);
BOOL       CglTrackContext(CglContext* ctx);
BOOL       CglContextLive(CglContext* ctx);
void       CglUntrackContext(CglContext* ctx);

#endif
