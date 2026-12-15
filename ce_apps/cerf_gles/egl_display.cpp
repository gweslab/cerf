#include "egl_display.h"

#include "cgl_channel.h"
#include "egl_config.h"
#include "egl_context.h"
#include "egl_surface.h"

#include <string.h>

#define CGL_MAX_OBJECTS 64

static int         s_display_tag;
static BOOL        s_initialized;
static CglSurface* s_surfaces[CGL_MAX_OBJECTS];
static CglContext* s_contexts[CGL_MAX_OBJECTS];

EGLDisplay CglDisplayHandle(void) {
    return (EGLDisplay)&s_display_tag;
}

EGLBoolean CglEglFail(EGLint error) {
    CglSetThreadError(error);
    return EGL_FALSE;
}

void* CglEglFailNull(EGLint error) {
    CglSetThreadError(error);
    return NULL;
}

EGLBoolean CglEglSucceed(void) {
    CglSetThreadError(EGL_SUCCESS);
    return EGL_TRUE;
}

BOOL CglDisplayCheck(EGLDisplay dpy) {
    if (dpy != CglDisplayHandle()) return CglEglFail(EGL_BAD_DISPLAY);
    if (!s_initialized) return CglEglFail(EGL_NOT_INITIALIZED);
    return TRUE;
}

static BOOL Track(void** table, void* object) {
    int i;
    for (i = 0; i < CGL_MAX_OBJECTS; ++i) {
        if (table[i]) continue;
        table[i] = object;
        return TRUE;
    }
    return FALSE;
}

static BOOL Live(void* const* table, const void* object) {
    int i;
    if (!object) return FALSE;
    for (i = 0; i < CGL_MAX_OBJECTS; ++i)
        if (table[i] == object) return TRUE;
    return FALSE;
}

static void Untrack(void** table, const void* object) {
    int i;
    for (i = 0; i < CGL_MAX_OBJECTS; ++i)
        if (table[i] == object) table[i] = NULL;
}

BOOL CglTrackSurface(CglSurface* surface) { return Track((void**)s_surfaces, surface); }
BOOL CglSurfaceLive(CglSurface* surface) { return Live((void* const*)s_surfaces, surface); }
void CglUntrackSurface(CglSurface* surface) { Untrack((void**)s_surfaces, surface); }
BOOL CglTrackContext(CglContext* ctx) { return Track((void**)s_contexts, ctx); }
BOOL CglContextLive(CglContext* ctx) { return Live((void* const*)s_contexts, ctx); }
void CglUntrackContext(CglContext* ctx) { Untrack((void**)s_contexts, ctx); }

extern "C" EGLDisplay EGLAPIENTRY eglGetDisplay(EGLNativeDisplayType display) {
    CglSetThreadError(EGL_SUCCESS);
    return CglDisplayHandle();
}

extern "C" EGLBoolean EGLAPIENTRY eglInitialize(EGLDisplay dpy, EGLint* major, EGLint* minor) {
    BOOL open;
    if (dpy != CglDisplayHandle()) return CglEglFail(EGL_BAD_DISPLAY);
    CglLock();
    open = CglChannelOpen();
    if (open && !s_initialized) {
        CglBuildConfigs();
        s_initialized = TRUE;
    }
    CglUnlock();
    if (!open) return CglEglFail(EGL_NOT_INITIALIZED);
    if (major) *major = 1;
    if (minor) *minor = 1;
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglTerminate(EGLDisplay dpy) {
    int i;
    if (dpy != CglDisplayHandle()) return CglEglFail(EGL_BAD_DISPLAY);
    if (!s_initialized) return CglEglSucceed();
    CglLock();
    for (i = 0; i < CGL_MAX_OBJECTS; ++i) {
        if (s_contexts[i]) CglMarkContextDestroyed(s_contexts[i]);
        if (s_surfaces[i]) CglMarkSurfaceDestroyed(s_surfaces[i]);
    }
    s_initialized = FALSE;
    CglUnlock();
    return CglEglSucceed();
}

extern "C" const char* EGLAPIENTRY eglQueryString(EGLDisplay dpy, EGLint name) {
    if (!CglDisplayCheck(dpy)) return NULL;
    switch (name) {
        case EGL_VENDOR:      CglEglSucceed(); return "CERF";
        case EGL_VERSION:     CglEglSucceed(); return "1.1 CERF";
        case EGL_EXTENSIONS:  CglEglSucceed(); return "";
        case EGL_CLIENT_APIS: CglEglSucceed(); return "OpenGL_ES";
        default:              return (const char*)CglEglFailNull(EGL_BAD_PARAMETER);
    }
}

extern "C" EGLint EGLAPIENTRY eglGetError(void) {
    const EGLint error = CglThreadError();
    CglSetThreadError(EGL_SUCCESS);
    return error;
}

extern "C" EGLBoolean EGLAPIENTRY eglBindAPI(EGLenum api) {
    if (api != EGL_OPENGL_ES_API) return CglEglFail(EGL_BAD_PARAMETER);
    return CglEglSucceed();
}

extern "C" EGLenum EGLAPIENTRY eglQueryAPI(void) {
    return EGL_OPENGL_ES_API;
}

extern "C" EGLBoolean EGLAPIENTRY eglWaitGL(void) {
    if (CglCurrentContext()) CglWaitIdle();
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglWaitClient(void) {
    return eglWaitGL();
}

extern "C" EGLBoolean EGLAPIENTRY eglWaitNative(EGLint engine) {
    if (engine != EGL_CORE_NATIVE_ENGINE) return CglEglFail(EGL_BAD_PARAMETER);
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglReleaseThread(void) {
    CglReleaseCurrent();
    CglSetThreadError(EGL_SUCCESS);
    return EGL_TRUE;
}
