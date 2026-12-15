#include "egl_context.h"

#include "cgl_channel.h"
#include "egl_config.h"
#include "egl_display.h"
#include "egl_surface.h"

static UINT s_next_context_id;

CglContext* CglContextFromHandle(EGLContext ctx) {
    CglContext* c = (CglContext*)ctx;
    return CglContextLive(c) ? c : NULL;
}

static void ReleaseContext(CglContext* ctx) {
    CglOp1(cv::kGlesOpDestroyContext, cv::kGlesArgInt, ctx->id);
    CglForgetHostContext(ctx);
    CglFree(ctx);
}

void CglMarkContextDestroyed(CglContext* ctx) {
    CglUntrackContext(ctx);
    ctx->destroyed = 1u;
    if (!ctx->thread) ReleaseContext(ctx);
}

static void UnbindSurface(CglSurface* s, CglContext* ctx) {
    if (s->owner != ctx) return;
    s->owner = NULL;
    if (s->destroyed) CglReleaseSurface(s);
}

static void Unbind(CglContext* ctx) {
    CglSurface* draw = ctx->draw;
    CglSurface* read = ctx->read;
    ctx->thread = 0u;
    ctx->draw   = NULL;
    ctx->read   = NULL;
    UnbindSurface(draw, ctx);
    if (read != draw) UnbindSurface(read, ctx);
    if (ctx->destroyed) ReleaseContext(ctx);
}

void CglReleaseCurrent(void) {
    CglContext* current = CglCurrentContext();
    if (!current) return;
    CglLock();
    CglSubmit();
    Unbind(current);
    CglInvalidateHostBinding();
    CglUnlock();
    CglSetCurrentContext(NULL);
}

static void ResetArrays(CglContext* ctx) {
    UINT i;
    for (i = 0; i < cv::kGlesArrayCount; ++i) {
        ctx->arrays[i].size   = 4u;
        ctx->arrays[i].type   = GL_FLOAT;
        ctx->arrays[i].stride = 16u;
    }
    ctx->arrays[cv::kGlesArrayNormal].size        = 3u;
    ctx->arrays[cv::kGlesArrayNormal].stride      = 12u;
    ctx->arrays[cv::kGlesArrayPointSize].size     = 1u;
    ctx->arrays[cv::kGlesArrayPointSize].stride   = 4u;
    ctx->arrays[cv::kGlesArrayMatrixIndex].size   = 0u;
    ctx->arrays[cv::kGlesArrayMatrixIndex].type   = GL_UNSIGNED_BYTE;
    ctx->arrays[cv::kGlesArrayMatrixIndex].stride = 0u;
    ctx->arrays[cv::kGlesArrayWeight].size        = 0u;
    ctx->arrays[cv::kGlesArrayWeight].stride      = 0u;
}

extern "C" EGLContext EGLAPIENTRY eglCreateContext(EGLDisplay dpy, EGLConfig config, EGLContext share,
                                                   const EGLint* list) {
    const CglConfig* c = CglConfigFromHandle(config);
    CglContext*      shared = NULL;
    CglContext*      ctx;
    int              i;
    if (!CglDisplayCheck(dpy)) return EGL_NO_CONTEXT;
    if (!c) return (EGLContext)CglEglFailNull(EGL_BAD_CONFIG);
    if (share != EGL_NO_CONTEXT) {
        shared = CglContextFromHandle(share);
        if (!shared) return (EGLContext)CglEglFailNull(EGL_BAD_CONTEXT);
    }
    for (i = 0; list && list[i] != EGL_NONE; i += 2)
        if (list[i] != EGL_CONTEXT_CLIENT_VERSION || list[i + 1] != 1)
            return (EGLContext)CglEglFailNull(EGL_BAD_ATTRIBUTE);
    ctx = (CglContext*)CglAlloc(sizeof(CglContext));
    if (!ctx) return (EGLContext)CglEglFailNull(EGL_BAD_ALLOC);
    if (!CglTrackContext(ctx)) {
        CglFree(ctx);
        return (EGLContext)CglEglFailNull(EGL_BAD_ALLOC);
    }
    CglLock();
    ctx->id               = ++s_next_context_id;
    ctx->config           = c;
    ctx->error            = GL_NO_ERROR;
    ctx->client_active    = GL_TEXTURE0;
    ctx->server_active    = GL_TEXTURE0;
    ctx->unpack_alignment = 4u;
    ctx->pack_alignment   = 4u;
    ResetArrays(ctx);
    CglOp2(cv::kGlesOpCreateContext, cv::kGlesArgInt, ctx->id, shared ? shared->id : 0u);
    CglUnlock();
    CglEglSucceed();
    return (EGLContext)ctx;
}

extern "C" EGLBoolean EGLAPIENTRY eglDestroyContext(EGLDisplay dpy, EGLContext context) {
    CglContext* ctx;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    CglLock();
    ctx = CglContextFromHandle(context);
    if (ctx) CglMarkContextDestroyed(ctx);
    CglUnlock();
    return ctx ? CglEglSucceed() : CglEglFail(EGL_BAD_CONTEXT);
}

static EGLint Bind(CglContext* ctx, CglSurface* draw, CglSurface* read) {
    const DWORD thread  = GetCurrentThreadId();
    CglContext* current = CglCurrentContext();
    if (ctx->thread && ctx->thread != thread) return EGL_BAD_ACCESS;
    if ((draw->owner && draw->owner != ctx && draw->owner != current) ||
        (read->owner && read->owner != ctx && read->owner != current))
        return EGL_BAD_ACCESS;
    if (draw->window && !IsWindow(draw->window)) return EGL_BAD_NATIVE_WINDOW;
    if (read->window && !IsWindow(read->window)) return EGL_BAD_NATIVE_WINDOW;
    if (!CglFitWindowSurface(draw) || !CglFitWindowSurface(read)) return EGL_BAD_ALLOC;
    if (current) {
        CglSubmit();
        if (current != ctx) Unbind(current);
    }
    if (ctx->draw && ctx->draw != draw) UnbindSurface(ctx->draw, ctx);
    if (ctx->read && ctx->read != read && ctx->read != draw) UnbindSurface(ctx->read, ctx);
    ctx->draw   = draw;
    ctx->read   = read;
    ctx->thread = thread;
    draw->owner = ctx;
    read->owner = ctx;
    CglInvalidateHostBinding();
    CglSetCurrentContext(ctx);
    return EGL_SUCCESS;
}

extern "C" EGLBoolean EGLAPIENTRY eglMakeCurrent(EGLDisplay dpy, EGLSurface draw, EGLSurface read, EGLContext context) {
    CglContext* ctx;
    CglSurface* d;
    CglSurface* r;
    EGLint      error;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    if (context == EGL_NO_CONTEXT) {
        if (draw != EGL_NO_SURFACE || read != EGL_NO_SURFACE) return CglEglFail(EGL_BAD_MATCH);
        CglReleaseCurrent();
        return CglEglSucceed();
    }
    if (draw == EGL_NO_SURFACE || read == EGL_NO_SURFACE) return CglEglFail(EGL_BAD_MATCH);
    CglLock();
    ctx = CglContextFromHandle(context);
    d   = CglSurfaceFromHandle(draw);
    r   = CglSurfaceFromHandle(read);
    if (!ctx) error = EGL_BAD_CONTEXT;
    else if (!d || !r) error = EGL_BAD_SURFACE;
    else error = Bind(ctx, d, r);
    CglUnlock();
    return error == EGL_SUCCESS ? CglEglSucceed() : CglEglFail(error);
}

extern "C" EGLContext EGLAPIENTRY eglGetCurrentContext(void) {
    CglSetThreadError(EGL_SUCCESS);
    return (EGLContext)CglCurrentContext();
}

extern "C" EGLSurface EGLAPIENTRY eglGetCurrentSurface(EGLint readdraw) {
    CglContext* ctx = CglCurrentContext();
    if (readdraw != EGL_READ && readdraw != EGL_DRAW) return (EGLSurface)CglEglFailNull(EGL_BAD_PARAMETER);
    CglSetThreadError(EGL_SUCCESS);
    if (!ctx) return EGL_NO_SURFACE;
    return (EGLSurface)(readdraw == EGL_READ ? ctx->read : ctx->draw);
}

extern "C" EGLDisplay EGLAPIENTRY eglGetCurrentDisplay(void) {
    CglSetThreadError(EGL_SUCCESS);
    return CglCurrentContext() ? CglDisplayHandle() : EGL_NO_DISPLAY;
}

extern "C" EGLBoolean EGLAPIENTRY eglQueryContext(EGLDisplay dpy, EGLContext context, EGLint attribute, EGLint* value) {
    CglContext* ctx;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    ctx = CglContextFromHandle(context);
    if (!ctx) return CglEglFail(EGL_BAD_CONTEXT);
    if (!value) return CglEglFail(EGL_BAD_PARAMETER);
    switch (attribute) {
        case EGL_CONFIG_ID:              *value = ctx->config->id; break;
        case EGL_CONTEXT_CLIENT_VERSION: *value = 1; break;
        case EGL_CONTEXT_CLIENT_TYPE:    *value = EGL_OPENGL_ES_API; break;
        case EGL_RENDER_BUFFER:          *value = ctx->draw ? EGL_BACK_BUFFER : EGL_NONE; break;
        default:                         return CglEglFail(EGL_BAD_ATTRIBUTE);
    }
    return CglEglSucceed();
}
