#include "cgl_context.h"

#include "cgl_channel.h"

#include <string.h>

static DWORD       s_tls_context = 0xFFFFFFFFu;
static DWORD       s_tls_error   = 0xFFFFFFFFu;
static CglContext* s_host_current;

void* CglAlloc(UINT bytes) {
    void* p = LocalAlloc(LMEM_FIXED, bytes);
    if (p) memset(p, 0, bytes);
    return p;
}

void CglFree(void* p) {
    if (p) LocalFree(p);
}

void CglThreadInit(void) {
    s_tls_context = TlsAlloc();
    s_tls_error   = TlsAlloc();
}

CglContext* CglCurrentContext(void) {
    return (CglContext*)TlsGetValue(s_tls_context);
}

void CglSetCurrentContext(CglContext* ctx) {
    TlsSetValue(s_tls_context, ctx);
}

EGLint CglThreadError(void) {
    const EGLint error = (EGLint)TlsGetValue(s_tls_error);
    return error == 0 ? EGL_SUCCESS : error;
}

void CglSetThreadError(EGLint error) {
    TlsSetValue(s_tls_error, (LPVOID)error);
}

static void PutBuffer(CglWord* out, const CglSurface* s) {
    out[0] = s->color.pa;
    out[1] = s->color.stride;
    out[2] = s->color.format;
    out[3] = (CglWord)s->width;
    out[4] = (CglWord)s->height;
    out[5] = s->depth.pa;
    out[6] = s->depth.stride;
    out[7] = s->depth.format;
}

static void SendMakeCurrent(CglContext* ctx, const CglSurface* draw, const CglSurface* read) {
    CglWord args[1u + 2u * cv::kGlesSurfaceWords];
    args[0] = ctx->id;
    PutBuffer(args + 1, draw);
    PutBuffer(args + 1 + cv::kGlesSurfaceWords, read);
    CglOp(cv::kGlesOpMakeCurrent, cv::kGlesArgInt, 1u + 2u * cv::kGlesSurfaceWords, args);
}

CglContext* CglEnter(void) {
    CglContext* ctx = CglCurrentContext();
    if (!ctx) return NULL;
    CglLock();
    if (s_host_current != ctx) {
        SendMakeCurrent(ctx, ctx->draw, ctx->read);
        s_host_current = ctx;
    }
    return ctx;
}

void CglBindHostRead(CglContext* ctx, const CglSurface* read) {
    SendMakeCurrent(ctx, ctx->draw, read);
    s_host_current = NULL;
}

void CglLeave(void) {
    CglUnlock();
}

void CglInvalidateHostBinding(void) {
    s_host_current = NULL;
}

void CglForgetHostContext(CglContext* ctx) {
    if (s_host_current == ctx) s_host_current = NULL;
}

void CglSetError(CglContext* ctx, GLenum error) {
    if (ctx->error == GL_NO_ERROR) ctx->error = error;
}
