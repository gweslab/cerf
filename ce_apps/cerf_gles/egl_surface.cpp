#include "egl_surface.h"

#include "cgl_channel.h"
#include "egl_config.h"
#include "egl_display.h"

static BOOL AllocBuffer(CglBuffer* buffer, EGLint width, EGLint height, UINT format) {
    cv::CerfGlesSurfaceRequest request;
    cv::CerfGlesSurfaceReply   reply;
    HDC                        dc;
    int                        ok;
    buffer->handle = 0u;
    buffer->pa     = 0u;
    buffer->stride = 0u;
    buffer->format = format;
    if (format == cv::kGlesFormatNone || width <= 0 || height <= 0) return TRUE;
    request.pid    = GetCurrentProcessId();
    request.width  = (UINT)width;
    request.height = (UINT)height;
    request.format = format;
    dc = GetDC(NULL);
    ok = ExtEscape(dc, (int)cv::kGlesEscSurfaceAlloc, sizeof(request), (LPCSTR)&request, sizeof(reply),
                   (LPSTR)&reply);
    ReleaseDC(NULL, dc);
    if (ok <= 0) return FALSE;
    buffer->handle = reply.handle;
    buffer->pa     = reply.pa;
    buffer->stride = reply.stride;
    return TRUE;
}

static void FreeBuffer(CglBuffer* buffer) {
    HDC dc;
    if (buffer->handle == 0u) return;
    CglWaitIdle();
    dc = GetDC(NULL);
    ExtEscape(dc, (int)cv::kGlesEscSurfaceFree, sizeof(buffer->handle), (LPCSTR)&buffer->handle, 0, NULL);
    ReleaseDC(NULL, dc);
    buffer->handle = 0u;
    buffer->pa     = 0u;
}

static BOOL AllocBuffers(CglSurface* s, EGLint width, EGLint height) {
    s->width           = width;
    s->height          = height;
    s->ancillary_stale = 1u;
    if (AllocBuffer(&s->color, width, height, s->config->color_format) &&
        AllocBuffer(&s->depth, width, height, s->config->depth_format))
        return TRUE;
    FreeBuffer(&s->color);
    FreeBuffer(&s->depth);
    return FALSE;
}

static void ClientSize(HWND window, EGLint* width, EGLint* height) {
    RECT rect;
    GetClientRect(window, &rect);
    *width  = rect.right - rect.left;
    *height = rect.bottom - rect.top;
}

BOOL CglFitWindowSurface(CglSurface* s) {
    EGLint width, height;
    if (!s->window) return TRUE;
    ClientSize(s->window, &width, &height);
    if (width == s->width && height == s->height) return TRUE;
    FreeBuffer(&s->color);
    FreeBuffer(&s->depth);
    CglInvalidateHostBinding();
    return AllocBuffers(s, width, height);
}

CglSurface* CglSurfaceFromHandle(EGLSurface surface) {
    CglSurface* s = (CglSurface*)surface;
    return CglSurfaceLive(s) ? s : NULL;
}

void CglReleaseSurface(CglSurface* s) {
    FreeBuffer(&s->color);
    FreeBuffer(&s->depth);
    CglFree(s);
}

void CglMarkSurfaceDestroyed(CglSurface* s) {
    CglUntrackSurface(s);
    s->destroyed = 1u;
    if (!s->owner) CglReleaseSurface(s);
}

static CglSurface* NewSurface(const CglConfig* config) {
    CglSurface* s = (CglSurface*)CglAlloc(sizeof(CglSurface));
    if (!s) return NULL;
    s->config         = config;
    s->swap_behavior  = EGL_BUFFER_DESTROYED;
    s->texture_format = EGL_NO_TEXTURE;
    s->texture_target = EGL_NO_TEXTURE;
    s->swap_interval  = 1;
    if (!CglTrackSurface(s)) {
        CglFree(s);
        return NULL;
    }
    return s;
}

static EGLSurface Finish(CglSurface* s, EGLint width, EGLint height) {
    BOOL ok;
    CglLock();
    ok = AllocBuffers(s, width, height);
    CglUnlock();
    if (!ok) {
        CglUntrackSurface(s);
        CglFree(s);
        return (EGLSurface)CglEglFailNull(EGL_BAD_ALLOC);
    }
    CglEglSucceed();
    return (EGLSurface)s;
}

extern "C" EGLSurface EGLAPIENTRY eglCreateWindowSurface(EGLDisplay dpy, EGLConfig config, EGLNativeWindowType win,
                                                         const EGLint* list) {
    const CglConfig* c = CglConfigFromHandle(config);
    CglSurface*      s;
    EGLint           width, height;
    int              i;
    if (!CglDisplayCheck(dpy)) return EGL_NO_SURFACE;
    if (!c) return (EGLSurface)CglEglFailNull(EGL_BAD_CONFIG);
    if (!(c->surface_type & EGL_WINDOW_BIT)) return (EGLSurface)CglEglFailNull(EGL_BAD_MATCH);
    if (!win || !IsWindow(win)) return (EGLSurface)CglEglFailNull(EGL_BAD_NATIVE_WINDOW);
    for (i = 0; list && list[i] != EGL_NONE; i += 2)
        if (list[i] != EGL_RENDER_BUFFER) return (EGLSurface)CglEglFailNull(EGL_BAD_ATTRIBUTE);
    s = NewSurface(c);
    if (!s) return (EGLSurface)CglEglFailNull(EGL_BAD_ALLOC);
    s->window = win;
    ClientSize(win, &width, &height);
    return Finish(s, width, height);
}

static BOOL PowerOfTwo(EGLint v) {
    return v > 0 && (v & (v - 1)) == 0;
}

extern "C" EGLSurface EGLAPIENTRY eglCreatePbufferSurface(EGLDisplay dpy, EGLConfig config, const EGLint* list) {
    const CglConfig* c = CglConfigFromHandle(config);
    CglSurface*      s;
    EGLint           width = 0, height = 0, format = EGL_NO_TEXTURE, target = EGL_NO_TEXTURE, mipmap = EGL_FALSE;
    int              i;
    if (!CglDisplayCheck(dpy)) return EGL_NO_SURFACE;
    if (!c) return (EGLSurface)CglEglFailNull(EGL_BAD_CONFIG);
    if (!(c->surface_type & EGL_PBUFFER_BIT)) return (EGLSurface)CglEglFailNull(EGL_BAD_MATCH);
    for (i = 0; list && list[i] != EGL_NONE; i += 2) {
        switch (list[i]) {
            case EGL_WIDTH:           width = list[i + 1]; break;
            case EGL_HEIGHT:          height = list[i + 1]; break;
            case EGL_LARGEST_PBUFFER: break;
            case EGL_TEXTURE_FORMAT:  format = list[i + 1]; break;
            case EGL_TEXTURE_TARGET:  target = list[i + 1]; break;
            case EGL_MIPMAP_TEXTURE:  mipmap = list[i + 1]; break;
            default:                  return (EGLSurface)CglEglFailNull(EGL_BAD_ATTRIBUTE);
        }
    }
    if (width < 0 || height < 0 || width > (EGLint)cv::kGlesMaxViewport || height > (EGLint)cv::kGlesMaxViewport)
        return (EGLSurface)CglEglFailNull(EGL_BAD_PARAMETER);
    if ((format == EGL_NO_TEXTURE) != (target == EGL_NO_TEXTURE))
        return (EGLSurface)CglEglFailNull(EGL_BAD_PARAMETER);
    if (format != EGL_NO_TEXTURE && format != EGL_TEXTURE_RGB && format != EGL_TEXTURE_RGBA)
        return (EGLSurface)CglEglFailNull(EGL_BAD_ATTRIBUTE);
    if (format != EGL_NO_TEXTURE) {
        EGLint bindable;
        eglGetConfigAttrib(dpy, config, format == EGL_TEXTURE_RGB ? EGL_BIND_TO_TEXTURE_RGB : EGL_BIND_TO_TEXTURE_RGBA,
                           &bindable);
        if (!bindable) return (EGLSurface)CglEglFailNull(EGL_BAD_MATCH);
        if (!PowerOfTwo(width) || !PowerOfTwo(height)) return (EGLSurface)CglEglFailNull(EGL_BAD_PARAMETER);
    }
    s = NewSurface(c);
    if (!s) return (EGLSurface)CglEglFailNull(EGL_BAD_ALLOC);
    s->texture_format = format;
    s->texture_target = target;
    s->mipmap_texture = mipmap;
    return Finish(s, width, height);
}

extern "C" EGLSurface EGLAPIENTRY eglCreatePixmapSurface(EGLDisplay dpy, EGLConfig config, EGLNativePixmapType pixmap,
                                                         const EGLint* list) {
    const CglConfig* c = CglConfigFromHandle(config);
    if (!CglDisplayCheck(dpy)) return EGL_NO_SURFACE;
    if (!c) return (EGLSurface)CglEglFailNull(EGL_BAD_CONFIG);
    return (EGLSurface)CglEglFailNull(EGL_BAD_MATCH);
}

extern "C" EGLBoolean EGLAPIENTRY eglDestroySurface(EGLDisplay dpy, EGLSurface surface) {
    CglSurface* s;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    CglLock();
    s = CglSurfaceFromHandle(surface);
    if (s) CglMarkSurfaceDestroyed(s);
    CglUnlock();
    return s ? CglEglSucceed() : CglEglFail(EGL_BAD_SURFACE);
}

extern "C" EGLBoolean EGLAPIENTRY eglQuerySurface(EGLDisplay dpy, EGLSurface surface, EGLint attribute,
                                                  EGLint* value) {
    CglSurface* s;
    BOOL        pbuffer;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    s = CglSurfaceFromHandle(surface);
    if (!s) return CglEglFail(EGL_BAD_SURFACE);
    if (!value) return CglEglFail(EGL_BAD_PARAMETER);
    pbuffer = s->window == NULL;
    switch (attribute) {
        case EGL_CONFIG_ID:      *value = s->config->id; break;
        case EGL_WIDTH:          *value = s->width; break;
        case EGL_HEIGHT:         *value = s->height; break;
        case EGL_RENDER_BUFFER:  *value = EGL_BACK_BUFFER; break;
        case EGL_SWAP_BEHAVIOR:  *value = s->swap_behavior; break;
        case EGL_LARGEST_PBUFFER: if (pbuffer) *value = EGL_FALSE; break;
        case EGL_TEXTURE_FORMAT: if (pbuffer) *value = s->texture_format; break;
        case EGL_TEXTURE_TARGET: if (pbuffer) *value = s->texture_target; break;
        case EGL_MIPMAP_TEXTURE: if (pbuffer) *value = s->mipmap_texture; break;
        case EGL_MIPMAP_LEVEL:   if (pbuffer) *value = s->mipmap_level; break;
        default:                 return CglEglFail(EGL_BAD_ATTRIBUTE);
    }
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglSurfaceAttrib(EGLDisplay dpy, EGLSurface surface, EGLint attribute,
                                                   EGLint value) {
    CglSurface* s;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    s = CglSurfaceFromHandle(surface);
    if (!s) return CglEglFail(EGL_BAD_SURFACE);
    switch (attribute) {
        case EGL_MIPMAP_LEVEL:
            s->mipmap_level = value;
            return CglEglSucceed();
        case EGL_SWAP_BEHAVIOR:
            if (value != EGL_BUFFER_PRESERVED && value != EGL_BUFFER_DESTROYED) return CglEglFail(EGL_BAD_PARAMETER);
            s->swap_behavior = value;
            return CglEglSucceed();
        default:
            return CglEglFail(EGL_BAD_ATTRIBUTE);
    }
}

extern "C" EGLSurface EGLAPIENTRY eglCreatePbufferFromClientBuffer(EGLDisplay dpy, EGLenum buftype,
                                                                   EGLClientBuffer buffer, EGLConfig config,
                                                                   const EGLint* list) {
    if (!CglDisplayCheck(dpy)) return EGL_NO_SURFACE;
    return (EGLSurface)CglEglFailNull(EGL_BAD_PARAMETER);
}
