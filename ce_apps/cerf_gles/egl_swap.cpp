#include "cgl_channel.h"
#include "cgl_readback.h"
#include "cgl_visible.h"
#include "egl_display.h"
#include "egl_surface.h"

#include "cerf_refresh_due.h"

#include <string.h>

static CglSurface* CurrentSurface(EGLSurface surface) {
    CglContext* ctx = CglCurrentContext();
    CglSurface* s   = (CglSurface*)surface;
    if (!ctx || !s || (s != ctx->draw && s != ctx->read)) return NULL;
    return s;
}

static BOOL Present(CglSurface* s) {
    cv::CerfGlesPresent present;
    CglRectList         list;
    POINT               origin = {0, 0};
    const UINT          header = sizeof(present) - sizeof(present.rects);
    UINT                done   = 0u;
    BOOL                ok     = TRUE;
    HDC                 dc;
    if (!s->color.handle) return TRUE;
    if (!CglVisibleRects(s->window, &list)) return FALSE;
    ClientToScreen(s->window, &origin);
    present.surface  = s->color.handle;
    present.origin_x = origin.x;
    present.origin_y = origin.y;
    dc = GetDC(NULL);
    while (ok && done < list.count) {
        const UINT batch = list.count - done < cv::kGlesPresentMaxRects ? list.count - done : cv::kGlesPresentMaxRects;
        UINT       i;
        for (i = 0; i < batch; ++i) {
            present.rects[i].left   = list.rects[done + i].left;
            present.rects[i].top    = list.rects[done + i].top;
            present.rects[i].right  = list.rects[done + i].right;
            present.rects[i].bottom = list.rects[done + i].bottom;
        }
        present.rect_count = batch;
        ok = ExtEscape(dc, (int)cv::kGlesEscPresent, header + batch * sizeof(present.rects[0]), (LPCSTR)&present, 0,
                       NULL) > 0;
        done += batch;
    }
    ReleaseDC(NULL, dc);
    CglFreeRects(&list);
    return ok;
}

static void AwaitSwapInterval(CglSurface* s) {
    DWORD due;
    LONG  remain;
    if (s->swap_interval <= 0 || !s->shown) return;
    due    = CerfRefreshDue(&s->refresh_origin, CglRefreshRate(), s->shown_at, (DWORD)s->swap_interval);
    remain = (LONG)(due - GetTickCount());
    if (remain > 0) Sleep((DWORD)remain);
}

extern "C" EGLBoolean EGLAPIENTRY eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    CglSurface* s;
    BOOL        ok;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    s = CurrentSurface(surface);
    if (!s) return CglEglFail(EGL_BAD_SURFACE);
    if (!s->window || s->texture_bound) return CglEglSucceed();
    if (!IsWindow(s->window)) return CglEglFail(EGL_BAD_NATIVE_WINDOW);
    AwaitSwapInterval(s);
    CglLock();
    CglSubmit();
    ok                 = Present(s) && CglFitWindowSurface(s);
    s->ancillary_stale = 1u;
    CglUnlock();
    s->shown_at = GetTickCount();
    s->shown    = 1u;
    return ok ? CglEglSucceed() : CglEglFail(EGL_BAD_ALLOC);
}

static void ToDib(const BYTE* rgba, UINT stride, EGLint width, EGLint height, BYTE* dib) {
    EGLint x, y;
    for (y = 0; y < height; ++y) {
        const BYTE* src = rgba + (UINT)y * stride;
        BYTE*       dst = dib + (UINT)(height - 1 - y) * (UINT)width * 4u;
        for (x = 0; x < width; ++x) {
            dst[4 * x]     = src[4 * x + 2];
            dst[4 * x + 1] = src[4 * x + 1];
            dst[4 * x + 2] = src[4 * x];
            dst[4 * x + 3] = src[4 * x + 3];
        }
    }
}

static BOOL BlitToPixmap(HBITMAP target, const BYTE* rgba, UINT stride, EGLint width, EGLint height) {
    BITMAPINFO info;
    void*      bits   = NULL;
    HDC        screen = GetDC(NULL);
    HDC        src    = CreateCompatibleDC(screen);
    HDC        dst    = CreateCompatibleDC(screen);
    HBITMAP    dib;
    BOOL       ok = FALSE;
    memset(&info, 0, sizeof(info));
    info.bmiHeader.biSize        = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth       = width;
    info.bmiHeader.biHeight      = -height;
    info.bmiHeader.biPlanes      = 1;
    info.bmiHeader.biBitCount    = 32;
    info.bmiHeader.biCompression = BI_RGB;
    dib = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, NULL, 0);
    if (dib && bits && src && dst) {
        HGDIOBJ old_src, old_dst;
        ToDib(rgba, stride, width, height, (BYTE*)bits);
        old_src = SelectObject(src, dib);
        old_dst = SelectObject(dst, target);
        ok      = BitBlt(dst, 0, 0, width, height, src, 0, 0, SRCCOPY);
        SelectObject(src, old_src);
        SelectObject(dst, old_dst);
    }
    if (dib) DeleteObject(dib);
    if (src) DeleteDC(src);
    if (dst) DeleteDC(dst);
    ReleaseDC(NULL, screen);
    return ok;
}

extern "C" EGLBoolean EGLAPIENTRY eglCopyBuffers(EGLDisplay dpy, EGLSurface surface, EGLNativePixmapType target) {
    CglSurface* s;
    CglContext* ctx;
    BITMAP      bitmap;
    BYTE*       rgba;
    UINT        stride;
    BOOL        ok;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    s = CurrentSurface(surface);
    if (!s) return CglEglFail(EGL_BAD_SURFACE);
    if (!target || !GetObject(target, sizeof(bitmap), &bitmap)) return CglEglFail(EGL_BAD_NATIVE_PIXMAP);
    if (bitmap.bmWidth != s->width || bitmap.bmHeight != s->height) return CglEglFail(EGL_BAD_MATCH);
    if (!s->color.pa) return CglEglSucceed();
    ctx    = CglEnter();
    stride = cv::GlesRowStride((UINT)s->width * CglReadTexelBytes(s, GL_RGBA, GL_UNSIGNED_BYTE), ctx->pack_alignment);
    rgba   = (BYTE*)CglAlloc(stride * (UINT)s->height);
    if (!rgba) {
        CglLeave();
        return CglEglFail(EGL_BAD_ALLOC);
    }
    CglBindHostRead(ctx, s);
    CglReadback(ctx, s, 0, 0, s->width, s->height, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    CglLeave();
    ok = BlitToPixmap(target, rgba, stride, s->width, s->height);
    CglFree(rgba);
    return ok ? CglEglSucceed() : CglEglFail(EGL_BAD_NATIVE_PIXMAP);
}

extern "C" EGLBoolean EGLAPIENTRY eglSwapInterval(EGLDisplay dpy, EGLint interval) {
    CglContext* ctx = CglCurrentContext();
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    if (!ctx) return CglEglFail(EGL_BAD_CONTEXT);
    if (interval < kCglMinSwapInterval) interval = kCglMinSwapInterval;
    if (interval > kCglMaxSwapInterval) interval = kCglMaxSwapInterval;
    ctx->draw->swap_interval = interval;
    return CglEglSucceed();
}

static EGLint TextureCheck(EGLDisplay dpy, EGLSurface surface, EGLint buffer, CglSurface** out) {
    CglSurface* s = CglSurfaceFromHandle(surface);
    if (!s) s = CurrentSurface(surface);
    if (!s || s->window) return EGL_BAD_SURFACE;
    if (s->texture_format == EGL_NO_TEXTURE) return EGL_BAD_MATCH;
    if (buffer != EGL_BACK_BUFFER) return EGL_BAD_PARAMETER;
    *out = s;
    return EGL_SUCCESS;
}

extern "C" EGLBoolean EGLAPIENTRY eglBindTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer) {
    CglSurface* s = NULL;
    CglContext* ctx;
    EGLint      error;
    CglWord     args[7];
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    error = TextureCheck(dpy, surface, buffer, &s);
    if (error != EGL_SUCCESS) return CglEglFail(error);
    ctx = CglEnter();
    if (!ctx) return CglEglSucceed();
    error = EGL_SUCCESS;
    if (s->color.pa) {
        args[0] = s->color.pa;
        args[1] = s->color.stride;
        args[2] = s->color.format;
        args[3] = (CglWord)s->width;
        args[4] = (CglWord)s->height;
        args[5] = s->texture_format == EGL_TEXTURE_RGBA ? 1u : 0u;
        args[6] = s->mipmap_texture && s->mipmap_level == 0 ? 1u : 0u;
        CglOp(cv::kGlesOpBindTexImage, cv::kGlesArgInt, 7u, args);
        if (CglReplyWord(CglSubmit(), 0u) != 0u) error = EGL_BAD_ACCESS;
    }
    if (error == EGL_SUCCESS) s->texture_bound = 1u;
    CglLeave();
    return error == EGL_SUCCESS ? CglEglSucceed() : CglEglFail(error);
}

extern "C" EGLBoolean EGLAPIENTRY eglReleaseTexImage(EGLDisplay dpy, EGLSurface surface, EGLint buffer) {
    CglSurface* s = NULL;
    CglContext* ctx;
    EGLint      error;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    error = TextureCheck(dpy, surface, buffer, &s);
    if (error != EGL_SUCCESS) return CglEglFail(error);
    ctx = CglEnter();
    if (ctx && s->color.pa) CglOp1(cv::kGlesOpReleaseTexImage, cv::kGlesArgInt, s->color.pa);
    if (ctx) CglLeave();
    s->texture_bound = 0u;
    return CglEglSucceed();
}
