#include "cgl_readback.h"
#include "cgl_send.h"

static const UINT kI = cv::kGlesArgInt;

static void StartFrame(CglContext* ctx) {
    CglSurface* s = ctx->draw;
    if (!s->ancillary_stale) return;
    s->ancillary_stale = 0u;
    if (s->depth.pa) CglOp0(cv::kGlesOpResetAncillary);
}

static BOOL ClientSourced(const CglContext* ctx, UINT i) {
    const CglArray* a = &ctx->arrays[i];
    if (!ctx->enabled[i] || a->buffer != 0u || a->size == 0u || !a->pointer) return FALSE;
    if (i >= cv::kGlesArrayTexCoord0) return ctx->texture_2d[i - cv::kGlesArrayTexCoord0] != 0u;
    if (i == cv::kGlesArrayNormal) return ctx->lighting != 0u;
    return TRUE;
}

static BOOL NeedsClientData(const CglContext* ctx) {
    UINT i;
    for (i = 0; i < cv::kGlesArrayCount; ++i)
        if (ClientSourced(ctx, i)) return TRUE;
    return FALSE;
}

static void SendClientArrays(const CglContext* ctx, UINT low, UINT high) {
    const UINT count = high - low + 1u;
    UINT       i;
    for (i = 0; i < cv::kGlesArrayCount; ++i) {
        const CglArray* a = &ctx->arrays[i];
        UINT            element;
        if (!ClientSourced(ctx, i)) continue;
        element = a->size * cv::GlesTypeBytes(a->type);
        CglDataStrided(a->pointer + low * a->stride, element, a->stride, count);
        CglOp4(cv::kGlesOpArrayData, kI, i, low, count, element);
    }
}

extern "C" void GL_APIENTRY glDrawArrays(GLenum mode, GLint first, GLsizei count) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    StartFrame(ctx);
    if (first >= 0 && count > 0) SendClientArrays(ctx, (UINT)first, (UINT)(first + count - 1));
    CglOp3(cv::kGlesOpDrawArrays, kI, mode, (CglWord)first, (CglWord)count);
    CglLeave();
}

static BOOL ClientRange(GLenum type, GLsizei count, const void* indices, UINT* low, UINT* high) {
    GLsizei i;
    *low  = 0xFFFFFFFFu;
    *high = 0u;
    for (i = 0; i < count; ++i) {
        const UINT index = type == GL_UNSIGNED_SHORT ? ((const GLushort*)indices)[i] : ((const GLubyte*)indices)[i];
        if (index < *low) *low = index;
        if (index > *high) *high = index;
    }
    return count > 0;
}

static BOOL BufferRange(GLenum type, GLsizei count, const void* offset, UINT* low, UINT* high) {
    const BYTE* reply;
    CglOp3(cv::kGlesOpElementRange, kI, type, (CglWord)count, (CglWord)offset);
    reply = CglSubmit();
    if (CglReplyWord(reply, 0u) == 0u) return FALSE;
    *low  = CglReplyWord(reply, 1u);
    *high = CglReplyWord(reply, 2u);
    return TRUE;
}

extern "C" void GL_APIENTRY glDrawElements(GLenum mode, GLsizei count, GLenum type, const void* indices) {
    CglContext* ctx = CglEnter();
    const BOOL  valid_type = type == GL_UNSIGNED_BYTE || type == GL_UNSIGNED_SHORT;
    const BOOL  client     = ctx && ctx->element_buffer == 0u;
    CglWord     args[5];
    UINT        low, high;
    if (!ctx) return;
    StartFrame(ctx);
    if (valid_type && count > 0 && NeedsClientData(ctx)) {
        const BOOL ranged = client ? ClientRange(type, count, indices, &low, &high)
                                   : BufferRange(type, count, indices, &low, &high);
        if (ranged) SendClientArrays(ctx, low, high);
    }
    if (client && valid_type && count > 0) CglData(indices, (UINT)count * cv::GlesTypeBytes(type));
    args[0] = mode;
    args[1] = (CglWord)count;
    args[2] = type;
    args[3] = client ? 0u : 1u;
    args[4] = client ? 0u : (CglWord)indices;
    CglOp(cv::kGlesOpDrawElements, kI, 5u, args);
    CglLeave();
}

static void DrawTex(UINT type, CglWord x, CglWord y, CglWord z, CglWord w, CglWord h) {
    CglContext* ctx = CglEnter();
    CglWord     args[5];
    if (!ctx) return;
    StartFrame(ctx);
    args[0] = x;
    args[1] = y;
    args[2] = z;
    args[3] = w;
    args[4] = h;
    CglOp(cv::kGlesOpDrawTex, type, 5u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glDrawTexsOES(GLshort x, GLshort y, GLshort z, GLshort w, GLshort h) {
    DrawTex(kI, (CglWord)(GLint)x, (CglWord)(GLint)y, (CglWord)(GLint)z, (CglWord)(GLint)w, (CglWord)(GLint)h);
}
extern "C" void GL_APIENTRY glDrawTexiOES(GLint x, GLint y, GLint z, GLint w, GLint h) {
    DrawTex(kI, (CglWord)x, (CglWord)y, (CglWord)z, (CglWord)w, (CglWord)h);
}
extern "C" void GL_APIENTRY glDrawTexxOES(GLfixed x, GLfixed y, GLfixed z, GLfixed w, GLfixed h) {
    DrawTex(cv::kGlesArgFixed, x, y, z, w, h);
}
extern "C" void GL_APIENTRY glDrawTexsvOES(const GLshort* c) {
    glDrawTexsOES(c[0], c[1], c[2], c[3], c[4]);
}
extern "C" void GL_APIENTRY glDrawTexivOES(const GLint* c) {
    glDrawTexiOES(c[0], c[1], c[2], c[3], c[4]);
}
extern "C" void GL_APIENTRY glDrawTexxvOES(const GLfixed* c) {
    glDrawTexxOES(c[0], c[1], c[2], c[3], c[4]);
}
extern "C" void GL_APIENTRY glDrawTexfOES(GLfloat x, GLfloat y, GLfloat z, GLfloat w, GLfloat h) {
    DrawTex(cv::kGlesArgFloat, CglBits(x), CglBits(y), CglBits(z), CglBits(w), CglBits(h));
}
extern "C" void GL_APIENTRY glDrawTexfvOES(const GLfloat* c) {
    glDrawTexfOES(c[0], c[1], c[2], c[3], c[4]);
}

extern "C" void GL_APIENTRY glClear(GLbitfield mask) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    StartFrame(ctx);
    CglOp1(cv::kGlesOpClear, kI, mask);
    CglLeave();
}

extern "C" void GL_APIENTRY glReadPixels(GLint x, GLint y, GLsizei width, GLsizei height, GLenum format, GLenum type,
                                         void* pixels) {
    CglContext* ctx = CglEnter();
    CglWord     args[6];
    if (!ctx) return;
    if (width > 0 && height > 0 && ctx->read->color.pa &&
        CglReadTexelBytes(ctx->read, format, type) != 0u) {
        CglReadback(ctx, ctx->read, x, y, width, height, format, type, (BYTE*)pixels);
        CglLeave();
        return;
    }
    args[0] = (CglWord)x;
    args[1] = (CglWord)y;
    args[2] = (CglWord)width;
    args[3] = (CglWord)height;
    args[4] = format;
    args[5] = type;
    CglOp(cv::kGlesOpReadPixels, kI, 6u, args);
    CglLeave();
}
