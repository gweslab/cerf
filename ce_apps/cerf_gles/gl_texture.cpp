#include "cgl_names.h"
#include "cgl_send.h"

static const UINT kI = cv::kGlesArgInt;

static UINT ImageBytes(const CglContext* ctx, GLenum format, GLenum type, GLsizei width, GLsizei height) {
    if (width <= 0 || height <= 0) return 0u;
    return cv::GlesImageBytes(format, type, (UINT)width, (UINT)height, ctx->unpack_alignment);
}

extern "C" void GL_APIENTRY glGenTextures(GLsizei n, GLuint* textures) {
    CglGenNames(cv::kGlesOpGenTextures, n, textures);
}

extern "C" void GL_APIENTRY glDeleteTextures(GLsizei n, const GLuint* textures) {
    CglDeleteNames(cv::kGlesOpDeleteTextures, n, textures, NULL);
}

extern "C" void GL_APIENTRY glBindTexture(GLenum target, GLuint texture) {
    CglSend2(cv::kGlesOpBindTexture, kI, target, texture);
}

extern "C" void GL_APIENTRY glTexImage2D(GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                                         GLint border, GLenum format, GLenum type, const void* pixels) {
    CglContext* ctx = CglEnter();
    CglWord     args[9];
    if (!ctx) return;
    if (pixels) CglData(pixels, ImageBytes(ctx, format, type, width, height));
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = (CglWord)internal;
    args[3] = (CglWord)width;
    args[4] = (CglWord)height;
    args[5] = (CglWord)border;
    args[6] = format;
    args[7] = type;
    args[8] = pixels ? 1u : 0u;
    CglOp(cv::kGlesOpTexImage2D, kI, 9u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset, GLsizei width,
                                            GLsizei height, GLenum format, GLenum type, const void* pixels) {
    CglContext* ctx = CglEnter();
    CglWord     args[8];
    if (!ctx) return;
    CglData(pixels, ImageBytes(ctx, format, type, width, height));
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = (CglWord)xoffset;
    args[3] = (CglWord)yoffset;
    args[4] = (CglWord)width;
    args[5] = (CglWord)height;
    args[6] = format;
    args[7] = type;
    CglOp(cv::kGlesOpTexSubImage2D, kI, 8u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glCompressedTexImage2D(GLenum target, GLint level, GLenum internal, GLsizei width,
                                                   GLsizei height, GLint border, GLsizei size, const void* data) {
    CglWord args[7];
    if (!CglEnter()) return;
    if (size > 0) CglData(data, (UINT)size);
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = internal;
    args[3] = (CglWord)width;
    args[4] = (CglWord)height;
    args[5] = (CglWord)border;
    args[6] = (CglWord)size;
    CglOp(cv::kGlesOpCompressedTexImage2D, kI, 7u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glCompressedTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset,
                                                      GLsizei width, GLsizei height, GLenum format, GLsizei size,
                                                      const void* data) {
    CglWord args[8];
    if (!CglEnter()) return;
    if (size > 0) CglData(data, (UINT)size);
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = (CglWord)xoffset;
    args[3] = (CglWord)yoffset;
    args[4] = (CglWord)width;
    args[5] = (CglWord)height;
    args[6] = format;
    args[7] = (CglWord)size;
    CglOp(cv::kGlesOpCompressedTexSubImage2D, kI, 8u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glCopyTexImage2D(GLenum target, GLint level, GLenum internal, GLint x, GLint y,
                                             GLsizei width, GLsizei height, GLint border) {
    CglWord args[8];
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = internal;
    args[3] = (CglWord)x;
    args[4] = (CglWord)y;
    args[5] = (CglWord)width;
    args[6] = (CglWord)height;
    args[7] = (CglWord)border;
    CglSend(cv::kGlesOpCopyTexImage2D, kI, 8u, args);
}

extern "C" void GL_APIENTRY glCopyTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset, GLint x,
                                                GLint y, GLsizei width, GLsizei height) {
    CglWord args[8];
    args[0] = target;
    args[1] = (CglWord)level;
    args[2] = (CglWord)xoffset;
    args[3] = (CglWord)yoffset;
    args[4] = (CglWord)x;
    args[5] = (CglWord)y;
    args[6] = (CglWord)width;
    args[7] = (CglWord)height;
    CglSend(cv::kGlesOpCopyTexSubImage2D, kI, 8u, args);
}
