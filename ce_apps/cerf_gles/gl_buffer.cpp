#include "cgl_names.h"
#include "cgl_send.h"

static const UINT kI = cv::kGlesArgInt;

extern "C" void GL_APIENTRY glGenBuffers(GLsizei n, GLuint* buffers) {
    CglGenNames(cv::kGlesOpGenBuffers, n, buffers);
}

static void ForgetBuffer(CglContext* ctx, GLuint name) {
    UINT i;
    if (ctx->array_buffer == name) ctx->array_buffer = 0u;
    if (ctx->element_buffer == name) ctx->element_buffer = 0u;
    for (i = 0; i < cv::kGlesArrayCount; ++i)
        if (ctx->arrays[i].buffer == name) ctx->arrays[i].buffer = 0u;
}

extern "C" void GL_APIENTRY glDeleteBuffers(GLsizei n, const GLuint* buffers) {
    CglDeleteNames(cv::kGlesOpDeleteBuffers, n, buffers, ForgetBuffer);
}

extern "C" void GL_APIENTRY glBindBuffer(GLenum target, GLuint buffer) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    if (target == GL_ARRAY_BUFFER) ctx->array_buffer = buffer;
    if (target == GL_ELEMENT_ARRAY_BUFFER) ctx->element_buffer = buffer;
    CglOp2(cv::kGlesOpBindBuffer, kI, target, buffer);
    CglLeave();
}

extern "C" void GL_APIENTRY glBufferData(GLenum target, GLsizeiptr size, const void* data, GLenum usage) {
    if (!CglEnter()) return;
    if (data && size > 0) CglData(data, (UINT)size);
    CglOp4(cv::kGlesOpBufferData, kI, target, (CglWord)size, usage, data ? 1u : 0u);
    CglLeave();
}

extern "C" void GL_APIENTRY glBufferSubData(GLenum target, GLintptr offset, GLsizeiptr size, const void* data) {
    if (!CglEnter()) return;
    if (size > 0) CglData(data, (UINT)size);
    CglOp3(cv::kGlesOpBufferSubData, kI, target, (CglWord)offset, (CglWord)size);
    CglLeave();
}

static void Pointer(UINT array, GLint size, GLenum type, GLsizei stride, const void* pointer) {
    CglContext* ctx = CglEnter();
    CglWord     args[5];
    UINT        slot;
    if (!ctx) return;
    slot = array == cv::kGlesArrayTexCoord0 ? array + (ctx->client_active - GL_TEXTURE0) : array;
    if (stride >= 0 && cv::GlesArraySizeValid(array, (UINT)size) && cv::GlesArrayTypeValid(array, type)) {
        CglArray* a = &ctx->arrays[slot];
        a->size     = (UINT)size;
        a->type     = type;
        a->stride   = stride ? (UINT)stride : (UINT)size * cv::GlesTypeBytes(type);
        a->pointer  = (const BYTE*)pointer;
        a->buffer   = ctx->array_buffer;
    }
    args[0] = slot;
    args[1] = (CglWord)size;
    args[2] = type;
    args[3] = (CglWord)stride;
    args[4] = (CglWord)pointer;
    CglOp(cv::kGlesOpArrayPointer, kI, 5u, args);
    CglLeave();
}

extern "C" void GL_APIENTRY glVertexPointer(GLint size, GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayVertex, size, type, stride, pointer);
}
extern "C" void GL_APIENTRY glNormalPointer(GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayNormal, 3, type, stride, pointer);
}
extern "C" void GL_APIENTRY glColorPointer(GLint size, GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayColor, size, type, stride, pointer);
}
extern "C" void GL_APIENTRY glTexCoordPointer(GLint size, GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayTexCoord0, size, type, stride, pointer);
}
extern "C" void GL_APIENTRY glPointSizePointerOES(GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayPointSize, 1, type, stride, pointer);
}
extern "C" void GL_APIENTRY glMatrixIndexPointerOES(GLint size, GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayMatrixIndex, size, type, stride, pointer);
}
extern "C" void GL_APIENTRY glWeightPointerOES(GLint size, GLenum type, GLsizei stride, const void* pointer) {
    Pointer(cv::kGlesArrayWeight, size, type, stride, pointer);
}

static int ArrayIndex(const CglContext* ctx, GLenum array) {
    switch (array) {
        case GL_VERTEX_ARRAY:           return (int)cv::kGlesArrayVertex;
        case GL_NORMAL_ARRAY:           return (int)cv::kGlesArrayNormal;
        case GL_COLOR_ARRAY:            return (int)cv::kGlesArrayColor;
        case GL_POINT_SIZE_ARRAY_OES:   return (int)cv::kGlesArrayPointSize;
        case GL_MATRIX_INDEX_ARRAY_OES: return (int)cv::kGlesArrayMatrixIndex;
        case GL_WEIGHT_ARRAY_OES:       return (int)cv::kGlesArrayWeight;
        case GL_TEXTURE_COORD_ARRAY:    return (int)(cv::kGlesArrayTexCoord0 + (ctx->client_active - GL_TEXTURE0));
        default:                        return -1;
    }
}

static void ClientState(UINT op, GLenum array, UINT on) {
    CglContext* ctx = CglEnter();
    int         index;
    if (!ctx) return;
    index = ArrayIndex(ctx, array);
    if (index >= 0) ctx->enabled[index] = on;
    CglOp1(op, kI, array);
    CglLeave();
}

extern "C" void GL_APIENTRY glEnableClientState(GLenum array) {
    ClientState(cv::kGlesOpEnableClientState, array, 1u);
}
extern "C" void GL_APIENTRY glDisableClientState(GLenum array) {
    ClientState(cv::kGlesOpDisableClientState, array, 0u);
}
