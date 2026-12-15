#ifndef CGL_READBACK_H
#define CGL_READBACK_H

#include "cgl_context.h"

UINT CglReadTexelBytes(const CglSurface* read, GLenum format, GLenum type);
void CglReadback(CglContext* ctx, const CglSurface* read, GLint x, GLint y, GLsizei width, GLsizei height,
                 GLenum format, GLenum type, BYTE* out);

#endif
