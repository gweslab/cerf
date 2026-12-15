#ifndef EGL_CONTEXT_H
#define EGL_CONTEXT_H

#include "cgl_context.h"

CglContext* CglContextFromHandle(EGLContext ctx);
void        CglMarkContextDestroyed(CglContext* ctx);
void        CglReleaseCurrent(void);

#endif
