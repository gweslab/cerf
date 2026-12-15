#ifndef CGL_NAMES_H
#define CGL_NAMES_H

#include "cgl_context.h"

typedef void (*CglForgetName)(CglContext* ctx, GLuint name);

void CglGenNames(UINT op, GLsizei n, GLuint* names);
void CglDeleteNames(UINT op, GLsizei n, const GLuint* names, CglForgetName forget);

#endif
