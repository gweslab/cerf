#ifndef CGL_PARAMS_H
#define CGL_PARAMS_H

#include "cgl.h"

UINT CglLightValues(GLenum pname);
UINT CglLightModelValues(GLenum pname);
UINT CglMaterialValues(GLenum pname);
UINT CglFogValues(GLenum pname);
UINT CglTexEnvValues(GLenum pname);
UINT CglTexParameterValues(GLenum pname);
UINT CglPointParameterValues(GLenum pname);

#endif
