#ifndef EGL_CONFIG_H
#define EGL_CONFIG_H

#include "cgl_context.h"

void             CglBuildConfigs(void);
const CglConfig* CglConfigFromHandle(EGLConfig config);
EGLConfig        CglConfigHandle(const CglConfig* config);

#endif
