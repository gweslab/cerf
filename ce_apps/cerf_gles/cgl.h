#ifndef CGL_H
#define CGL_H

#define KHRONOS_STATIC 1
#define GL_GLEXT_PROTOTYPES 1

#include <windows.h>

#if defined(_MSC_VER) && _MSC_VER < 1300
typedef int intptr_t;
#endif

#include <GLES/gl.h>
#include <GLES/glext.h>
#include <EGL/egl.h>

#include "cerfcore/peripherals/cerf_virt/cerf_virt_gles.h"
#include "cerfcore/peripherals/cerf_virt/cerf_virt_gles_sizes.h"

namespace cv = cerfcore::CerfVirt;

typedef unsigned int CglWord;

inline CglWord CglBits(GLfloat f) {
    union {
        GLfloat f;
        CglWord w;
    } u;
    u.f = f;
    return u.w;
}

inline GLfloat CglFloat(CglWord w) {
    union {
        GLfloat f;
        CglWord w;
    } u;
    u.w = w;
    return u.f;
}

#endif
