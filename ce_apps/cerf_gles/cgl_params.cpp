#include "cgl_params.h"

UINT CglLightValues(GLenum pname) {
    switch (pname) {
        case GL_AMBIENT:
        case GL_DIFFUSE:
        case GL_SPECULAR:
        case GL_POSITION:       return 4u;
        case GL_SPOT_DIRECTION: return 3u;
        default:                return 1u;
    }
}

UINT CglLightModelValues(GLenum pname) {
    return pname == GL_LIGHT_MODEL_AMBIENT ? 4u : 1u;
}

UINT CglMaterialValues(GLenum pname) {
    switch (pname) {
        case GL_AMBIENT:
        case GL_DIFFUSE:
        case GL_SPECULAR:
        case GL_EMISSION:
        case GL_AMBIENT_AND_DIFFUSE: return 4u;
        default:                     return 1u;
    }
}

UINT CglFogValues(GLenum pname) {
    return pname == GL_FOG_COLOR ? 4u : 1u;
}

UINT CglTexEnvValues(GLenum pname) {
    return pname == GL_TEXTURE_ENV_COLOR ? 4u : 1u;
}

UINT CglTexParameterValues(GLenum pname) {
    return pname == GL_TEXTURE_CROP_RECT_OES ? 4u : 1u;
}

UINT CglPointParameterValues(GLenum pname) {
    return pname == GL_POINT_DISTANCE_ATTENUATION ? 3u : 1u;
}
