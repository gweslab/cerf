#ifndef CGL_CONTEXT_H
#define CGL_CONTEXT_H

#include "cgl.h"

struct CglConfig {
    EGLint id;
    EGLint red, green, blue, alpha;
    EGLint depth, stencil;
    EGLint surface_type;
    UINT   color_format;
    UINT   depth_format;
};

struct CglBuffer {
    UINT handle;
    UINT pa;
    UINT stride;
    UINT format;
};

struct CglContext;

const EGLint kCglMinSwapInterval = 0;
const EGLint kCglMaxSwapInterval = 200;

struct CglSurface {
    const CglConfig* config;
    CglContext*      owner;
    HWND             window;
    EGLint           width, height;
    CglBuffer        color;
    CglBuffer        depth;
    EGLint           swap_behavior;
    EGLint           texture_format;
    EGLint           texture_target;
    EGLint           mipmap_texture;
    EGLint           mipmap_level;
    UINT             texture_bound;
    UINT             destroyed;
    EGLint           swap_interval;
    UINT             shown;
    DWORD            shown_at;
    DWORD            refresh_origin;
    UINT             ancillary_stale;
};

struct CglArray {
    UINT        size;
    UINT        type;
    UINT        stride;
    const BYTE* pointer;
    UINT        buffer;
};

struct CglContext {
    UINT             id;
    const CglConfig* config;
    CglSurface*      draw;
    CglSurface*      read;
    DWORD            thread;
    UINT             destroyed;
    GLenum           error;
    UINT             client_active;
    UINT             server_active;
    UINT             texture_2d[cv::kGlesTextureUnits];
    UINT             lighting;
    UINT             enabled[cv::kGlesArrayCount];
    CglArray         arrays[cv::kGlesArrayCount];
    UINT             array_buffer;
    UINT             element_buffer;
    UINT             unpack_alignment;
    UINT             pack_alignment;
};

void        CglThreadInit(void);
CglContext* CglCurrentContext(void);
void        CglSetCurrentContext(CglContext* ctx);
EGLint      CglThreadError(void);
void        CglSetThreadError(EGLint error);

CglContext* CglEnter(void);
void        CglLeave(void);
void        CglInvalidateHostBinding(void);
void        CglBindHostRead(CglContext* ctx, const CglSurface* read);
void        CglForgetHostContext(CglContext* ctx);
void        CglSetError(CglContext* ctx, GLenum error);

void*       CglAlloc(UINT bytes);
void        CglFree(void* p);

#endif
