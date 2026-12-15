#include "cgl_send.h"

static const char kVendor[]   = "CERF";
static const char kRenderer[] = "CERF Guest Additions";
#if defined(CGL_COMMON_LITE)
static const char kVersion[] = "OpenGL ES-CL 1.1";
#else
static const char kVersion[] = "OpenGL ES-CM 1.1";
#endif
static const char kExtensions[] =
    "GL_OES_byte_coordinates GL_OES_fixed_point GL_OES_read_format "
    "GL_OES_query_matrix GL_OES_compressed_paletted_texture GL_OES_draw_texture GL_OES_matrix_palette "
    "GL_OES_point_sprite GL_OES_point_size_array GL_IMG_texture_compression_pvrtc "
    "GL_EXT_texture_compression_dxt1";

extern "C" const GLubyte* GL_APIENTRY glGetString(GLenum name) {
    CglContext* ctx = CglEnter();
    const char* text = NULL;
    if (!ctx) return NULL;
    switch (name) {
        case GL_VENDOR:     text = kVendor; break;
        case GL_RENDERER:   text = kRenderer; break;
        case GL_VERSION:    text = kVersion; break;
        case GL_EXTENSIONS: text = kExtensions; break;
        default:            CglSetError(ctx, GL_INVALID_ENUM); break;
    }
    CglLeave();
    return (const GLubyte*)text;
}

static int PointerIndex(const CglContext* ctx, GLenum pname) {
    switch (pname) {
        case GL_VERTEX_ARRAY_POINTER:           return (int)cv::kGlesArrayVertex;
        case GL_NORMAL_ARRAY_POINTER:           return (int)cv::kGlesArrayNormal;
        case GL_COLOR_ARRAY_POINTER:            return (int)cv::kGlesArrayColor;
        case GL_POINT_SIZE_ARRAY_POINTER_OES:   return (int)cv::kGlesArrayPointSize;
        case GL_MATRIX_INDEX_ARRAY_POINTER_OES: return (int)cv::kGlesArrayMatrixIndex;
        case GL_WEIGHT_ARRAY_POINTER_OES:       return (int)cv::kGlesArrayWeight;
        case GL_TEXTURE_COORD_ARRAY_POINTER:
            return (int)(cv::kGlesArrayTexCoord0 + (ctx->client_active - GL_TEXTURE0));
        default:                                return -1;
    }
}

extern "C" void GL_APIENTRY glGetPointerv(GLenum pname, void** params) {
    CglContext* ctx = CglEnter();
    int         index;
    if (!ctx) return;
    index = PointerIndex(ctx, pname);
    if (index < 0) CglSetError(ctx, GL_INVALID_ENUM);
    else *params = (void*)ctx->arrays[index].pointer;
    CglLeave();
}
