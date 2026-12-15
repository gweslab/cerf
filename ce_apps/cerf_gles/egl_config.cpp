#include "egl_config.h"

#include "egl_display.h"

#define CGL_CONFIG_COUNT 6

#ifdef CGL_COMMON_LITE
#define CGL_FIRST_DEPTH_VARIANT 2
#else
#define CGL_FIRST_DEPTH_VARIANT 0
#endif

static CglConfig s_configs[CGL_CONFIG_COUNT];
static int       s_config_count;

static void AddConfig(EGLint r, EGLint g, EGLint b, EGLint a, UINT color, EGLint surface_type) {
    static const EGLint kDepth[3]   = {0, 16, 24};
    static const EGLint kStencil[3] = {0, 0, 8};
    static const UINT   kFormat[3]  = {cv::kGlesFormatNone, cv::kGlesFormatDepth16, cv::kGlesFormatDepth24Stencil8};
    int                 i;
    for (i = CGL_FIRST_DEPTH_VARIANT; i < 3; ++i) {
        CglConfig* c    = &s_configs[s_config_count++];
        c->id           = s_config_count;
        c->red          = r;
        c->green        = g;
        c->blue         = b;
        c->alpha        = a;
        c->depth        = kDepth[i];
        c->stencil      = kStencil[i];
        c->surface_type = surface_type;
        c->color_format = color;
        c->depth_format = kFormat[i];
    }
}

void CglBuildConfigs(void) {
    HDC        dc   = GetDC(NULL);
    const int  bpp  = GetDeviceCaps(dc, BITSPIXEL);
    ReleaseDC(NULL, dc);
    s_config_count = 0;
    AddConfig(5, 6, 5, 0, cv::kGlesFormatRgb565, EGL_WINDOW_BIT | EGL_PBUFFER_BIT);
    AddConfig(8, 8, 8, 8, cv::kGlesFormatArgb8888, bpp >= 24 ? EGL_WINDOW_BIT | EGL_PBUFFER_BIT : EGL_PBUFFER_BIT);
}

const CglConfig* CglConfigFromHandle(EGLConfig config) {
    const CglConfig* c = (const CglConfig*)config;
    if (c < s_configs || c >= s_configs + s_config_count) return NULL;
    return c;
}

EGLConfig CglConfigHandle(const CglConfig* config) {
    return (EGLConfig)config;
}

static BOOL Attribute(const CglConfig* c, EGLint attribute, EGLint* value) {
    switch (attribute) {
        case EGL_BUFFER_SIZE:             *value = c->red + c->green + c->blue + c->alpha; return TRUE;
        case EGL_RED_SIZE:                *value = c->red; return TRUE;
        case EGL_GREEN_SIZE:              *value = c->green; return TRUE;
        case EGL_BLUE_SIZE:               *value = c->blue; return TRUE;
        case EGL_ALPHA_SIZE:              *value = c->alpha; return TRUE;
        case EGL_LUMINANCE_SIZE:          *value = 0; return TRUE;
        case EGL_ALPHA_MASK_SIZE:         *value = 0; return TRUE;
        case EGL_COLOR_BUFFER_TYPE:       *value = EGL_RGB_BUFFER; return TRUE;
        case EGL_RENDERABLE_TYPE:         *value = EGL_OPENGL_ES_BIT; return TRUE;
        case EGL_BIND_TO_TEXTURE_RGB:     *value = (c->surface_type & EGL_PBUFFER_BIT) ? EGL_TRUE : EGL_FALSE; return TRUE;
        case EGL_BIND_TO_TEXTURE_RGBA:    *value = (c->surface_type & EGL_PBUFFER_BIT) && c->alpha ? EGL_TRUE : EGL_FALSE; return TRUE;
        case EGL_CONFIG_CAVEAT:           *value = EGL_NONE; return TRUE;
        case EGL_CONFIG_ID:               *value = c->id; return TRUE;
        case EGL_DEPTH_SIZE:              *value = c->depth; return TRUE;
        case EGL_LEVEL:                   *value = 0; return TRUE;
        case EGL_MAX_PBUFFER_WIDTH:       *value = (EGLint)cv::kGlesMaxViewport; return TRUE;
        case EGL_MAX_PBUFFER_HEIGHT:      *value = (EGLint)cv::kGlesMaxViewport; return TRUE;
        case EGL_MAX_PBUFFER_PIXELS:      *value = (EGLint)(cv::kGlesMaxViewport * cv::kGlesMaxViewport); return TRUE;
        case EGL_MAX_SWAP_INTERVAL:       *value = kCglMaxSwapInterval; return TRUE;
        case EGL_MIN_SWAP_INTERVAL:       *value = kCglMinSwapInterval; return TRUE;
        case EGL_NATIVE_RENDERABLE:       *value = EGL_FALSE; return TRUE;
        case EGL_NATIVE_VISUAL_ID:        *value = 0; return TRUE;
        case EGL_NATIVE_VISUAL_TYPE:      *value = EGL_NONE; return TRUE;
        case EGL_SAMPLES:                 *value = 0; return TRUE;
        case EGL_SAMPLE_BUFFERS:          *value = 0; return TRUE;
        case EGL_STENCIL_SIZE:            *value = c->stencil; return TRUE;
        case EGL_SURFACE_TYPE:            *value = c->surface_type; return TRUE;
        case EGL_TRANSPARENT_TYPE:        *value = EGL_NONE; return TRUE;
        case EGL_TRANSPARENT_RED_VALUE:
        case EGL_TRANSPARENT_GREEN_VALUE:
        case EGL_TRANSPARENT_BLUE_VALUE:  *value = 0; return TRUE;
        default:                          return FALSE;
    }
}

enum Criterion { kAtLeast, kExact, kMask, kIgnored };

static Criterion CriterionOf(EGLint attribute) {
    switch (attribute) {
        case EGL_BUFFER_SIZE: case EGL_RED_SIZE: case EGL_GREEN_SIZE: case EGL_BLUE_SIZE: case EGL_ALPHA_SIZE:
        case EGL_DEPTH_SIZE: case EGL_SAMPLE_BUFFERS: case EGL_SAMPLES: case EGL_STENCIL_SIZE:
        case EGL_LUMINANCE_SIZE: case EGL_ALPHA_MASK_SIZE:
            return kAtLeast;
        case EGL_SURFACE_TYPE: case EGL_RENDERABLE_TYPE:
            return kMask;
        case EGL_MAX_PBUFFER_WIDTH: case EGL_MAX_PBUFFER_HEIGHT: case EGL_MAX_PBUFFER_PIXELS:
        case EGL_NATIVE_VISUAL_ID:
            return kIgnored;
        default:
            return kExact;
    }
}

static void RequestedColor(const EGLint* list, EGLint* requested) {
    int i;
    for (i = 0; list && list[i] != EGL_NONE; i += 2) {
        if (list[i] == EGL_RED_SIZE) requested[0] = list[i + 1];
        if (list[i] == EGL_GREEN_SIZE) requested[1] = list[i + 1];
        if (list[i] == EGL_BLUE_SIZE) requested[2] = list[i + 1];
        if (list[i] == EGL_ALPHA_SIZE) requested[3] = list[i + 1];
    }
}

static BOOL Matches(const CglConfig* c, const EGLint* list) {
    EGLint transparent = EGL_NONE;
    EGLint surface     = EGL_WINDOW_BIT;
    BOOL   has_surface = FALSE;
    int    i;
    for (i = 0; list && list[i] != EGL_NONE; i += 2) {
        if (list[i] == EGL_TRANSPARENT_TYPE) transparent = list[i + 1];
        if (list[i] == EGL_SURFACE_TYPE) has_surface = TRUE, surface = list[i + 1];
    }
    if (!has_surface && !(c->surface_type & EGL_WINDOW_BIT)) return FALSE;
    for (i = 0; list && list[i] != EGL_NONE; i += 2) {
        const EGLint a = list[i], want = list[i + 1];
        EGLint       have;
        if (a == EGL_CONFIG_ID && want != EGL_DONT_CARE) return want == c->id;
        if (CriterionOf(a) == kIgnored || want == EGL_DONT_CARE) continue;
        if (a == EGL_NATIVE_VISUAL_TYPE && !(surface & EGL_WINDOW_BIT)) continue;
        if (transparent == EGL_NONE && (a == EGL_TRANSPARENT_RED_VALUE || a == EGL_TRANSPARENT_GREEN_VALUE ||
                                        a == EGL_TRANSPARENT_BLUE_VALUE))
            continue;
        Attribute(c, a, &have);
        switch (CriterionOf(a)) {
            case kAtLeast: if (have < want) return FALSE; break;
            case kMask:    if ((have & want) != want) return FALSE; break;
            default:       if (have != want) return FALSE; break;
        }
    }
    return TRUE;
}

static EGLint ColorBits(const CglConfig* c, const EGLint* requested) {
    const EGLint bits[4] = {c->red, c->green, c->blue, c->alpha};
    EGLint       sum = 0;
    int          i;
    for (i = 0; i < 4; ++i)
        if (requested[i] != 0 && requested[i] != EGL_DONT_CARE) sum += bits[i];
    return sum;
}

static BOOL Before(const CglConfig* a, const CglConfig* b, const EGLint* requested) {
    const EGLint ca = ColorBits(a, requested), cb = ColorBits(b, requested);
    const EGLint ba = a->red + a->green + a->blue + a->alpha, bb = b->red + b->green + b->blue + b->alpha;
    if (ca != cb) return ca > cb;
    if (ba != bb) return ba < bb;
    if (a->depth != b->depth) return a->depth < b->depth;
    if (a->stencil != b->stencil) return a->stencil < b->stencil;
    return a->id < b->id;
}

static BOOL ValidList(const EGLint* list) {
    int i;
    for (i = 0; list && list[i] != EGL_NONE; i += 2) {
        EGLint dummy;
        if (!Attribute(&s_configs[0], list[i], &dummy)) return FALSE;
    }
    return TRUE;
}

extern "C" EGLBoolean EGLAPIENTRY eglGetConfigs(EGLDisplay dpy, EGLConfig* configs, EGLint size, EGLint* count) {
    int i;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    if (!count) return CglEglFail(EGL_BAD_PARAMETER);
    if (!configs) {
        *count = s_config_count;
        return CglEglSucceed();
    }
    for (i = 0; i < s_config_count && i < size; ++i) configs[i] = CglConfigHandle(&s_configs[i]);
    *count = i;
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglChooseConfig(EGLDisplay dpy, const EGLint* list, EGLConfig* configs,
                                                  EGLint size, EGLint* count) {
    const CglConfig* order[CGL_CONFIG_COUNT];
    EGLint           requested[4] = {0, 0, 0, 0};
    int              n = 0, i, j;
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    if (!count) return CglEglFail(EGL_BAD_PARAMETER);
    if (!ValidList(list)) return CglEglFail(EGL_BAD_ATTRIBUTE);
    RequestedColor(list, requested);
    for (i = 0; i < s_config_count; ++i)
        if (Matches(&s_configs[i], list)) order[n++] = &s_configs[i];
    for (i = 1; i < n; ++i)
        for (j = i; j > 0 && Before(order[j], order[j - 1], requested); --j) {
            const CglConfig* t = order[j];
            order[j]           = order[j - 1];
            order[j - 1]       = t;
        }
    if (!configs) {
        *count = n;
        return CglEglSucceed();
    }
    for (i = 0; i < n && i < size; ++i) configs[i] = CglConfigHandle(order[i]);
    *count = i;
    return CglEglSucceed();
}

extern "C" EGLBoolean EGLAPIENTRY eglGetConfigAttrib(EGLDisplay dpy, EGLConfig config, EGLint attribute,
                                                     EGLint* value) {
    const CglConfig* c = CglConfigFromHandle(config);
    if (!CglDisplayCheck(dpy)) return EGL_FALSE;
    if (!c) return CglEglFail(EGL_BAD_CONFIG);
    if (!value || !Attribute(c, attribute, value)) return CglEglFail(EGL_BAD_ATTRIBUTE);
    return CglEglSucceed();
}
