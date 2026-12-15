#include <windows.h>
#include <string.h>

typedef int GLfixed;
typedef unsigned int GLenum;
typedef int GLint;
typedef int GLsizei;
typedef unsigned int GLuint;
typedef unsigned int GLbitfield;
typedef void* EGLDisplay;
typedef void* EGLConfig;
typedef void* EGLSurface;
typedef void* EGLContext;
typedef int EGLint;

#define FX(v) ((GLfixed)((v) * 65536))

#define GL_DEPTH_BUFFER_BIT 0x00000100
#define GL_COLOR_BUFFER_BIT 0x00004000
#define GL_POINTS 0x0000
#define GL_LINES 0x0001
#define GL_LINE_STRIP 0x0003
#define GL_TRIANGLE_STRIP 0x0005
#define GL_LESS 0x0201
#define GL_FRONT_AND_BACK 0x0408
#define GL_POINT_SMOOTH 0x0B10
#define GL_LINE_SMOOTH 0x0B20
#define GL_LIGHTING 0x0B50
#define GL_LIGHT_MODEL_TWO_SIDE 0x0B52
#define GL_FOG 0x0B60
#define GL_FOG_START 0x0B63
#define GL_FOG_END 0x0B64
#define GL_FOG_MODE 0x0B65
#define GL_FOG_COLOR 0x0B66
#define GL_DEPTH_TEST 0x0B71
#define GL_TEXTURE_2D 0x0DE1
#define GL_UNSIGNED_BYTE 0x1401
#define GL_FIXED 0x140C
#define GL_DIFFUSE 0x1201
#define GL_SPECULAR 0x1202
#define GL_POSITION 0x1203
#define GL_SHININESS 0x1601
#define GL_MODELVIEW 0x1700
#define GL_PROJECTION 0x1701
#define GL_RGB 0x1907
#define GL_FLAT 0x1D00
#define GL_SMOOTH 0x1D01
#define GL_MODULATE 0x2100
#define GL_TEXTURE_ENV_MODE 0x2200
#define GL_TEXTURE_ENV 0x2300
#define GL_NEAREST 0x2600
#define GL_LINEAR 0x2601
#define GL_TEXTURE_MAG_FILTER 0x2800
#define GL_TEXTURE_MIN_FILTER 0x2801
#define GL_LIGHT0 0x4000
#define GL_POLYGON_OFFSET_FILL 0x8037
#define GL_VERTEX_ARRAY 0x8074
#define GL_NORMAL_ARRAY 0x8075
#define GL_COLOR_ARRAY 0x8076
#define GL_TEXTURE_COORD_ARRAY 0x8078
#define GL_TEXTURE0 0x84C0
#define GL_TEXTURE1 0x84C1
#define EGL_BLUE_SIZE 0x3022
#define EGL_GREEN_SIZE 0x3023
#define EGL_RED_SIZE 0x3024
#define EGL_DEPTH_SIZE 0x3025
#define EGL_SAMPLES 0x3031
#define EGL_SAMPLE_BUFFERS 0x3032
#define EGL_SURFACE_TYPE 0x3033
#define EGL_NONE 0x3038
#define EGL_WINDOW_BIT 0x0004
#define GL_RGBA 0x1908
#define GL_UNSIGNED_SHORT_5_6_5 0x8363
#define DEPTH_TEST_SIZE 48
#define DEPTH_TEST_LEFT 100
#define DEPTH_TEST_TOP 200

typedef struct {
    EGLDisplay (*eglGetDisplay)(void*);
    unsigned (*eglInitialize)(EGLDisplay, EGLint*, EGLint*);
    unsigned (*eglChooseConfig)(EGLDisplay, const EGLint*, EGLConfig*, EGLint, EGLint*);
    EGLSurface (*eglCreateWindowSurface)(EGLDisplay, EGLConfig, HWND, const EGLint*);
    EGLContext (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint*);
    unsigned (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    unsigned (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    void (*glClearColorx)(GLfixed, GLfixed, GLfixed, GLfixed);
    void (*glClear)(GLbitfield);
    void (*glViewport)(GLint, GLint, GLsizei, GLsizei);
    void (*glMatrixMode)(GLenum);
    void (*glLoadIdentity)(void);
    void (*glOrthox)(GLfixed, GLfixed, GLfixed, GLfixed, GLfixed, GLfixed);
    void (*glEnable)(GLenum);
    void (*glDisable)(GLenum);
    void (*glEnableClientState)(GLenum);
    void (*glDisableClientState)(GLenum);
    void (*glVertexPointer)(GLint, GLenum, GLsizei, const void*);
    void (*glColorPointer)(GLint, GLenum, GLsizei, const void*);
    void (*glTexCoordPointer)(GLint, GLenum, GLsizei, const void*);
    void (*glNormalPointer)(GLenum, GLsizei, const void*);
    void (*glDrawArrays)(GLenum, GLint, GLsizei);
    void (*glGenTextures)(GLsizei, GLuint*);
    void (*glBindTexture)(GLenum, GLuint);
    void (*glTexImage2D)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*);
    void (*glTexParameterx)(GLenum, GLenum, GLfixed);
    void (*glTexEnvx)(GLenum, GLenum, GLfixed);
    void (*glActiveTexture)(GLenum);
    void (*glClientActiveTexture)(GLenum);
    void (*glFogx)(GLenum, GLfixed);
    void (*glFogxv)(GLenum, const GLfixed*);
    void (*glPolygonOffsetx)(GLfixed, GLfixed);
    void (*glShadeModel)(GLenum);
    void (*glColor4x)(GLfixed, GLfixed, GLfixed, GLfixed);
    void (*glLightxv)(GLenum, GLenum, const GLfixed*);
    void (*glLightModelx)(GLenum, GLfixed);
    void (*glMaterialxv)(GLenum, GLenum, const GLfixed*);
    void (*glMaterialx)(GLenum, GLenum, GLfixed);
    void (*glDepthFunc)(GLenum);
    void (*glPointSizex)(GLfixed);
    void (*glLineWidthx)(GLfixed);
    void (*glDepthMask)(unsigned char);
    void (*glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*);
    unsigned (*eglCopyBuffers)(EGLDisplay, EGLSurface, HBITMAP);
} Gles;

typedef struct {
    int samples;
    int panels;
    int depth;
    int read;
    int nocolor;
} Mode;

static const WCHAR* const kNames[] = {
    L"eglGetDisplay", L"eglInitialize", L"eglChooseConfig", L"eglCreateWindowSurface", L"eglCreateContext",
    L"eglMakeCurrent", L"eglSwapBuffers", L"glClearColorx", L"glClear", L"glViewport", L"glMatrixMode",
    L"glLoadIdentity", L"glOrthox", L"glEnable", L"glDisable", L"glEnableClientState", L"glDisableClientState",
    L"glVertexPointer", L"glColorPointer", L"glTexCoordPointer", L"glNormalPointer", L"glDrawArrays",
    L"glGenTextures", L"glBindTexture", L"glTexImage2D", L"glTexParameterx", L"glTexEnvx", L"glActiveTexture",
    L"glClientActiveTexture", L"glFogx", L"glFogxv", L"glPolygonOffsetx", L"glShadeModel", L"glColor4x",
    L"glLightxv", L"glLightModelx", L"glMaterialxv", L"glMaterialx", L"glDepthFunc", L"glPointSizex",
    L"glLineWidthx", L"glDepthMask", L"glReadPixels", L"eglCopyBuffers"};

static int g_done;

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_LBUTTONDOWN) {
        g_done = 1;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int Load(Gles* gl) {
    HMODULE module = LoadLibraryW(L"libGLES_CL.dll");
    FARPROC* slot  = (FARPROC*)gl;
    int      i;
    if (module == NULL) return 0;
    for (i = 0; i < (int)(sizeof(kNames) / sizeof(kNames[0])); ++i) {
        slot[i] = GetProcAddressW(module, kNames[i]);
        if (slot[i] == NULL) return 0;
    }
    return 1;
}

static void Quad(Gles* gl, int x, int y, int w, int h, GLfixed z) {
    GLfixed v[12];
    v[0] = FX(x);     v[1] = FX(y);     v[2] = z;
    v[3] = FX(x + w); v[4] = FX(y);     v[5] = z;
    v[6] = FX(x);     v[7] = FX(y + h); v[8] = z;
    v[9] = FX(x + w); v[10] = FX(y + h); v[11] = z;
    gl->glVertexPointer(3, GL_FIXED, 0, v);
    gl->glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
}

static void ColouredStrip(Gles* gl, int x, int y) {
    static const GLfixed colours[16] = {FX(1), 0, 0, FX(1), 0, FX(1), 0, FX(1), 0, 0, FX(1), FX(1),
                                        FX(1), FX(1), FX(1), FX(1)};
    gl->glEnableClientState(GL_COLOR_ARRAY);
    gl->glColorPointer(4, GL_FIXED, 0, colours);
    Quad(gl, x + 20, y + 20, 200, 120, 0);
    gl->glDisableClientState(GL_COLOR_ARRAY);
}

static void Points(Gles* gl, int x, int y) {
    GLfixed v[18];
    int     i;
    for (i = 0; i < 6; ++i) {
        v[3 * i]     = FX(x + 20 + 40 * i);
        v[3 * i + 1] = FX(y + 40);
        v[3 * i + 2] = 0;
    }
    gl->glColor4x(FX(1), FX(1), 0, FX(1));
    gl->glVertexPointer(3, GL_FIXED, 0, v);
    gl->glDrawArrays(GL_POINTS, 0, 6);
    for (i = 0; i < 6; ++i) v[3 * i + 1] = FX(y + 110);
    gl->glEnable(GL_POINT_SMOOTH);
    gl->glPointSizex(FX(8));
    gl->glDrawArrays(GL_POINTS, 0, 6);
    gl->glDisable(GL_POINT_SMOOTH);
    gl->glPointSizex(FX(1));
}

static void Lines(Gles* gl, int x, int y) {
    GLfixed v[15];
    v[0] = FX(x + 10);  v[1] = FX(y + 10);  v[2] = 0;
    v[3] = FX(x + 230); v[4] = FX(y + 70);  v[5] = 0;
    v[6] = FX(x + 10);  v[7] = FX(y + 150); v[8] = 0;
    v[9] = FX(x + 120); v[10] = FX(y + 20); v[11] = 0;
    v[12] = FX(x + 230); v[13] = FX(y + 150); v[14] = 0;
    gl->glColor4x(0, FX(1), FX(1), FX(1));
    gl->glVertexPointer(3, GL_FIXED, 0, v);
    gl->glDrawArrays(GL_LINES, 0, 2);
    gl->glEnable(GL_LINE_SMOOTH);
    gl->glLineWidthx(FX(4));
    gl->glDrawArrays(GL_LINE_STRIP, 2, 3);
    gl->glDisable(GL_LINE_SMOOTH);
    gl->glLineWidthx(FX(1));
}

static void MakeTexture(Gles* gl, GLuint name, int checker) {
    unsigned char texels[8 * 8 * 3];
    int           i;
    for (i = 0; i < 64; ++i) {
        const int on = checker ? (((i & 7) ^ (i >> 3)) & 1) : (i & 7) * 32;
        texels[3 * i]     = checker ? (unsigned char)(on ? 255 : 40) : 255;
        texels[3 * i + 1] = checker ? (unsigned char)(on ? 255 : 40) : (unsigned char)on;
        texels[3 * i + 2] = checker ? 255 : (unsigned char)(255 - on);
    }
    gl->glBindTexture(GL_TEXTURE_2D, name);
    gl->glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB, 8, 8, 0, GL_RGB, GL_UNSIGNED_BYTE, texels);
    gl->glTexParameterx(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    gl->glTexParameterx(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    gl->glTexEnvx(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, GL_MODULATE);
}

static void TwoTextures(Gles* gl, const GLuint* names, int x, int y) {
    static const GLfixed uv0[8] = {0, 0, FX(2), 0, 0, FX(2), FX(2), FX(2)};
    static const GLfixed uv1[8] = {0, 0, FX(1), 0, 0, FX(1), FX(1), FX(1)};
    int                  unit;
    for (unit = 0; unit < 2; ++unit) {
        gl->glActiveTexture(GL_TEXTURE0 + unit);
        gl->glEnable(GL_TEXTURE_2D);
        gl->glBindTexture(GL_TEXTURE_2D, names[unit]);
        gl->glTexEnvx(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, GL_MODULATE);
        gl->glClientActiveTexture(GL_TEXTURE0 + unit);
        gl->glEnableClientState(GL_TEXTURE_COORD_ARRAY);
        gl->glTexCoordPointer(2, GL_FIXED, 0, unit == 0 ? uv0 : uv1);
    }
    gl->glColor4x(FX(1), FX(1), FX(1), FX(1));
    Quad(gl, x + 20, y + 20, 200, 120, 0);
    for (unit = 1; unit >= 0; --unit) {
        gl->glActiveTexture(GL_TEXTURE0 + unit);
        gl->glDisable(GL_TEXTURE_2D);
        gl->glClientActiveTexture(GL_TEXTURE0 + unit);
        gl->glDisableClientState(GL_TEXTURE_COORD_ARRAY);
    }
}

static void Fog(Gles* gl, int x, int y) {
    static const GLfixed fog_colour[4] = {0, FX(0.5), FX(1), FX(1)};
    GLfixed              v[12];
    v[0] = FX(x + 20);  v[1] = FX(y + 20);  v[2] = 0;
    v[3] = FX(x + 220); v[4] = FX(y + 20);  v[5] = FX(-0.9);
    v[6] = FX(x + 20);  v[7] = FX(y + 140); v[8] = 0;
    v[9] = FX(x + 220); v[10] = FX(y + 140); v[11] = FX(-0.9);
    gl->glEnable(GL_FOG);
    gl->glFogx(GL_FOG_MODE, GL_LINEAR);
    gl->glFogx(GL_FOG_START, 0);
    gl->glFogx(GL_FOG_END, FX(1));
    gl->glFogxv(GL_FOG_COLOR, fog_colour);
    gl->glColor4x(FX(1), 0, 0, FX(1));
    gl->glVertexPointer(3, GL_FIXED, 0, v);
    gl->glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    gl->glDisable(GL_FOG);
}

static void PolygonOffset(Gles* gl, int x, int y) {
    gl->glEnable(GL_DEPTH_TEST);
    gl->glDepthFunc(GL_LESS);
    gl->glColor4x(FX(1), 0, 0, FX(1));
    Quad(gl, x + 20, y + 20, 200, 120, FX(-0.5));
    gl->glEnable(GL_POLYGON_OFFSET_FILL);
    gl->glPolygonOffsetx(0, FX(-4));
    gl->glColor4x(0, FX(1), 0, FX(1));
    Quad(gl, x + 70, y + 50, 100, 60, FX(-0.5));
    gl->glDisable(GL_POLYGON_OFFSET_FILL);
    gl->glDisable(GL_DEPTH_TEST);
}

static void Lit(Gles* gl, int x, int y) {
    static const GLfixed position[4] = {0, 0, FX(1), 0};
    static const GLfixed white[4]    = {FX(1), FX(1), FX(1), FX(1)};
    static const GLfixed orange[4]   = {FX(1), FX(0.5), 0, FX(1)};
    static const GLfixed normals[12] = {0, 0, FX(1), 0, 0, FX(1), 0, 0, FX(1), 0, 0, FX(1)};
    gl->glEnable(GL_LIGHTING);
    gl->glEnable(GL_LIGHT0);
    gl->glLightxv(GL_LIGHT0, GL_POSITION, position);
    gl->glLightxv(GL_LIGHT0, GL_DIFFUSE, white);
    gl->glLightxv(GL_LIGHT0, GL_SPECULAR, white);
    gl->glLightModelx(GL_LIGHT_MODEL_TWO_SIDE, FX(1));
    gl->glMaterialxv(GL_FRONT_AND_BACK, GL_DIFFUSE, orange);
    gl->glMaterialxv(GL_FRONT_AND_BACK, GL_SPECULAR, white);
    gl->glMaterialx(GL_FRONT_AND_BACK, GL_SHININESS, FX(16));
    gl->glEnableClientState(GL_NORMAL_ARRAY);
    gl->glNormalPointer(GL_FIXED, 0, normals);
    Quad(gl, x + 20, y + 20, 200, 120, 0);
    gl->glDisableClientState(GL_NORMAL_ARRAY);
    gl->glLightModelx(GL_LIGHT_MODEL_TWO_SIDE, 0);
    gl->glDisable(GL_LIGHTING);
}

static void Flat(Gles* gl, int x, int y) {
    gl->glShadeModel(GL_FLAT);
    ColouredStrip(gl, x, y);
    gl->glShadeModel(GL_SMOOTH);
}

static void QuadFx(Gles* gl, GLfixed x0, GLfixed y0, GLfixed x1, GLfixed y1, GLfixed z) {
    GLfixed v[12];
    v[0] = x0; v[1] = y0;  v[2] = z;
    v[3] = x1; v[4] = y0;  v[5] = z;
    v[6] = x0; v[7] = y1;  v[8] = z;
    v[9] = x1; v[10] = y1; v[11] = z;
    gl->glVertexPointer(3, GL_FIXED, 0, v);
    gl->glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
}

static void EdgeTest(Gles* gl) {
    gl->glClearColorx(0, 0, 0, FX(1));
    gl->glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    gl->glColor4x(FX(1), FX(1), FX(1), FX(1));
    QuadFx(gl, FX(10.5), 0, FX(40.5), FX(100), 0);
    QuadFx(gl, FX(60), FX(10.5), FX(110), FX(40.5), 0);
}

static void DepthFrame(Gles* gl, int frame) {
    gl->glClearColorx(0, 0, FX(1), FX(1));
    if (frame == 0) {
        gl->glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
        gl->glDepthMask(1);
        gl->glColor4x(FX(1), 0, 0, FX(1));
        QuadFx(gl, 0, 0, FX(DEPTH_TEST_SIZE / 2), FX(DEPTH_TEST_SIZE), FX(0.5));
        return;
    }
    gl->glClear(GL_COLOR_BUFFER_BIT);
    gl->glDepthMask(0);
    gl->glColor4x(0, FX(1), 0, FX(1));
    QuadFx(gl, 0, 0, FX(DEPTH_TEST_SIZE), FX(DEPTH_TEST_SIZE), 0);
}

static void Panels(Gles* gl, const GLuint* names) {
    gl->glClearColorx(FX(0.1), FX(0.1), FX(0.1), FX(1));
    gl->glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    ColouredStrip(gl, 0, 480);
    Points(gl, 240, 480);
    Lines(gl, 0, 320);
    TwoTextures(gl, names, 240, 320);
    Fog(gl, 0, 160);
    PolygonOffset(gl, 240, 160);
    Lit(gl, 0, 0);
    Flat(gl, 240, 0);
}

static void ReadBack(Gles* gl, EGLDisplay display, EGLSurface surface, int width, int height) {
    static const int kSpots[2][2] = {{4, 4}, {40, 40}};
    unsigned char    rgba[4];
    unsigned short   rgb565 = 0;
    BITMAPINFO       info;
    void*            bits = NULL;
    HDC              screen = GetDC(NULL);
    HBITMAP          dib;
    WCHAR            line[96];
    int              i;
    gl->glClearColorx(FX(0.25), FX(0.5), FX(0.75), FX(1));
    gl->glClear(GL_COLOR_BUFFER_BIT);
    gl->glColor4x(FX(1), 0, 0, FX(1));
    Quad(gl, 0, 0, 16, 16, 0);
    for (i = 0; i < 2; ++i) {
        gl->glReadPixels(kSpots[i][0], kSpots[i][1], 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        gl->glReadPixels(kSpots[i][0], kSpots[i][1], 1, 1, GL_RGB, GL_UNSIGNED_SHORT_5_6_5, &rgb565);
        wsprintfW(line, L"GLESP read %d,%d rgba %d %d %d %d rgb565 %04X\n", kSpots[i][0], kSpots[i][1], rgba[0],
                  rgba[1], rgba[2], rgba[3], rgb565);
        OutputDebugStringW(line);
    }
    memset(&info, 0, sizeof(info));
    info.bmiHeader.biSize        = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth       = width;
    info.bmiHeader.biHeight      = -height;
    info.bmiHeader.biPlanes      = 1;
    info.bmiHeader.biBitCount    = 32;
    info.bmiHeader.biCompression = BI_RGB;
    dib = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, screen);
    if (!dib || !bits) return;
    wsprintfW(line, L"GLESP copy result %d\n", gl->eglCopyBuffers(display, surface, dib));
    OutputDebugStringW(line);
    for (i = 0; i < 2; ++i) {
        const DWORD* row = (const DWORD*)bits + (height - 1 - kSpots[i][1]) * width;
        wsprintfW(line, L"GLESP copy %d,%d xrgb %08X\n", kSpots[i][0], kSpots[i][1], row[kSpots[i][0]]);
        OutputDebugStringW(line);
    }
    DeleteObject(dib);
}

static Mode ParseMode(void) {
    WCHAR path[MAX_PATH];
    Mode  mode;
    memset(&mode, 0, sizeof(mode));
    GetModuleFileNameW(NULL, path, MAX_PATH);
    if (wcsstr(path, L"aa2") != NULL) mode.samples = 2;
    if (wcsstr(path, L"aa4") != NULL) mode.samples = 4;
    mode.panels = (mode.samples == 0 && wcsstr(path, L"depth") == NULL && wcsstr(path, L"edge") == NULL) ||
                  wcsstr(path, L"panels") != NULL;
    mode.depth   = wcsstr(path, L"depth") != NULL;
    mode.read    = wcsstr(path, L"read") != NULL;
    mode.nocolor = wcsstr(path, L"nocolor") != NULL;
    return mode;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show) {
    EGLint     attributes[] = {EGL_RED_SIZE, 5, EGL_GREEN_SIZE, 6, EGL_BLUE_SIZE, 5, EGL_DEPTH_SIZE, 16,
                               EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_SAMPLE_BUFFERS, 0, EGL_SAMPLES, 0, EGL_NONE};
    const Mode mode = ParseMode();
    Gles       gl;
    WNDCLASSW  wc;
    HWND       hwnd;
    EGLDisplay display;
    EGLConfig  config;
    EGLSurface surface;
    EGLContext context;
    EGLint     count = 0;
    GLuint     names[2];
    int        frame;
    MSG        msg;
    WCHAR      line[96];
    const int  left   = mode.depth ? DEPTH_TEST_LEFT : 0;
    const int  top    = mode.depth ? DEPTH_TEST_TOP : 0;
    const int  width  = mode.depth ? DEPTH_TEST_SIZE : GetSystemMetrics(SM_CXSCREEN);
    const int  height = mode.depth ? DEPTH_TEST_SIZE : GetSystemMetrics(SM_CYSCREEN);
    if (!Load(&gl)) return 1;
    if (mode.nocolor) attributes[1] = attributes[3] = attributes[5] = 0;
    attributes[11] = 1;
    attributes[13] = mode.samples;
    if (mode.samples == 0) attributes[10] = EGL_NONE;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = instance;
    wc.lpszClassName = L"CerfGlesProbe";
    RegisterClassW(&wc);
    hwnd = CreateWindowW(L"CerfGlesProbe", L"GLES probe", WS_POPUP | WS_VISIBLE, left, top, width, height, NULL,
                         NULL, instance, NULL);
    display = gl.eglGetDisplay(NULL);
    if (!gl.eglInitialize(display, NULL, NULL)) return 2;
    if (!gl.eglChooseConfig(display, attributes, &config, 1, &count) || count == 0) return 3;
    surface = gl.eglCreateWindowSurface(display, config, hwnd, NULL);
    context = gl.eglCreateContext(display, config, NULL, NULL);
    if (surface == NULL || context == NULL || !gl.eglMakeCurrent(display, surface, surface, context)) return 4;
    wsprintfW(line, L"GLESP mode samples %d panels %d depth %d surface %dx%d\n", mode.samples, mode.panels,
              mode.depth, width, height);
    OutputDebugStringW(line);
    {
        RECT  window;
        POINT origin = {0, 0};
        GetWindowRect(hwnd, &window);
        ClientToScreen(hwnd, &origin);
        wsprintfW(line, L"GLESP window %d,%d-%d,%d client origin %d,%d\n", window.left, window.top, window.right,
                  window.bottom, origin.x, origin.y);
        OutputDebugStringW(line);
    }
    gl.glViewport(0, 0, width, height);
    gl.glMatrixMode(GL_PROJECTION);
    gl.glLoadIdentity();
    gl.glOrthox(0, FX(width), 0, FX(height), FX(-1), FX(1));
    gl.glMatrixMode(GL_MODELVIEW);
    gl.glLoadIdentity();
    gl.glEnableClientState(GL_VERTEX_ARRAY);
    gl.glGenTextures(2, names);
    MakeTexture(&gl, names[0], 1);
    MakeTexture(&gl, names[1], 0);
    if (mode.read) {
        ReadBack(&gl, display, surface, width, height);
        DestroyWindow(hwnd);
        return 0;
    }
    if (mode.depth) {
        gl.glEnable(GL_DEPTH_TEST);
        gl.glDepthFunc(GL_LESS);
    }
    for (frame = 0; frame < 3000 && !g_done; ++frame) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (mode.depth) DepthFrame(&gl, frame);
        else if (mode.panels) Panels(&gl, names);
        else EdgeTest(&gl);
        gl.eglSwapBuffers(display, surface);
        if (frame == 2) OutputDebugStringW(L"GLESP frame 2 shown\n");
    }
    DestroyWindow(hwnd);
    return 0;
}
