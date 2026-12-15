#include <windows.h>

#define FRAME_WIDTH 32
#define FRAME_HEIGHT 16
#define CONVERT_TO_YUV422 1
#define CONVERT_TO_RGB888 2
#define BYTES_PER_LINE 32
#define OVERLAY_LEFT 100
#define OVERLAY_TOP 100
#define OVERLAY_HOLD_MS 3000
#define OVERLAY_SETTLE_MS 100
#define ATTRIBUTE_WORDS 20
#define ATTRIBUTE_DESTINATION 0x1
#define ATTRIBUTE_SOURCE 0x2
#define ATTRIBUTE_ENABLE 0x10
#define ENABLE_WORD 14

typedef int (*InitialiseFn)(void);
typedef int (*FrameDimensionsFn)(int height, int width);
typedef int (*FrameAllocateFn)(void** frames, unsigned count);
typedef int (*FcFrameAllocateFn)(void** frame, int type);
typedef int (*FrameBeginAccessFn)(void* frame, unsigned char** data, unsigned* stride, int flush);
typedef int (*FrameEndAccessFn)(void* frame);
typedef int (*FrameConvertFn)(void* destination, void* source);
typedef int (*DisplayInitialiseFn)(void);
typedef int (*OverlaySetAttributesFn)(WORD* attributes, void* frame);
typedef int (*OverlayFlipSurfaceFn)(void* frame, int mode, unsigned reserved);

typedef struct {
    InitialiseFn           Initialise;
    FrameDimensionsFn      FrameDimensions;
    FrameAllocateFn        FrameAllocate;
    FcFrameAllocateFn      FcFrameAllocate;
    FrameBeginAccessFn     FrameBeginAccess;
    FrameEndAccessFn       FrameEndAccess;
    FrameConvertFn         FrameConvert;
    DisplayInitialiseFn    DisplayInitialise;
    OverlaySetAttributesFn OverlaySetAttributes;
    OverlayFlipSurfaceFn   OverlayFlipSurface;
} M24va;

static const WCHAR* const kNames[] = {L"M24VA_Initialise",     L"M24VA_FrameDimensions", L"M24VA_FrameAllocate",
                                      L"M24VA_FCFrameAllocate", L"M24VA_FrameBeginAccess", L"M24VA_FrameEndAccess",
                                      L"M24VA_FrameConvert",    L"VDISP_Initialise",       L"VDISP_OverlaySetAttributes",
                                      L"VDISP_OverlayFlipSurface"};

static void Print(const WCHAR* format, int a, int b) {
    WCHAR line[128];
    wsprintfW(line, format, a, b);
    OutputDebugStringW(line);
}

static int Load(M24va* va) {
    HMODULE  module = LoadLibraryW(L"pvrvadd.dll");
    FARPROC* slot   = (FARPROC*)va;
    int      i;
    if (module == NULL) return 0;
    for (i = 0; i < (int)(sizeof(kNames) / sizeof(kNames[0])); ++i) {
        slot[i] = GetProcAddressW(module, kNames[i]);
        if (slot[i] == NULL) return 0;
    }
    return 1;
}

static void FillSource(unsigned char* data, unsigned stride) {
    unsigned char* chroma = data + stride * FRAME_HEIGHT;
    int            x, y;
    for (y = 0; y < FRAME_HEIGHT; ++y)
        for (x = 0; x < FRAME_WIDTH; ++x) data[y * stride + x] = (unsigned char)(16 + x * 7 + y * 13);
    for (y = 0; y < FRAME_HEIGHT / 2; ++y)
        for (x = 0; x < FRAME_WIDTH / 2; ++x) {
            chroma[y * stride + x]              = (unsigned char)(64 + x * 5 + y * 11);
            chroma[y * stride + stride / 2 + x] = (unsigned char)(200 - x * 3 - y * 7);
        }
}

static void Dump(const WCHAR* tag, const unsigned char* data, unsigned stride, int row_bytes) {
    static const WCHAR kDigits[] = L"0123456789abcdef";
    WCHAR              line[128];
    int                y, offset, i, n;
    for (y = 0; y < FRAME_HEIGHT; ++y)
        for (offset = 0; offset < row_bytes; offset += BYTES_PER_LINE) {
            n = wsprintfW(line, L"M24P %s %d %d ", tag, y, offset);
            for (i = 0; i < BYTES_PER_LINE && offset + i < row_bytes; ++i) {
                line[n++] = kDigits[data[y * stride + offset + i] >> 4];
                line[n++] = kDigits[data[y * stride + offset + i] & 15];
            }
            line[n++] = L'\n';
            line[n]   = 0;
            OutputDebugStringW(line);
        }
}

static void* Convert(M24va* va, void* source, int type, const WCHAR* tag, int row_bytes) {
    void*          destination = NULL;
    unsigned char* data        = NULL;
    unsigned       stride      = 0;
    int            result      = va->FcFrameAllocate(&destination, type);
    Print(L"M24P allocate type %d result %d\n", type, result);
    if (result != 0) return NULL;
    result = va->FrameConvert(destination, source);
    Print(L"M24P convert type %d result %d\n", type, result);
    if (result != 0) return NULL;
    result = va->FrameBeginAccess(destination, &data, &stride, 1);
    Print(L"M24P access result %d stride %d\n", result, (int)stride);
    if (result != 0) return NULL;
    Dump(tag, data, stride, row_bytes);
    va->FrameEndAccess(destination);
    return destination;
}

static void SetOverlay(M24va* va, void* frame, int enable, const WCHAR* format) {
    WORD attributes[ATTRIBUTE_WORDS];
    int  i;
    for (i = 0; i < ATTRIBUTE_WORDS; ++i) attributes[i] = 0;
    attributes[0]           = ATTRIBUTE_DESTINATION | ATTRIBUTE_SOURCE | ATTRIBUTE_ENABLE;
    attributes[1]           = OVERLAY_TOP;
    attributes[2]           = OVERLAY_LEFT;
    attributes[3]           = OVERLAY_TOP + FRAME_HEIGHT;
    attributes[4]           = OVERLAY_LEFT + FRAME_WIDTH;
    attributes[7]           = FRAME_WIDTH;
    attributes[8]           = FRAME_HEIGHT;
    attributes[ENABLE_WORD] = (WORD)enable;
    Print(format, enable, va->OverlaySetAttributes(attributes, frame));
}

static void ShowOverlay(M24va* va, void* frame, const WCHAR* format) {
    SetOverlay(va, frame, 1, format);
    Sleep(OVERLAY_SETTLE_MS);
    Print(format, 2, va->OverlayFlipSurface(frame, 0, 0));
    Sleep(OVERLAY_HOLD_MS);
    SetOverlay(va, frame, 0, format);
    Sleep(OVERLAY_HOLD_MS);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show) {
    M24va          va;
    void*          source    = NULL;
    void*          converted = NULL;
    unsigned char* data      = NULL;
    unsigned       stride    = 0;
    int            result;
    if (!Load(&va)) {
        OutputDebugStringW(L"M24P pvrvadd.dll missing\n");
        return 1;
    }
    result = va.Initialise();
    Print(L"M24P initialise result %d %d\n", result, 0);
    if (result != 0) return 1;
    va.FrameDimensions(FRAME_HEIGHT, FRAME_WIDTH);
    result = va.FrameAllocate(&source, 1);
    Print(L"M24P source result %d %d\n", result, 0);
    if (result != 0) return 1;
    result = va.FrameBeginAccess(source, &data, &stride, 1);
    Print(L"M24P source access result %d stride %d\n", result, (int)stride);
    if (result != 0) return 1;
    FillSource(data, stride);
    va.FrameEndAccess(source);
    converted = Convert(&va, source, CONVERT_TO_YUV422, L"Y422", FRAME_WIDTH * 2);
    Convert(&va, source, CONVERT_TO_RGB888, L"R888", FRAME_WIDTH * 3);
    if (converted != NULL) {
        Print(L"M24P display initialise result %d %d\n", va.DisplayInitialise(), 0);
        ShowOverlay(&va, source, L"M24P overlay source step %d result %d\n");
        ShowOverlay(&va, converted, L"M24P overlay converted step %d result %d\n");
    }
    OutputDebugStringW(L"M24P done\n");
    return 0;
}
