#include <windows.h>
#include <ddraw.h>

typedef HRESULT (WINAPI* DirectDrawCreateFn)(GUID*, LPDIRECTDRAW*, IUnknown*);

static BOOL s_logging = TRUE;

static HRESULT Log(const WCHAR* what, HRESULT hr) {
    WCHAR line[96];
    if (!s_logging) return hr;
    wsprintfW(line, L"DDPAL %s 0x%08X\n", what, (unsigned)hr);
    OutputDebugStringW(line);
    return hr;
}

static void FillBands(LPDIRECTDRAWSURFACE surface) {
    DDSURFACEDESC desc;
    int           y;
    memset(&desc, 0, sizeof(desc));
    desc.dwSize = sizeof(desc);
    if (FAILED(Log(L"Lock", IDirectDrawSurface_Lock(surface, NULL, &desc, DDLOCK_WAIT, NULL)))) return;
    for (y = 0; y < (int)desc.dwHeight; ++y)
        memset((BYTE*)desc.lpSurface + y * desc.lPitch, 1 + y * 3 / (int)desc.dwHeight, desc.dwWidth);
    Log(L"Unlock", IDirectDrawSurface_Unlock(surface, NULL));
}

static void SetEntries(LPDIRECTDRAWPALETTE palette, const BYTE rgb[9]) {
    PALETTEENTRY entries[3];
    int          i;
    for (i = 0; i < 3; ++i) {
        entries[i].peRed   = rgb[i * 3];
        entries[i].peGreen = rgb[i * 3 + 1];
        entries[i].peBlue  = rgb[i * 3 + 2];
        entries[i].peFlags = 0;
    }
    Log(L"SetEntries", IDirectDrawPalette_SetEntries(palette, 0, 1, 3, entries));
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show) {
    static const BYTE   kPrimaries[9]   = {255, 0, 0, 0, 255, 0, 0, 0, 255};
    static const BYTE   kSecondaries[9] = {255, 255, 0, 0, 255, 255, 255, 0, 255};
    HMODULE             ddraw   = LoadLibraryW(L"ddraw.dll");
    DirectDrawCreateFn  create  = ddraw ? (DirectDrawCreateFn)GetProcAddressW(ddraw, L"DirectDrawCreate") : NULL;
    LPDIRECTDRAW        dd      = NULL;
    LPDIRECTDRAWSURFACE primary = NULL;
    LPDIRECTDRAWSURFACE indexed = NULL;
    LPDIRECTDRAWSURFACE screen  = NULL;
    LPDIRECTDRAWPALETTE palette = NULL;
    DDSURFACEDESC       desc;
    PALETTEENTRY        colors[256];
    RECT                left  = {0, 0, 64, 48};
    RECT                right = {64, 0, 128, 48};
    int                 pass;
    if (!create) {
        OutputDebugStringW(L"DDPAL no DirectDrawCreate\n");
        return 1;
    }
    if (FAILED(Log(L"DirectDrawCreate", create(NULL, &dd, NULL)))) return 2;
    Log(L"SetCooperativeLevel", IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL));

    memset(&desc, 0, sizeof(desc));
    desc.dwSize         = sizeof(desc);
    desc.dwFlags        = DDSD_CAPS;
    desc.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    if (FAILED(Log(L"CreateSurface primary", IDirectDraw_CreateSurface(dd, &desc, &primary, NULL)))) primary = NULL;

    memset(&desc, 0, sizeof(desc));
    desc.dwSize         = sizeof(desc);
    desc.dwFlags        = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    desc.dwWidth        = 64;
    desc.dwHeight       = 48;
    desc.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    if (FAILED(Log(L"CreateSurface screen format", IDirectDraw_CreateSurface(dd, &desc, &screen, NULL)))) screen = NULL;

    memset(&desc, 0, sizeof(desc));
    desc.dwSize                        = sizeof(desc);
    desc.dwFlags                       = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    desc.dwWidth                       = 64;
    desc.dwHeight                      = 48;
    desc.ddsCaps.dwCaps                = DDSCAPS_OFFSCREENPLAIN;
    desc.ddpfPixelFormat.dwSize        = sizeof(DDPIXELFORMAT);
    desc.ddpfPixelFormat.dwFlags       = DDPF_RGB | DDPF_PALETTEINDEXED8;
    desc.ddpfPixelFormat.dwRGBBitCount = 8;
    if (FAILED(Log(L"CreateSurface 8bpp", IDirectDraw_CreateSurface(dd, &desc, &indexed, NULL)))) return 4;
    FillBands(indexed);

    if (primary) {
        Log(L"Blt without palette", IDirectDrawSurface_Blt(primary, &left, indexed, NULL, DDBLT_WAIT, NULL));
        Sleep(3000);
    }

    memset(colors, 0, sizeof(colors));
    if (FAILED(Log(L"CreatePalette", IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT, colors, &palette, NULL)))) return 5;
    Log(L"SetPalette", IDirectDrawSurface_SetPalette(indexed, palette));
    if (screen) {
        SetEntries(palette, kPrimaries);
        Log(L"Blt to screen format", IDirectDrawSurface_Blt(screen, NULL, indexed, NULL, DDBLT_WAIT, NULL));
    }
    for (pass = 0; primary && pass < 120; ++pass) {
        SetEntries(palette, kPrimaries);
        Log(L"Blt left", IDirectDrawSurface_Blt(primary, &left, indexed, NULL, DDBLT_WAIT, NULL));
        SetEntries(palette, kSecondaries);
        Log(L"Blt right", IDirectDrawSurface_Blt(primary, &right, indexed, NULL, DDBLT_WAIT, NULL));
        s_logging = FALSE;
        Sleep(250);
    }
    OutputDebugStringW(L"DDPAL done\n");
    IDirectDrawPalette_Release(palette);
    IDirectDrawSurface_Release(indexed);
    if (screen) IDirectDrawSurface_Release(screen);
    if (primary) IDirectDrawSurface_Release(primary);
    IDirectDraw_Release(dd);
    return 0;
}
