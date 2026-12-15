#pragma once

#include <windows.h>
#include <winddi.h>

extern const BYTE kCerfMixToRop3[17];

BOOL APIENTRY AnyBlt(SURFOBJ*, SURFOBJ*, SURFOBJ*, CLIPOBJ*, XLATEOBJ*,
                     RECTL*, RECTL*, POINTL*, BRUSHOBJ*, POINTL*,
                     ROP4, unsigned long, int, BLENDFUNCTION);

extern "C" {
DHPDEV  APIENTRY DrvEnablePDEV(DEVMODEW*, LPWSTR, ULONG, HSURF*, ULONG, ULONG*, ULONG,
                               DEVINFO*, HDEV, LPWSTR, HANDLE);
VOID    APIENTRY DrvDisablePDEV(DHPDEV);
HSURF   APIENTRY DrvEnableSurface(DHPDEV);
VOID    APIENTRY DrvDisableSurface(DHPDEV);
VOID    APIENTRY DrvDisableDriver(void);
HBITMAP APIENTRY DrvCreateDeviceBitmap(DHPDEV, SIZEL, ULONG);
VOID    APIENTRY DrvDeleteDeviceBitmap(DHSURF);
BOOL    APIENTRY DrvSetPalette(DHPDEV, PALOBJ*, FLONG, ULONG, ULONG);
ULONG   APIENTRY DrvGetModes(HANDLE, ULONG, DEVMODEW*);
ULONG   APIENTRY DrvRealizeColor(USHORT, ULONG, ULONG*, ULONG);
ULONG            CerfSwapRedBlue(ULONG value);
ULONG*           CerfPaletteMasks(USHORT pal_type);
ULONG*           CerfRgbMasks(ULONG bpp);
BOOL             CerfRgbMasksEqual(ULONG bpp, ULONG red, ULONG green, ULONG blue);
void             CerfRealizeColorTable(USHORT dst_type, ULONG dst_entries, ULONG* dst_palette, const ULONG* colors,
                                       ULONG count, ULONG* realized);
ULONG   APIENTRY DrvUnrealizeColor(USHORT, ULONG, ULONG*, ULONG);
BOOL    APIENTRY DrvContrastControl(DHPDEV, ULONG, ULONG*);
VOID    APIENTRY DrvPowerHandler(DHPDEV, BOOL);
ULONG   APIENTRY DrvEscape(DHPDEV, SURFOBJ*, ULONG, ULONG, PVOID, ULONG, PVOID);
ULONG   APIENTRY DrvSetPointerShape(SURFOBJ*, SURFOBJ*, SURFOBJ*, XLATEOBJ*,
                                    LONG, LONG, LONG, LONG, RECTL*, FLONG);
VOID    APIENTRY DrvMovePointer(SURFOBJ*, LONG, LONG, RECTL*);

BOOL APIENTRY DrvBitBlt(SURFOBJ*, SURFOBJ*, SURFOBJ*, CLIPOBJ*, XLATEOBJ*, RECTL*,
                        POINTL*, POINTL*, BRUSHOBJ*, POINTL*, ROP4);
BOOL APIENTRY DrvCopyBits(SURFOBJ*, SURFOBJ*, CLIPOBJ*, XLATEOBJ*, RECTL*, POINTL*);
BOOL APIENTRY DrvAnyBlt(SURFOBJ*, SURFOBJ*, SURFOBJ*, CLIPOBJ*, XLATEOBJ*, POINTL*,
                        RECTL*, RECTL*, POINTL*, BRUSHOBJ*, POINTL*, ROP4, ULONG, ULONG);
BOOL APIENTRY DrvTransparentBlt(SURFOBJ*, SURFOBJ*, CLIPOBJ*, XLATEOBJ*, RECTL*, RECTL*, ULONG);
BOOL APIENTRY DrvPaint(SURFOBJ*, CLIPOBJ*, BRUSHOBJ*, POINTL*, MIX);
BOOL APIENTRY DrvRealizeBrush(BRUSHOBJ*, SURFOBJ*, SURFOBJ*, SURFOBJ*, XLATEOBJ*, ULONG);
BOOL APIENTRY DrvStrokePath(SURFOBJ*, PATHOBJ*, CLIPOBJ*, XFORMOBJ*, BRUSHOBJ*,
                            POINTL*, LINEATTRS*, MIX);
BOOL APIENTRY DrvFillPath(SURFOBJ*, PATHOBJ*, CLIPOBJ*, BRUSHOBJ*, POINTL*, MIX, FLONG);
}
