#ifndef CGL_VISIBLE_H
#define CGL_VISIBLE_H

#include "cgl.h"

struct CglRectList {
    RECT* rects;
    UINT  count;
    UINT  capacity;
};

BOOL CglVisibleRects(HWND window, CglRectList* out);
void CglFreeRects(CglRectList* list);

#endif
