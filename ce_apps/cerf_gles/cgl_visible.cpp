#include "cgl_visible.h"

#include "cgl_context.h"

#include <string.h>

void CglFreeRects(CglRectList* list) {
    CglFree(list->rects);
    list->rects    = NULL;
    list->count    = 0u;
    list->capacity = 0u;
}

static BOOL Push(CglRectList* list, LONG left, LONG top, LONG right, LONG bottom) {
    if (left >= right || top >= bottom) return TRUE;
    if (list->count == list->capacity) {
        const UINT capacity = list->capacity ? list->capacity * 2u : 16u;
        RECT*      grown    = (RECT*)CglAlloc(capacity * sizeof(RECT));
        if (!grown) return FALSE;
        if (list->rects) memcpy(grown, list->rects, list->count * sizeof(RECT));
        CglFree(list->rects);
        list->rects    = grown;
        list->capacity = capacity;
    }
    list->rects[list->count].left   = left;
    list->rects[list->count].top    = top;
    list->rects[list->count].right  = right;
    list->rects[list->count].bottom = bottom;
    ++list->count;
    return TRUE;
}

static BOOL Subtract(CglRectList* list, const RECT* cut) {
    CglRectList next = {NULL, 0u, 0u};
    UINT        i;
    for (i = 0; i < list->count; ++i) {
        const RECT a = list->rects[i];
        LONG       top, bottom;
        BOOL       ok = TRUE;
        if (cut->left >= a.right || cut->right <= a.left || cut->top >= a.bottom || cut->bottom <= a.top) {
            ok = Push(&next, a.left, a.top, a.right, a.bottom);
        } else {
            top    = a.top > cut->top ? a.top : cut->top;
            bottom = a.bottom < cut->bottom ? a.bottom : cut->bottom;
            ok = Push(&next, a.left, a.top, a.right, top) && Push(&next, a.left, bottom, a.right, a.bottom) &&
                 Push(&next, a.left, top, cut->left < a.right ? cut->left : a.right, bottom) &&
                 Push(&next, cut->right > a.left ? cut->right : a.left, top, a.right, bottom);
        }
        if (!ok) {
            CglFreeRects(&next);
            return FALSE;
        }
    }
    CglFreeRects(list);
    *list = next;
    return TRUE;
}

static void Clip(CglRectList* list, const RECT* bounds) {
    UINT i, kept = 0u;
    for (i = 0; i < list->count; ++i) {
        RECT r = list->rects[i];
        if (r.left < bounds->left) r.left = bounds->left;
        if (r.top < bounds->top) r.top = bounds->top;
        if (r.right > bounds->right) r.right = bounds->right;
        if (r.bottom > bounds->bottom) r.bottom = bounds->bottom;
        if (r.left >= r.right || r.top >= r.bottom) continue;
        list->rects[kept++] = r;
    }
    list->count = kept;
}

static BOOL SubtractWindow(CglRectList* list, HWND window) {
    RECT  frame;
    HRGN  region = CreateRectRgn(0, 0, 0, 0);
    int   kind   = region ? GetWindowRgn(window, region) : ERROR;
    BOOL  ok     = TRUE;
    GetWindowRect(window, &frame);
    if (kind == SIMPLEREGION || kind == COMPLEXREGION) {
        const DWORD bytes = GetRegionData(region, 0, NULL);
        RGNDATA*    data  = bytes ? (RGNDATA*)CglAlloc(bytes) : NULL;
        if (data && GetRegionData(region, bytes, data) == bytes) {
            const RECT* rects = (const RECT*)data->Buffer;
            DWORD       i;
            for (i = 0; ok && i < data->rdh.nCount; ++i) {
                RECT r = rects[i];
                OffsetRect(&r, frame.left, frame.top);
                ok = Subtract(list, &r);
            }
        } else {
            ok = FALSE;
        }
        CglFree(data);
    } else {
        ok = Subtract(list, &frame);
    }
    if (region) DeleteObject(region);
    return ok;
}

static void ClientScreenRect(HWND window, RECT* out) {
    POINT origin = {0, 0};
    GetClientRect(window, out);
    ClientToScreen(window, &origin);
    OffsetRect(out, origin.x, origin.y);
}

BOOL CglVisibleRects(HWND window, CglRectList* out) {
    RECT bounds;
    HWND cur, w;
    out->rects    = NULL;
    out->count    = 0u;
    out->capacity = 0u;
    ClientScreenRect(window, &bounds);
    if (!Push(out, bounds.left, bounds.top, bounds.right, bounds.bottom)) return FALSE;
    bounds.left   = 0;
    bounds.top    = 0;
    bounds.right  = GetSystemMetrics(SM_CXSCREEN);
    bounds.bottom = GetSystemMetrics(SM_CYSCREEN);
    Clip(out, &bounds);
    for (w = GetWindow(window, GW_CHILD); w; w = GetWindow(w, GW_HWNDNEXT))
        if (IsWindowVisible(w) && !SubtractWindow(out, w)) return FALSE;
    for (cur = window; cur && out->count != 0u;) {
        for (w = GetWindow(cur, GW_HWNDPREV); w; w = GetWindow(w, GW_HWNDPREV))
            if (IsWindowVisible(w) && !SubtractWindow(out, w)) return FALSE;
        if (!(GetWindowLong(cur, GWL_STYLE) & WS_CHILD)) break;
        cur = GetParent(cur);
        if (!cur) break;
        ClientScreenRect(cur, &bounds);
        Clip(out, &bounds);
    }
    return TRUE;
}
