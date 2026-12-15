#include <windows.h>

#define CURSOR_WAIT 32514
#define CURSOR_ARROW 32512
#define HOLD_MS 3000

typedef HCURSOR (*LoadCursorFn)(HINSTANCE instance, LPCWSTR name);
typedef HCURSOR (*SetCursorFn)(HCURSOR cursor);
typedef int (*ShowCursorFn)(BOOL show);
typedef BOOL (*SetCursorPosFn)(int x, int y);

static void Print(const WCHAR* format, int a, int b) {
    WCHAR line[96];
    wsprintfW(line, format, a, b);
    OutputDebugStringW(line);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR command, int show) {
    HMODULE        coredll      = LoadLibraryW(L"coredll.dll");
    LoadCursorFn   load_cursor  = (LoadCursorFn)GetProcAddressW(coredll, L"LoadCursorW");
    SetCursorFn    set_cursor   = (SetCursorFn)GetProcAddressW(coredll, L"SetCursor");
    ShowCursorFn   show_cursor  = (ShowCursorFn)GetProcAddressW(coredll, L"ShowCursor");
    SetCursorPosFn set_position = (SetCursorPosFn)GetProcAddressW(coredll, L"SetCursorPos");
    HCURSOR        wait;
    HCURSOR        arrow;
    Print(L"CURP exports load %d set %d\n", load_cursor != NULL, set_cursor != NULL);
    Print(L"CURP exports show %d position %d\n", show_cursor != NULL, set_position != NULL);
    if (load_cursor == NULL || set_cursor == NULL) return 1;
    wait = load_cursor(NULL, MAKEINTRESOURCEW(CURSOR_WAIT));
    Print(L"CURP wait cursor %d %d\n", wait != NULL, 0);
    set_cursor(wait);
    if (show_cursor != NULL) Print(L"CURP show count %d %d\n", show_cursor(TRUE), 0);
    Sleep(HOLD_MS);
    arrow = load_cursor(NULL, MAKEINTRESOURCEW(CURSOR_ARROW));
    Print(L"CURP arrow cursor %d %d\n", arrow != NULL, 0);
    set_cursor(arrow);
    if (set_position != NULL) Print(L"CURP position %d %d\n", set_position(100, 200), 0);
    Sleep(HOLD_MS);
    set_cursor(NULL);
    OutputDebugStringW(L"CURP done\n");
    return 0;
}
