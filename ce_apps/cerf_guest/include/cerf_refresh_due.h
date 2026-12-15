#pragma once

#include <windows.h>

inline DWORD CerfRefreshDue(DWORD* origin, DWORD rate, DWORD shown_ms, DWORD refreshes) {
    const DWORD ms_per_second = 1000u;
    DWORD       elapsed       = shown_ms - *origin;
    *origin += (elapsed / ms_per_second) * ms_per_second;
    elapsed = shown_ms - *origin;
    const DWORD frame = elapsed * rate / ms_per_second + refreshes;
    return *origin + (frame * ms_per_second + rate - 1u) / rate;
}
