#include "desktop_window_host.h"
#include "qt_focus_policy.h"
#include "qt_window_fit.h"

#include "../guest_surface.h"
#include "../qt_emulator_window.h"
#include "../touch_layout_window_host.h"
#include "../touch_screen_mode.h"

#include <cerfcore/core/cerf_emulator.h>

#include <QMarginsF>
#include <QQuickWindow>

#include <cstdint>
#include <optional>

namespace {

constexpr uint32_t kOpenSizeFactor = 2;

class DesktopTouchWindowHost : public TouchLayoutWindowHost<DesktopWindowHost> {
public:
    using TouchLayoutWindowHost<DesktopWindowHost>::TouchLayoutWindowHost;

    bool ShouldRegister() override { return emu_.Get<cerffrontend::TouchScreenMode>().Device(); }

    void ShowWindow() override {
        QQuickWindow& window = PrepareFrame();
        emu_.Get<QtFocusPolicy>().Show(window);
        ApplyStartupScale();
        GuestSurface&                  surface = *emu_.Get<QtEmulatorWindow>().Surface();
        const std::optional<WindowFit> fit     = chrome_.PlanFit(
            window, static_cast<uint32_t>(surface.Layout().ContentWidth()) * kOpenSizeFactor,
            static_cast<uint32_t>(surface.Layout().ContentHeight()) * kOpenSizeFactor);
        if (fit) chrome_.ApplyFit(window, *fit);
    }

    void AttachWindow() override {
        auto& win = emu_.Get<QtEmulatorWindow>();
        AttachFrame();
        win.AdoptHostResolutionFor(win.Window()->size(), QMarginsF());
        emu_.Get<QtFocusPolicy>().Focus(*win.Surface());
    }
};

}

REGISTER_SERVICE_AS(DesktopTouchWindowHost, EmulatorWindowHost);
