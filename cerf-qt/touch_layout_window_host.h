#pragma once

#include "guest_surface.h"
#include "qt_emulator_window.h"
#include "widget_menu_model.h"

#include <cerfcore/core/cerf_emulator.h>

#include <cstdint>
#include <string>
#include <vector>

template <class Host>
class TouchLayoutWindowHost : public Host {
public:
    using Host::Host;

    void MatchGuestSize() override { Refit(); }
    void RefitIfFollowingGuest() override { Refit(); }
    void OnChromeChanged() override { Refit(); }
    void FitToResolution(uint32_t, uint32_t) override { Refit(); }
    void RefitForPresentation() override { Refit(); }
    int  ChromeHeightLimit() override { return 0; }

    std::vector<std::string>            MenuTitles() override { return {}; }
    std::vector<cerffrontend::MenuItem> Menu(int) override { return {}; }

private:
    void Refit() { this->emu_.template Get<QtEmulatorWindow>().Surface()->Refit(); }
};
