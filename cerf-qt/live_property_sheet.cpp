#include "live_property_sheet.h"

#include "cerfman/property_sheets.h"
#include "frontend_window.h"
#include "password_gated_actions.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/device_config.h>
#include <cerfcore/core/device_config_refresh.h>
#include <cerfcore/host/machine_object_tree.h>
#include <cerfcore/peripherals/cerf_virt/cerf_virt_config_apply.h>

#include <QString>

#include <string>
#include <utility>

namespace cerffrontend {

REGISTER_SERVICE(LivePropertySheet);

void LivePropertySheet::OnReady() {
    emu_.Get<cerfcore::MachineObjectTree>().Subscribe([this](const cerfcore::MachineEvent& event) {
        if (event.kind != cerfcore::MachineEventKind::kChanged) return;
        const cerfcore::MachineObjectKind kind = event.object->ObjectKind();
        if (kind != cerfcore::MachineObjectKind::kGuestAdditions && kind != cerfcore::MachineObjectKind::kSharedFolder)
            return;
        emu_.Get<FrontendWindow>().RunOnUiThread([this] { emu_.Get<PropertySheets>().RefreshLive(); });
    });
}

void LivePropertySheet::Open(const char* page, bool force_reboot, Done done) {
    emu_.Get<PasswordGatedActions>().OpenCerfman(
        [this, page = std::string(page), force_reboot, done] { Show(page.c_str(), force_reboot, done); },
        [done] {
            if (done) done(false);
        });
}

void LivePropertySheet::Show(const char* page, bool force_reboot, Done done) {
    if (emu_.Get<PropertySheets>().ShowLive(QString::fromLatin1(page), force_reboot)) {
        if (done) waiters_->push_back(std::move(done));
        return;
    }
    waiters_ = std::make_shared<Waiters>();
    if (done) waiters_->push_back(std::move(done));
    emu_.Get<ManagerWindows>().EditLiveProperties(
        page, force_reboot, gate_.Bind([this, waiters = waiters_](bool accepted, GuestReset reset) {
            emu_.Get<FrontendWindow>().RunOnUiThread(
                [this, waiters, accepted, reset] { Finish(accepted, reset, *waiters); });
        }));
}

void LivePropertySheet::Finish(bool accepted, GuestReset reset, const Waiters& waiters) {
    if (accepted) ApplyFiles(reset);
    for (const Done& done : waiters) done(accepted);
}

void LivePropertySheet::ApplyFiles(GuestReset reset) {
    const auto& cfg      = emu_.Get<cerfcore::DeviceConfig>();
    const auto  previous = cfg.Live();
    emu_.Get<cerfcore::DeviceConfigRefresh>().Refresh();
    if (cfg.guest_additions)
        emu_.Get<cerfcore::CerfVirtConfigApply>().Apply(reset, previous->board_configurable_screen_width,
                                                        previous->board_configurable_screen_height);
}

}
