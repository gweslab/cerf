#include "hud_selection.h"

#include "frontend_window.h"
#include "hud_controls.h"
#include "hud_screen_layout.h"

#include <cerfcore/boards/board_context.h>
#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/device_config.h>
#include <cerfcore/core/device_config_keys.h>
#include <cerfcore/core/device_config_refresh.h>
#include <cerfcore/core/log.h>
#include <cerfcore/core/user_config_writer.h>
#include <cerfcore/host/machine_indicators.h>
#include <cerfcore/host/machine_keyboard.h>
#include <cerfcore/host/machine_object_tree.h>

#include <utility>

namespace cerffrontend {

REGISTER_SERVICE(HudSelection);

namespace {

using cerfcore::config_key::kHudNone;

}

void HudSelection::OnReady() {
    emu_.Get<cerfcore::DeviceConfigRefresh>().RegisterListener([this] { Apply(); });
    emu_.Get<cerfcore::MachineObjectTree>().Subscribe([this](const cerfcore::MachineEvent& event) {
        const bool control = event.kind == cerfcore::MachineEventKind::kChanged &&
                             (dynamic_cast<const cerfcore::MachineButton*>(event.object) != nullptr ||
                              dynamic_cast<const cerfcore::MachineKeyboard*>(event.object) != nullptr);
        const bool plug = event.kind == cerfcore::MachineEventKind::kAdded ||
                          event.kind == cerfcore::MachineEventKind::kRemoved;
        if (!control && !plug) return;
        emu_.Get<FrontendWindow>().RunOnUiThread([this] { FollowPlugs(); });
    });
    const std::string setting = emu_.Get<cerfcore::DeviceConfig>().Live()->hud;
    if (setting != kHudNone) restore_setting_ = setting;
    preset_ = Resolve(setting);
    Rebuild(preset_ != nullptr ? PresentPanels(*preset_) : std::vector<size_t>{});
    LOG(Lcd, "HudSelection: setting '%s' -> %s\n", setting.c_str(), preset_ ? preset_->id.c_str() : "none");
}

const cerfcore::DbHud* HudSelection::Resolve(const std::string& setting) const {
    if (setting == kHudNone) return nullptr;
    auto& huds = emu_.Get<cerfcore::HudDatabase>();
    if (const cerfcore::DbHud* named = huds.Find(setting)) return named;
    auto& board = emu_.Get<cerfcore::BoardContext>();
    return huds.AutoFor(board.GetBoardId(), board.GetBoardFamilyId());
}

bool HudSelection::CanShow() const { return Shown() || Resolve(restore_setting_) != nullptr; }

void HudSelection::SetShown(bool shown) {
    emu_.Get<cerfcore::UserConfigWriter>().WriteHud(shown ? restore_setting_ : std::string(kHudNone));
    Apply();
}

void HudSelection::Toggle() { SetShown(!Shown()); }

ContentFrame HudSelection::Frame() const { return ContentFrame{shown_, revision_}; }

HudInsets HudSelection::InsideInsets(double area_w, double area_h, int quarter, double fb_w, double fb_h,
                                     const HudScreenMetrics& metrics) const {
    if (!shown_) return {};
    return HudInsideInsets(HudInside(*shown_, area_w, area_h, quarter, fb_w, fb_h, metrics));
}

double HudSelection::PanelReach(const ViewportLayout::Layout& frame) const {
    if (shown_) return emu_.Get<HudControls>().PanelReach(*shown_, frame);
    const cerfcore::DbHud* hud = Resolve(restore_setting_);
    if (hud == nullptr) return 0.0;
    return emu_.Get<HudControls>().PanelReach(Visible(*hud, PresentPanels(*hud)), frame);
}

void HudSelection::Apply() {
    const std::string setting = emu_.Get<cerfcore::DeviceConfig>().Live()->hud;
    if (setting != kHudNone) restore_setting_ = setting;
    const cerfcore::DbHud* next = Resolve(setting);
    if (next == preset_) return;
    preset_ = next;
    LOG(Lcd, "HudSelection: setting '%s' -> %s\n", setting.c_str(), preset_ ? preset_->id.c_str() : "none");
    Present(preset_ != nullptr ? PresentPanels(*preset_) : std::vector<size_t>{});
}

void HudSelection::FollowPlugs() {
    if (preset_ == nullptr) return;
    emu_.Get<HudControls>().ReleaseHidden();
    std::vector<size_t> present = PresentPanels(*preset_);
    if (present != present_) Present(std::move(present));
}

void HudSelection::Present(std::vector<size_t> present) {
    HudControls& controls = emu_.Get<HudControls>();
    controls.CancelAll();
    controls.Clear();
    Rebuild(std::move(present));
    emu_.Get<FrontendWindow>().OnPresentationChanged();
}

void HudSelection::Rebuild(std::vector<size_t> present) {
    present_ = std::move(present);
    if (preset_ == nullptr) {
        shown_.reset();
    } else {
        shown_ = std::make_shared<const cerfcore::DbHud>(Visible(*preset_, present_));
    }
    ++revision_;
}

std::vector<size_t> HudSelection::PresentPanels(const cerfcore::DbHud& hud) const {
    auto&               tree = emu_.Get<cerfcore::MachineObjectTree>();
    std::vector<size_t> present;
    for (size_t i = 0; i < hud.panels.size(); ++i) {
        const cerfcore::HudPanel& panel = hud.panels[i];
        if (panel.device.empty()) {
            present.push_back(i);
            continue;
        }
        const cerfcore::MachineObject* device = tree.Find(panel.device);
        const auto* keyboard = dynamic_cast<const cerfcore::MachineKeyboard*>(device);
        if (device != nullptr && (keyboard == nullptr || keyboard->Available())) present.push_back(i);
    }
    return present;
}

cerfcore::DbHud HudSelection::Visible(const cerfcore::DbHud& hud, const std::vector<size_t>& present) const {
    cerfcore::DbHud visible = hud;
    visible.panels.clear();
    for (size_t i : present) visible.panels.push_back(hud.panels[i]);
    return visible;
}

}
