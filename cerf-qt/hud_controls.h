#pragma once

#include "hud_layout.h"
#include "hud_screen_layout.h"
#include "viewport_layout.h"

#include <cerfcore/core/service.h>

#include <array>
#include <chrono>
#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace cerfcore {
class MachineButton;
class MachineKeyboard;
}

namespace cerffrontend {

struct HudShown {
    const cerfcore::HudNode* node = nullptr;
    FrameRect                device;
    FrameRect                canvas;
};

struct HudPointer {
    int source = 0;
    int id     = 0;

    auto operator<=>(const HudPointer&) const = default;
};

class HudControls : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override;

    void SetCanvasArea(const FrameRect& area, const HudScreenMetrics& metrics) {
        canvas_area_ = CanvasArea{area, metrics};
    }
    void   Place(const cerfcore::DbHud& hud, const ViewportLayout::Layout& frame);
    double PanelReach(const cerfcore::DbHud& hud, const ViewportLayout::Layout& frame) const;
    void   Clear();

    const std::vector<HudShown>&     Shown() const { return shown_; }
    const std::vector<FrameRect>&    Bands() const { return bands_; }
    const FramePlacement&            Placement() const { return placement_; }
    bool                             InsideCanvas() const { return placed_area_.has_value(); }

    bool HitTest(int x, int y) const;
    bool InBand(int x, int y) const;
    bool Press(HudPointer pointer, int x, int y);
    void Move(HudPointer pointer, int x, int y);
    void Release(HudPointer pointer, bool hold_latches);
    bool ToggleLatch(int x, int y);
    void CancelAll();

    bool KeyDown(uint8_t vk) const;
    bool KeysDown(const std::vector<uint8_t>& keys) const;
    bool ButtonDown(const cerfcore::HudButton& button) const;
    bool Latched(const cerfcore::HudNode* node) const { return latched_.count(node) != 0; }
    bool Holds(HudPointer pointer) const { return pointers_.count(pointer) != 0; }
    bool Pressed(const cerfcore::HudNode* node) const;
    bool Hidden(const cerfcore::HudNode* node) const;
    void ReleaseHidden();

    std::vector<uint8_t> DpadKeys(const HudShown& shown, FramePoint device) const;

private:
    struct HudHeld {
        std::vector<uint8_t>     keys;
        std::vector<std::string> keyboard;
        cerfcore::MachineButton* button = nullptr;

        bool Holds() const;
    };

    using KeyboardKey = std::pair<std::vector<std::string>, uint8_t>;

    struct PointerPress {
        const cerfcore::HudNode*              node = nullptr;
        HudHeld                               held;
        std::chrono::steady_clock::time_point since;
        bool                                  unlatch = false;
    };

    struct HudFit {
        FramePlacement placement;
        HudFrame       frame;
        double         sx = 1.0;
        double         sy = 1.0;
    };

    struct CanvasArea {
        FrameRect        rect;
        HudScreenMetrics metrics;

        bool operator==(const CanvasArea&) const = default;
    };

    HudFit          FitFor(const cerfcore::DbHud& hud, const ViewportLayout::Layout& frame) const;
    void            Publish(const HudFrame& frame, double sx, double sy);
    const HudShown* At(int x, int y) const;
    const HudShown* Of(const cerfcore::HudNode* node) const;
    void            PressKeys(const std::vector<uint8_t>& keys);
    void            ReleaseKeys(const std::vector<uint8_t>& keys);
    void            PressKeyboard(const HudHeld& held);
    void            ReleaseKeyboard(const HudHeld& held);
    cerfcore::MachineKeyboard* KeyboardAt(const std::vector<std::string>& path) const;
    HudHeld         TargetOf(const cerfcore::HudButton& button) const;
    void            Engage(const HudHeld& held);
    void            Disengage(const HudHeld& held);

    const cerfcore::DbHud*                         hud_ = nullptr;
    ViewportLayout::Layout                         frame_;
    std::optional<CanvasArea>                      canvas_area_;
    std::optional<CanvasArea>                      placed_area_;
    FramePlacement                                 placement_{FrameRect{}, 0};
    std::vector<HudShown>                          shown_;
    std::vector<FrameRect>                         bands_;
    std::map<HudPointer, PointerPress>             pointers_;
    std::map<const cerfcore::HudNode*, HudHeld>    latched_;
    std::array<uint8_t, 256>                       count_{};
    std::map<KeyboardKey, int>                     keyboard_count_;
};

}
