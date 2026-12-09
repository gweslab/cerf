#pragma once

#include "hud_layout.h"
#include "hud_screen_layout.h"
#include "view_presentation.h"
#include "viewport_layout.h"

#include <cerfcore/core/hud_database.h>
#include <cerfcore/core/service.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace cerffrontend {

class HudSelection : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override;

    const cerfcore::DbHud* Active() const { return shown_ ? &*shown_ : nullptr; }
    bool                   Shown() const { return shown_.has_value(); }
    bool                   CanShow() const;
    void                   SetShown(bool shown);
    void                   Toggle();
    ContentFrame           Frame() const;
    HudInsets              InsideInsets(double area_w, double area_h, int quarter, double fb_w, double fb_h,
                                        const HudScreenMetrics& metrics) const;
    double                 PanelReach(const ViewportLayout::Layout& frame) const;

private:
    const cerfcore::DbHud* Resolve(const std::string& setting) const;
    void                   Apply();
    void                   FollowPlugs();
    void                   Present(std::vector<size_t> present);
    void                   Rebuild(std::vector<size_t> present);
    std::vector<size_t>    PresentPanels(const cerfcore::DbHud& hud) const;
    cerfcore::DbHud        Visible(const cerfcore::DbHud& hud, const std::vector<size_t>& present) const;

    const cerfcore::DbHud*         preset_ = nullptr;
    std::optional<cerfcore::DbHud> shown_;
    std::vector<size_t>            present_;
    uint64_t                       revision_ = 0;
    std::string                    restore_setting_;
};

}
