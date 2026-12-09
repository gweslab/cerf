#pragma once

#include "hud_controls.h"
#include "viewport_layout.h"

#include <cerfcore/core/service.h>

#include <QByteArray>
#include <QList>
#include <QPointF>
#include <QVariantList>
#include <QVariantMap>

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cerfcore {
struct KeyBinding;
}

namespace cerffrontend {

class HudNodes : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    static QList<QByteArray> Roles();
    QList<QVariantMap>       Build(const ViewportLayout::Layout& frame, QPointF scale);

private:
    struct KeyFaces {
        const std::vector<cerfcore::KeyBinding>* bindings = nullptr;
        uint8_t                                  layer    = 0;
    };

    KeyFaces                 StockFaces();
    KeyFaces                 KeyboardFaces(const std::vector<std::string>& path);
    static KeyFaces          FacesOf(const std::vector<cerfcore::KeyBinding>& bindings,
                                     const std::function<bool(uint8_t)>& held);
    static cerfcore::HudFace Face(const cerfcore::HudButton& button, const KeyFaces& faces);
    static const char*       GuestLabel(const KeyFaces& faces, uint8_t vk, uint8_t layer);
    static bool              Renamed(const std::vector<uint8_t>& keys, const KeyFaces& faces);
    void                     SetFace(QVariantMap& row, const cerfcore::HudFace& face);
    QVariantList             Lamps(const std::vector<std::string>& path);
    QVariantMap              Button(const HudShown& shown, const cerfcore::HudFace& face, bool renamed, QPointF scale,
                                    double key_unit);
    QVariantMap              Sticker(const char* kind, const HudShown& shown, QPointF scale);
    QVariantMap              Dpad(const HudShown& shown, QPointF scale, double key_unit);
    int                      KeyState(const std::vector<uint8_t>& keys) const;
    static std::string       KeyHint(const std::vector<uint8_t>& keys);
};

}
