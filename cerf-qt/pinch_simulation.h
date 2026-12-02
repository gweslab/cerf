#pragma once

#include "canvas_input.h"

#include <cerfcore/core/service.h>

#include <QPointF>

#include <cstdint>

namespace cerffrontend {

class PinchSimulation : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    struct Picture {
        bool    shown    = false;
        bool    touching = false;
        QPointF base;
        QPointF first;
        QPointF second;
    };

    bool    OnMouse(const CanvasMouse& m);
    void    End();
    Picture Current() const;

private:
    enum class Stage { kOff, kPlacing, kAiming, kTouching };
    static constexpr uint8_t kSecondContact = 1u;

    bool Start(const CanvasMouse& m);
    void Aim(const CanvasMouse& m);
    void Touch(CanvasMouse::Kind kind);

    Stage   stage_ = Stage::kOff;
    QPointF base_;
    QPointF first_;
    QPointF second_;
};

}
