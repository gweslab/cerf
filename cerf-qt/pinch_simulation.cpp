#include "pinch_simulation.h"

#include "input_capture.h"

#include <cerfcore/core/cerf_emulator.h>

#include <QtGlobal>

namespace cerffrontend {

REGISTER_SERVICE(PinchSimulation);

namespace {

using Kind = CanvasMouse::Kind;

}

bool PinchSimulation::Start(const CanvasMouse& m) {
    auto& capture = emu_.Get<InputCapture>();
    if (!capture.HostKeyHeld() || m.kind != Kind::kDown || m.button != MouseButton::kLeft) return false;
    if (!emu_.Get<CanvasInput>().TakesContacts()) return false;
    capture.MarkHostKeyUsed();
    base_   = QPointF(m.x, m.y);
    first_  = base_;
    second_ = base_;
    stage_  = Stage::kPlacing;
    return true;
}

void PinchSimulation::Aim(const CanvasMouse& m) {
    first_  = QPointF(m.x, m.y);
    second_ = base_ * 2.0 - first_;
}

void PinchSimulation::Touch(Kind kind) {
    auto& canvas = emu_.Get<CanvasInput>();
    canvas.SendPen(kind, qRound(first_.x()), qRound(first_.y()));
    canvas.OnContact(kSecondContact, kind, qRound(second_.x()), qRound(second_.y()));
}

bool PinchSimulation::OnMouse(const CanvasMouse& m) {
    if (stage_ == Stage::kOff) return Start(m);
    if (m.kind == Kind::kCaptureLost) {
        if (stage_ == Stage::kTouching) End();
        return false;
    }
    if (m.kind == Kind::kMove) {
        Aim(m);
        if (stage_ == Stage::kTouching) Touch(Kind::kMove);
        return true;
    }
    if (m.button != MouseButton::kLeft) return true;
    if (stage_ == Stage::kPlacing && m.kind == Kind::kUp) {
        Aim(m);
        stage_ = Stage::kAiming;
    } else if (stage_ == Stage::kAiming && m.kind == Kind::kDown) {
        Aim(m);
        Touch(Kind::kDown);
        stage_ = Stage::kTouching;
    } else if (stage_ == Stage::kTouching && m.kind == Kind::kUp) {
        Aim(m);
        Touch(Kind::kUp);
        stage_ = Stage::kAiming;
    }
    return true;
}

void PinchSimulation::End() {
    const bool touching = stage_ == Stage::kTouching;
    stage_              = Stage::kOff;
    if (touching) emu_.Get<CanvasInput>().ReleasePenIfDown();
}

PinchSimulation::Picture PinchSimulation::Current() const {
    return Picture{stage_ != Stage::kOff, stage_ == Stage::kTouching, base_, first_, second_};
}

}
