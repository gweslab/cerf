#include "desktop_guest_follow.h"

#include "../emulator_controller.h"
#include "../emulator_window_host.h"
#include "../guest_resize_policy.h"
#include "../guest_surface.h"
#include "../qt_device_pixels.h"
#include "../qt_emulator_window.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/machine_object_tree.h>

#include <QQuickWindow>

#include <algorithm>

REGISTER_SERVICE(DesktopGuestFollow);

namespace {

constexpr int kResizeDebounceMs = 200;

}

void DesktopGuestFollow::OnReady() {
    resize_debounce_.setSingleShot(true);
    resize_debounce_.setInterval(kResizeDebounceMs);
    resize_debounce_.callOnTimeout(gate_.Bind([this] { FireLiveResize(); }));
    emu_.Get<cerfcore::MachineObjectTree>().Subscribe([this](const cerfcore::MachineEvent& event) {
        if (event.kind != cerfcore::MachineEventKind::kChanged ||
            event.object->ObjectKind() != cerfcore::MachineObjectKind::kGuestAdditions)
            return;
        emu_.Get<QtEmulatorWindow>().RunOnUiThread([this] { OnLiveResizeChanged(); });
    });
    if (auto* policy = emu_.TryGet<cerffrontend::GuestResizePolicy>())
        policy->OnEnabledChanged([this] { OnLiveResizeChanged(); });
}

void DesktopGuestFollow::OnLiveResizeChanged() {
    const bool was_on = live_resize_on_;
    live_resize_on_   = LiveResizeOn();
    if (live_resize_on_ != was_on) emu_.Get<QtEmulatorWindow>().Controller()->RefreshChromeLimit();
    if (!live_resize_on_ || was_on) return;
    if (follow_guest_) emu_.Get<EmulatorWindowHost>().RefitForPresentation();
    else ArmLiveResize();
}

bool DesktopGuestFollow::LiveResizeOn() const {
    const auto* policy = emu_.TryGet<cerffrontend::GuestResizePolicy>();
    return policy != nullptr && policy->Enabled();
}

void DesktopGuestFollow::Attach() {
    attached_ = true;
    if (!follow_guest_) ArmLiveResize();
}

void DesktopGuestFollow::ArmLiveResize() {
    if (!attached_ || !LiveResizeOn()) return;
    if (emu_.Get<QtEmulatorWindow>().Window()->windowStates().testFlag(Qt::WindowMinimized)) return;
    resize_debounce_.start();
}

void DesktopGuestFollow::FireLiveResize() {
    const GuestSurface& surface = *emu_.Get<QtEmulatorWindow>().Surface();
    const QPointF       scale   = surface.PixelScale();
    if (auto* policy = emu_.TryGet<cerffrontend::GuestResizePolicy>())
        policy->OnUserResizeEnd(static_cast<uint32_t>(DeviceExtent(surface.width(), scale.x())),
                                static_cast<uint32_t>(DeviceExtent(surface.height(), scale.y())));
}

void DesktopGuestFollow::SetFollowGuest(bool follow) {
    if (follow_guest_ == follow) return;
    follow_guest_ = follow;
    emu_.Get<QtEmulatorWindow>().Controller()->RefreshChromeLimit();
}

void DesktopGuestFollow::OnStateChange(Qt::WindowStates before, Qt::WindowStates now) {
    if (now.testFlag(Qt::WindowMaximized)) SetFollowGuest(false);
    const auto requested = std::find(pending_states_.begin(), pending_states_.end(), now);
    if (requested != pending_states_.end()) {
        pending_states_.erase(pending_states_.begin(), requested + 1);
        return;
    }
    if (requests_ > 0) return;
    pending_states_.clear();
    if ((before ^ now).testAnyFlags(Qt::WindowMaximized | Qt::WindowFullScreen)) OnUserResized();
}

void DesktopGuestFollow::ExpectResize(const QSize& before, const QSize& after) {
    if (after != before) pending_.push_back(after);
}

void DesktopGuestFollow::SettleResize(const QSize& before, const QSize& requested, const QSize& applied) {
    if (applied == requested) return;
    const auto unanswered = std::find(pending_.begin(), pending_.end(), requested);
    if (unanswered != pending_.end()) pending_.erase(unanswered);
    if (applied != before && applied != delivered_in_request_) pending_.push_back(applied);
}

void DesktopGuestFollow::ExpectStates(Qt::WindowStates states) { pending_states_.push_back(states); }

void DesktopGuestFollow::OnResized(const QSize& size) {
    if (requests_ > 0) delivered_in_request_ = size;
    const auto requested = std::find(pending_.begin(), pending_.end(), size);
    if (requested != pending_.end()) {
        pending_.erase(pending_.begin(), requested + 1);
        return;
    }
    if (!placed_ || requests_ > 0) return;
    pending_.clear();
    const Qt::WindowStates states = emu_.Get<QtEmulatorWindow>().Window()->windowStates();
    if (!states.testAnyFlags(Qt::WindowMaximized | Qt::WindowFullScreen)) OnUserResized();
}

void DesktopGuestFollow::OnUserResized() {
    SetFollowGuest(false);
    ArmLiveResize();
}
