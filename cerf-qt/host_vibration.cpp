#include "host_vibration.h"

#include "host_vibration_motor.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/fatal.h>
#include <cerfcore/core/log.h>
#include <cerfcore/host/emulation_pause.h>

namespace cerffrontend {

REGISTER_SERVICE(HostVibration);

void HostVibration::OnReady() {
    emu_.Get<cerfcore::EmulationPause>().RegisterChangeListener([this] {
        std::lock_guard<std::mutex> lk(mtx_);
        ApplyLocked();
    });
    emu_.Get<cerfcore::Fatal>().RegisterHaltListener([this](int) { Stop(); });
}

void HostVibration::OnShutdown() { Stop(); }

void HostVibration::SetGuestVibrating(bool vibrating) {
    std::lock_guard<std::mutex> lk(mtx_);
    guest_ = vibrating;
    ApplyLocked();
}

void HostVibration::Stop() {
    std::lock_guard<std::mutex> lk(mtx_);
    stopped_ = true;
    ApplyLocked();
}

void HostVibration::ApplyLocked() {
    const bool run = guest_ && !stopped_ && !emu_.Get<cerfcore::EmulationPause>().IsPaused();
    if (run == motor_) return;
    motor_ = run;
    LOG(Machine, "[VIBRATE] host motor %s\n", run ? "on" : "off");
    const uintptr_t owner = reinterpret_cast<uintptr_t>(this);
    if (run)
        StartHostVibrationMotor(owner);
    else
        StopHostVibrationMotor(owner);
}

}
