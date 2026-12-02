#include "vibration_state.h"

#include "host_vibration.h"

#include <cerfcore/core/cerf_emulator.h>

#include <algorithm>

namespace cerffrontend {

REGISTER_SERVICE(VibrationState);

void VibrationState::SetVibrating(const cerfcore::MachineVibrator& vibrator, bool vibrating) {
    std::lock_guard<std::mutex> lk(mtx_);
    VibratorActivity& activity = RecordLocked(vibrator).activity;
    if (vibrating && !activity.vibrating) ++activity.starts;
    activity.vibrating = vibrating;
    emu_.Get<HostVibration>().SetGuestVibrating(
        std::any_of(records_.begin(), records_.end(), [](const Record& r) { return r.activity.vibrating; }));
}

VibratorActivity VibrationState::Activity(const cerfcore::MachineVibrator& vibrator) {
    std::lock_guard<std::mutex> lk(mtx_);
    return RecordLocked(vibrator).activity;
}

VibrationState::Record& VibrationState::RecordLocked(const cerfcore::MachineVibrator& vibrator) {
    for (Record& record : records_)
        if (record.vibrator == &vibrator) return record;
    return records_.emplace_back(Record{&vibrator, {}});
}

}
