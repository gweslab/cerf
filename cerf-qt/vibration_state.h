#pragma once

#include <cerfcore/core/service.h>

#include <cstdint>
#include <mutex>
#include <vector>

namespace cerfcore {
class MachineVibrator;
}

namespace cerffrontend {

struct VibratorActivity {
    bool     vibrating = false;
    uint64_t starts    = 0;
};

class VibrationState : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void SetVibrating(const cerfcore::MachineVibrator& vibrator, bool vibrating);

    VibratorActivity Activity(const cerfcore::MachineVibrator& vibrator);

private:
    struct Record {
        const cerfcore::MachineVibrator* vibrator = nullptr;
        VibratorActivity                 activity;
    };

    Record& RecordLocked(const cerfcore::MachineVibrator& vibrator);

    std::mutex          mtx_;
    std::vector<Record> records_;
};

}
