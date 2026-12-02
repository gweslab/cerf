#include "vibration_state.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/vibration_outputs.h>

namespace cerffrontend {

namespace {

class FrontendVibrationOutputs final : public cerfcore::VibrationOutputs {
public:
    using cerfcore::VibrationOutputs::VibrationOutputs;

    void SetVibrating(const cerfcore::MachineVibrator& vibrator, bool vibrating) override {
        emu_.Get<VibrationState>().SetVibrating(vibrator, vibrating);
    }
};

}

REGISTER_SERVICE_AS(FrontendVibrationOutputs, cerfcore::VibrationOutputs);

}
