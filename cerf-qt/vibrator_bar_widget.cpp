#include "bar_widget_source.h"
#include "vibration_state.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/machine_indicators.h>

#include <memory>
#include <string>

namespace cerffrontend {

namespace {

class VibratorBarWidget final : public BarWidget {
public:
    VibratorBarWidget(cerfcore::CerfEmulator& emu, const cerfcore::MachineVibrator& vibrator)
        : emu_(emu), vibrator_(vibrator) {}

    std::string Name() const override { return vibrator_.ObjectName(); }
    BarGroup    Group() const override { return BarGroup::Indicator; }

    BarIcon Icon() const override {
        const VibratorActivity activity = emu_.Get<VibrationState>().Activity(vibrator_);
        return VibratorIcon{activity.vibrating, activity.starts};
    }

private:
    cerfcore::CerfEmulator&          emu_;
    const cerfcore::MachineVibrator& vibrator_;
};

class VibratorBarWidgetSource final : public BarWidgetSource {
public:
    using BarWidgetSource::BarWidgetSource;

protected:
    std::unique_ptr<BarWidget> Create(cerfcore::MachineObject& object) override {
        auto* vibrator = dynamic_cast<cerfcore::MachineVibrator*>(&object);
        if (!vibrator) return nullptr;
        return std::make_unique<VibratorBarWidget>(emu_, *vibrator);
    }
};

}

REGISTER_SERVICE(VibratorBarWidgetSource);

}
