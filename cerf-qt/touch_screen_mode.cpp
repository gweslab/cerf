#include "touch_screen_mode.h"

#include "frontend_config.h"
#include "layout_option.h"
#include "CerfStyle/touch_platform.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/device_config.h>

namespace cerffrontend {

REGISTER_SERVICE(TouchScreenMode);

void TouchScreenMode::OnReady() {
    command_line_ = TouchLayoutArgument(emu_.Argc(), emu_.Argv());
    global_       = For(std::nullopt);
}

bool TouchScreenMode::For(std::optional<bool> device) const {
    if (TouchPlatform::Active()) return true;
    return command_line_.value_or(device.value_or(emu_.Get<FrontendConfig>().TouchScreenMode()));
}

bool TouchScreenMode::Device() {
    std::call_once(device_once_, [this] { device_ = For(emu_.Get<cerfcore::DeviceConfig>().touch_screen_mode); });
    return device_;
}

}
