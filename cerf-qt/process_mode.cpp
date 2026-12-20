#include "process_mode.h"

#include "cerfman/install_options.h"
#include "layout_option.h"

#include <cstring>

namespace {

constexpr const char* kInstallStageArgs[] = {kInstallArg, kUpgradeArg, kPostUpgradeArg};

}

ProcessMode DetectProcessMode(int argc, char** argv) {
    bool layout_only = true;
    for (int i = 1; i < argc; ++i) {
        std::optional<uint32_t> pid;
        if (ParseWaitForPidArg(argv[i], pid)) return ProcessMode::kInstallStage;
        for (const char* stage : kInstallStageArgs)
            if (std::strcmp(argv[i], stage) == 0) return ProcessMode::kInstallStage;
        const cerffrontend::LayoutArgument layout = cerffrontend::ReadLayoutArgument(argv[i]);
        if (layout != cerffrontend::LayoutArgument::kDesktop && layout != cerffrontend::LayoutArgument::kTouch)
            layout_only = false;
    }
    return layout_only ? ProcessMode::kManager : ProcessMode::kEmulator;
}
