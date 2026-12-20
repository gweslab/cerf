#include "layout_option.h"

#include <cerfcore/core/cli_option.h>

#include <cstring>

namespace cerffrontend {

LayoutArgument ReadLayoutArgument(const char* argument) {
    const char* value = nullptr;
    if (!cerfcore::ReadCliOption(argument, kArgLayout, value)) return LayoutArgument::kOther;
    if (std::strcmp(value, kLayoutDesktop) == 0) return LayoutArgument::kDesktop;
    if (std::strcmp(value, kLayoutTouch) == 0) return LayoutArgument::kTouch;
    return LayoutArgument::kInvalid;
}

std::optional<bool> TouchLayoutArgument(int argc, char** argv) {
    std::optional<bool> touch;
    for (int i = 1; i < argc; ++i) {
        const LayoutArgument layout = ReadLayoutArgument(argv[i]);
        if (layout == LayoutArgument::kDesktop) touch = false;
        if (layout == LayoutArgument::kTouch) touch = true;
    }
    return touch;
}

}
