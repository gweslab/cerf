#pragma once

#include <optional>

namespace cerffrontend {

inline constexpr char kArgLayout[]     = "--layout=";
inline constexpr char kLayoutDesktop[] = "desktop";
inline constexpr char kLayoutTouch[]   = "touch";

enum class LayoutArgument { kOther, kDesktop, kTouch, kInvalid };

LayoutArgument      ReadLayoutArgument(const char* argument);
std::optional<bool> TouchLayoutArgument(int argc, char** argv);

}
