#pragma once

#include "view_presentation.h"

#include <cerfcore/host/virtual_keys.h>

#include <array>
#include <cstdint>

namespace cerffrontend {

struct ArrowKey {
    uint8_t    vk = 0;
    FramePoint direction;
};

inline constexpr std::array<ArrowKey, 4> kArrowKeys{{{cerfcore::kVkLeft, {-1.0, 0.0}},
                                                     {cerfcore::kVkUp, {0.0, -1.0}},
                                                     {cerfcore::kVkRight, {1.0, 0.0}},
                                                     {cerfcore::kVkDown, {0.0, 1.0}}}};

constexpr const ArrowKey* ArrowKeyOf(uint8_t vk) {
    for (const ArrowKey& arrow : kArrowKeys)
        if (arrow.vk == vk) return &arrow;
    return nullptr;
}

}
