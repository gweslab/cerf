#include "view_turned_keys.h"

#include "arrow_keys.h"
#include "view_rotation.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/keyboard_router.h>

#include <algorithm>
#include <utility>

namespace cerffrontend {

REGISTER_SERVICE(ViewTurnedKeys);

namespace {

double Along(FramePoint a, FramePoint b) { return a.x * b.x + a.y * b.y; }

}

void ViewTurnedKeys::OnHostKey(uint8_t vk, bool key_up) {
    emu_.Get<cerfcore::KeyboardRouter>().OnHostKey(GuestKey(vk, key_up), key_up);
}

void ViewTurnedKeys::ReleaseAll() {
    auto& router = emu_.Get<cerfcore::KeyboardRouter>();
    for (uint8_t& pressed : pressed_)
        if (pressed != 0) router.OnHostKey(std::exchange(pressed, uint8_t{0}), true);
}

uint8_t ViewTurnedKeys::GuestKey(uint8_t vk, bool key_up) {
    uint8_t& pressed = pressed_[vk];
    if (pressed == 0) pressed = Turned(vk);
    return key_up ? std::exchange(pressed, uint8_t{0}) : pressed;
}

uint8_t ViewTurnedKeys::Turned(uint8_t vk) {
    const ArrowKey* arrow = ArrowKeyOf(vk);
    if (arrow == nullptr || !synced_) return vk;
    const FramePoint turned =
        FramePlacement(FrameRect{}, emu_.Get<ViewRotation>().Quarter()).TurnDelta(arrow->direction);
    return std::max_element(kArrowKeys.begin(), kArrowKeys.end(), [&](const ArrowKey& a, const ArrowKey& b) {
               return Along(a.direction, turned) < Along(b.direction, turned);
           })->vk;
}

}
