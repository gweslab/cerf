#include "lock_gestures.h"

#include "canvas_input.h"

#include <cerfcore/core/cerf_emulator.h>

namespace cerffrontend {

REGISTER_SERVICE(LockGestures);

bool LockGestures::Enabled() { return chosen_.value_or(emu_.Get<CanvasInput>().TakesContacts()); }

void LockGestures::Toggle() { chosen_ = !Enabled(); }

}
