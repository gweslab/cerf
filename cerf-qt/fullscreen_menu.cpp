#include "fullscreen_menu.h"

#include "host_key_binding.h"

#include <cerfcore/core/cerf_emulator.h>

#include <utility>

namespace cerffrontend {

REGISTER_SERVICE(FullscreenMenu);

MenuItem FullscreenMenu::Item(bool fullscreen, std::function<void()> toggle) {
    return MenuItem::Check("Full screen\t" + emu_.Get<HostKeyBinding>().LabelWith("F"), fullscreen, std::move(toggle));
}

}
