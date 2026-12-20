#pragma once

#include "widget_menu_model.h"

#include <cerfcore/core/service.h>

#include <functional>

namespace cerffrontend {

class FullscreenMenu : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    MenuItem Item(bool fullscreen, std::function<void()> toggle);
};

}
