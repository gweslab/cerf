#pragma once

#include <cerfcore/core/service.h>

#include <optional>

namespace cerffrontend {

class LockGestures : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    static constexpr char kLabel[] = "Lock gestures";

    bool Enabled();
    void Toggle();

private:
    std::optional<bool> chosen_;
};

}
