#pragma once

#include <cerfcore/core/service.h>

#include <mutex>
#include <optional>

namespace cerffrontend {

class TouchScreenMode : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override;

    bool Global() const { return global_; }
    bool For(std::optional<bool> device) const;
    bool Device();

private:
    std::optional<bool> command_line_;
    bool                global_ = false;
    std::once_flag      device_once_;
    bool                device_ = false;
};

}
