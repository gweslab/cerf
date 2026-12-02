#pragma once

#include <cerfcore/core/service.h>

#include <mutex>

namespace cerffrontend {

class HostVibration : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override;
    void OnShutdown() override;

    void SetGuestVibrating(bool vibrating);

private:
    void Stop();
    void ApplyLocked();

    std::mutex mtx_;
    bool       guest_   = false;
    bool       stopped_ = false;
    bool       motor_   = false;
};

}
