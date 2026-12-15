#pragma once

#include <cerfcore/core/service.h>

#include <array>
#include <cstdint>

namespace cerffrontend {

class ViewTurnedKeys : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnHostKey(uint8_t vk, bool key_up);
    void ReleaseAll();
    bool Synced() const { return synced_; }
    void SetSynced(bool on) { synced_ = on; }

private:
    uint8_t GuestKey(uint8_t vk, bool key_up);
    uint8_t Turned(uint8_t vk);

    std::array<uint8_t, 256> pressed_{};
    bool                     synced_ = true;
};

}
