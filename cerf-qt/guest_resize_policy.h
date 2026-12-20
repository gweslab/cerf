#pragma once

#include <cerfcore/core/callback_list.h>
#include <cerfcore/core/service.h>

#include <cstdint>
#include <functional>
#include <utility>

namespace cerffrontend {

class GuestResizePolicy : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    virtual bool Available() const = 0;
    virtual bool Enabled() const = 0;
    virtual void SetEnabled(bool on) = 0;
    virtual void OnUserResizeEnd(uint32_t canvas_w, uint32_t canvas_h) = 0;

    void OnEnabledChanged(std::function<void()> listener) { enabled_changed_.Add(std::move(listener)); }

protected:
    void EnabledChanged() const { enabled_changed_.Call(); }

private:
    cerfcore::CallbackList<> enabled_changed_;
};

}
