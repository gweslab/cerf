#pragma once

#include "content_window_state.h"

#include "../emulator_window_host.h"

#include <cerfcore/core/instance_gate.h>

#include <QObject>

#include <cstdint>
#include <memory>
#include <string>

class QQuickWindow;

class DesktopWindowHost : public EmulatorWindowHost {
public:
    using EmulatorWindowHost::EmulatorWindowHost;

    void Raise() override;
    bool IsFullscreen() const override { return chrome_.IsFullscreen(); }
    void ToggleFullscreen() override;
    void OnTeardownWedged() override;

    std::unique_ptr<ExternalDisplayContainer> OpenExternalDisplay(int source_id, const std::string& title,
                                                                  uint32_t w, uint32_t h) override;

protected:
    QQuickWindow& PrepareFrame();
    void          AttachFrame();
    void          ApplyStartupScale();

    const cerfcore::InstanceGate gate_{emu_};
    ContentWindowState           chrome_;

private:
    void OnDeactivated();

    std::unique_ptr<QObject> close_events_;
};
