#include "desktop_window_host.h"

#include "external_display_window.h"
#include "qt_focus_policy.h"
#include "startup_scale.h"

#include "../canvas_input.h"
#include "../dpi_scale.h"
#include "../emulator_controller.h"
#include "../frontend_config.h"
#include "../guest_surface.h"
#include "../input_capture.h"
#include "../qt_emulator_window.h"
#include "../window_title.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/log.h>
#include <cerfcore/platform/host_process.h>

#include <QEvent>
#include <QGuiApplication>
#include <QQuickWindow>
#include <QScreen>

namespace {

class DesktopCloseEvents final : public QObject {
public:
    explicit DesktopCloseEvents(cerfcore::CerfEmulator& emu) : gate_(emu) {}

protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (event->type() != QEvent::Close) return QObject::eventFilter(watched, event);
        event->ignore();
        gate_.Run([](cerfcore::CerfEmulator& emu) { emu.Get<QtEmulatorWindow>().Controller()->RequestClose(); });
        return true;
    }

private:
    cerfcore::InstanceGate gate_;
};

}

QQuickWindow& DesktopWindowHost::PrepareFrame() {
    QQuickWindow& window = *emu_.Get<QtEmulatorWindow>().Window();
    window.setTitle(QString::fromStdString(emu_.Get<cerffrontend::WindowTitle>().Compose()));
    close_events_ = std::make_unique<DesktopCloseEvents>(emu_);
    window.installEventFilter(close_events_.get());
    return window;
}

void DesktopWindowHost::AttachFrame() {
    QQuickWindow* window = emu_.Get<QtEmulatorWindow>().Window();
    QObject::connect(window, &QWindow::activeChanged, close_events_.get(), gate_.Bind([this, window] {
        if (QGuiApplication::focusWindow() != window) OnDeactivated();
    }));
}

void DesktopWindowHost::ApplyStartupScale() {
    const int scale = emu_.Get<cerffrontend::StartupScale>().Factor(
        qRound(cerffrontend::kDefaultDpi * QGuiApplication::primaryScreen()->devicePixelRatio()));
    if (scale <= cerffrontend::FrontendConfig::kOriginalScale) return;
    emu_.Get<QtEmulatorWindow>().Surface()->SetIntegerScale(scale);
}

void DesktopWindowHost::Raise() { emu_.Get<QtFocusPolicy>().Raise(*emu_.Get<QtEmulatorWindow>().Window()); }

void DesktopWindowHost::ToggleFullscreen() {
    QQuickWindow& window = *emu_.Get<QtEmulatorWindow>().Window();
    chrome_.ToggleFullscreen(window);
    if (chrome_.IsFullscreen()) emu_.Get<QtFocusPolicy>().Raise(window);
}

void DesktopWindowHost::OnTeardownWedged() {
    cerfcore::Log::Close();
    cerfcore::host_platform::ExitProcessNow(cerfcore::CERF_FATAL_RUNTIME_ERROR);
}

std::unique_ptr<ExternalDisplayContainer> DesktopWindowHost::OpenExternalDisplay(int source_id,
                                                                                 const std::string& title, uint32_t w,
                                                                                 uint32_t h) {
    return std::make_unique<ExternalDisplayWindow>(emu_, source_id, QString::fromStdString(title), w, h);
}

void DesktopWindowHost::OnDeactivated() {
    emu_.Get<cerffrontend::InputCapture>().OnFocusLost();
    emu_.Get<cerffrontend::CanvasInput>().OnPointerLost();
}
