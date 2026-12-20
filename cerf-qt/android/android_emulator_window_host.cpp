#include "../emulator_window_host.h"
#include "../external_display_view.h"
#include "../qt_emulator_window.h"
#include "../qt_screen_pixels.h"
#include "../touch_layout_window_host.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/fatal.h>

#include <QPointer>
#include <QQuickWindow>
#include <QScreen>

namespace {

class ExternalDisplayBox final : public ExternalDisplayContainer {
public:
    ExternalDisplayBox(cerfcore::CerfEmulator& emu, int source_id, uint32_t w, uint32_t h)
        : box_(emu.Get<QtEmulatorWindow>().CreateExternalDisplay()),
          view_(qobject_cast<ExternalDisplayView*>(box_->property("view").value<QObject*>())) {
        view_->Attach(source_id, emu, w, h);
    }

    ~ExternalDisplayBox() override {
        if (view_) view_->Detach();
        delete box_.data();
    }

    void SetSurfaceSize(uint32_t w, uint32_t h) override {
        if (view_) view_->SetSurfaceSize(w, h);
    }

private:
    QPointer<QObject>             box_;
    QPointer<ExternalDisplayView> view_;
};

class AndroidEmulatorWindowHost : public TouchLayoutWindowHost<EmulatorWindowHost> {
public:
    using TouchLayoutWindowHost<EmulatorWindowHost>::TouchLayoutWindowHost;

    void ShowWindow() override { emu_.Get<QtEmulatorWindow>().Window()->showFullScreen(); }

    void AttachWindow() override { AdoptResolutionToScreen(); }

    void Raise() override {
        QQuickWindow* window = emu_.Get<QtEmulatorWindow>().Window();
        window->showFullScreen();
        window->raise();
        window->requestActivate();
    }

    bool IsFullscreen() const override { return fullscreen_; }

    void ToggleFullscreen() override {
        QQuickWindow* window = emu_.Get<QtEmulatorWindow>().Window();
        fullscreen_          = !fullscreen_;
        if (fullscreen_) window->showFullScreen();
        else             window->showMaximized();
    }

    void OnTeardownWedged() override {
        cerfcore::Fatal& fatal = emu_.Get<cerfcore::Fatal>();
        fatal.Guard([&fatal] { fatal.Die("QtEmulatorWindow: the guest did not stop after close"); });
        auto& window = emu_.Get<QtEmulatorWindow>();
        window.CloseWindow();
        window.RunWedgedHandler();
    }

    std::unique_ptr<ExternalDisplayContainer> OpenExternalDisplay(int source_id, const std::string&, uint32_t w,
                                                                  uint32_t h) override {
        return std::make_unique<ExternalDisplayBox>(emu_, source_id, w, h);
    }

private:
    void AdoptResolutionToScreen() {
        auto&          window = emu_.Get<QtEmulatorWindow>();
        const QScreen& screen = *window.Window()->screen();
        window.AdoptHostResolutionFor(screen.geometry().size(), ScreenCutoutMargins(screen));
    }

    bool fullscreen_ = true;
};

}

REGISTER_SERVICE_AS(AndroidEmulatorWindowHost, EmulatorWindowHost);
