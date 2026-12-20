#include "qt_emulator_window.h"

#include "cerfman/manager_engine.h"
#include "cerfman/property_fields.h"
#include "emulator_controller.h"
#include "emulator_window_host.h"
#include "guest_surface.h"
#include "nested_event_loops.h"
#include "overlay_touch_area.h"
#include "qml_dialog_waiter.h"
#include "qt_shutdown_dialog.h"
#include "qt_ui_thread.h"
#include "bar_widget_list.h"
#include "CerfStyle/touch_platform.h"
#include "fullscreen_menu.h"
#include "screenshot_store.h"
#include "touch_screen_mode.h"

#include "balloon_hint.h"
#include "canvas_tabs.h"
#include "enterprise_menu.h"
#include "hud_selection.h"
#include "kiosk_mode.h"
#include "live_property_sheet.h"
#include "lock_gestures.h"
#include "password_gated_actions.h"
#include "screenshots.h"
#include "shutdown_prompt.h"
#include "shutdown_teardown.h"
#include "tab_menu.h"
#include "bar_widgets.h"
#include "view_rotation.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/device_config.h>
#include <cerfcore/core/log.h>
#include <cerfcore/host/auto_calibration.h>
#include <cerfcore/host/frame_renderer.h>
#include <cerfcore/host/pointer_router.h>
#include <cerfcore/peripherals/cerf_virt/cerf_virt_framebuffer.h>

#include <QMetaObject>
#include <QQuickWindow>
#include <QScreen>
#include <QTimer>

#include <utility>

REGISTER_SERVICE(QtEmulatorWindow);

namespace {

constexpr uint32_t kScreenshotHintMs = 2000;

}

QtEmulatorWindow::~QtEmulatorWindow() = default;

void QtEmulatorWindow::PrepareWindow() { MakeWindow(); }

void QtEmulatorWindow::ShowWindow() {
    ApplyTouchLayout();
    const auto live = emu_.Get<cerfcore::DeviceConfig>().Live();
    surface_->Prepare(live->board_configurable_screen_width, live->board_configurable_screen_height);
    ApplyPresentation();
    surface_->ShowContent(emu_);
    surface_->SetFramebufferActive(CurrentTab() == Tab::Framebuffer);
    QStringList titles;
    for (const std::string& title : emu_.Get<EmulatorWindowHost>().MenuTitles()) titles.append(QString::fromStdString(title));
    controller_->ShowTitles(std::move(titles));
    surface_w_.store(surface_->GuestSurfaceWidth(), std::memory_order_release);
    surface_h_.store(surface_->GuestSurfaceHeight(), std::memory_order_release);
    LOG(Lcd, "QtEmulatorWindow: showing at %ux%u\n", live->board_configurable_screen_width,
        live->board_configurable_screen_height);
    ShowHostWindow();
    native_handle_.store(static_cast<uint64_t>(window_->winId()), std::memory_order_release);
}

void QtEmulatorWindow::AttachWindow() {
    surface_->Attach(emu_);
    emu_.Get<cerffrontend::CanvasInput>().Attach(surface_);
    input_attached_ = true;
    controller_->Attach(emu_);
    QObject::connect(surface_, &GuestSurface::viewportChanged, controller_, &EmulatorController::chromeLimitChanged);
    QObject::connect(window_, &QWindow::windowStateChanged, controller_, &EmulatorController::chromeLimitChanged);
    QObject::connect(window_, &QWindow::screenChanged, controller_,
                     gate_.Bind([this](QScreen* screen) { WatchScreen(screen); }));
    WatchScreen(window_->screen());
    if (widget_bar_) widget_bar_->Attach(emu_);
    if (status_bar_) status_bar_->Attach(emu_);
    if (overlay_area_) overlay_area_->Attach(emu_);
    teardown_timer_ = std::make_unique<QTimer>();
    teardown_timer_->setInterval(static_cast<int>(cerffrontend::ShutdownTeardown::kPollMs));
    teardown_timer_->callOnTimeout(gate_.Bind([this] { PollTeardown(); }));
    LOG(Lcd, "QtEmulatorWindow: attached\n");
    emu_.Get<EmulatorWindowHost>().AttachWindow();
    ReleaseHeldJobs();
}

void QtEmulatorWindow::WatchScreen(QScreen* screen) {
    QObject::disconnect(screen_area_);
    QObject::disconnect(screen_turn_);
    screen_area_ = QObject::connect(screen, &QScreen::availableGeometryChanged, controller_,
                                    &EmulatorController::chromeLimitChanged);
    screen_turn_ = QObject::connect(screen, &QScreen::orientationChanged, surface_, &GuestSurface::Relayout);
    controller_->RefreshChromeLimit();
    surface_->Relayout();
}

void QtEmulatorWindow::MakeWindow() {
    if (window_) return;
    window_     = qobject_cast<QQuickWindow*>(emu_.Get<ManagerEngine>().Open(QStringLiteral("EmulatorWindow"), {}));
    surface_    = window_->property("surface").value<GuestSurface*>();
    controller_ = window_->property("controller").value<EmulatorController*>();
    ReadWindowParts();
    window_->installEventFilter(&menu_dismiss_);
}

void QtEmulatorWindow::ReadWindowParts() {
    widget_bar_   = window_->property("widgetBar").value<BarWidgetList*>();
    status_bar_   = window_->property("statusBar").value<BarWidgetList*>();
    overlay_area_ = window_->property("overlayArea").value<OverlayTouchArea*>();
}

void QtEmulatorWindow::ApplyTouchLayout() {
    const bool touch = emu_.Get<cerffrontend::TouchScreenMode>().Device();
    surface_->SetTouch(touch);
    window_->setProperty("touch", touch);
    ReadWindowParts();
}

void QtEmulatorWindow::AdoptHostResolutionFor(QSize logical, const QMarginsF& safe) {
    if (!AdoptsHostResolution()) return;
    const QSize region = surface_->ScreenRegionFor(logical, safe);
    uint32_t    w      = 0;
    uint32_t    h      = 0;
    surface_->Layout().SurfaceFor(region.width(), region.height(), w, h);
    if (w == 0 || h == 0) return;
    emu_.Get<cerfcore::CerfVirtFramebuffer>().SetHostMode(w, h);
    LOG(Lcd, "QtEmulatorWindow: adopt %dx%d safe %g,%g,%g,%g -> region %dx%d, guest surface %ux%u\n", logical.width(),
        logical.height(), safe.left(), safe.top(), safe.right(), safe.bottom(), region.width(), region.height(), w, h);
}

void QtEmulatorWindow::ShowHostWindow() {
    if (host_shown_) return;
    host_shown_ = true;
    emu_.Get<EmulatorWindowHost>().ShowWindow();
}

void QtEmulatorWindow::MenuClosing() { menu_dismiss_.Arm(); }

void QtEmulatorWindow::OnShutdown() { CloseWindow(); }

void QtEmulatorWindow::CloseWindow() {
    *alive_ = false;
    if (teardown_timer_) teardown_timer_->stop();
    native_handle_.store(0, std::memory_order_release);
    if (widget_bar_) widget_bar_->Detach();
    if (status_bar_) status_bar_->Detach();
    if (overlay_area_) overlay_area_->Detach();
    if (controller_) controller_->Detach();
    if (surface_) surface_->Detach();
    if (input_attached_) emu_.Get<cerffrontend::CanvasInput>().Attach(nullptr);
    input_attached_ = false;
    delete window_.data();
}

void QtEmulatorWindow::ReleaseHeldJobs() {
    std::lock_guard<std::mutex> lock(held_mutex_);
    open_ = true;
    for (std::function<void()>& job : held_) Post(std::move(job));
    held_.clear();
}

bool QtEmulatorWindow::AdoptsHostResolution() const {
    const auto& dc = emu_.Get<cerfcore::DeviceConfig>();
    return dc.guest_additions && dc.adopt_guest_additions_resolution_for_host_screen;
}

QtEmulatorWindow::Tab QtEmulatorWindow::CurrentTab() const {
    return emu_.Get<cerffrontend::CanvasTabs>().Current();
}

void QtEmulatorWindow::SetTab(Tab tab, bool user_initiated) {
    if (!emu_.Get<cerffrontend::CanvasTabs>().Set(tab, user_initiated)) return;
    surface_->SetFramebufferActive(tab == Tab::Framebuffer);
    surface_->Repaint();
}

void QtEmulatorWindow::SetGuestSurfaceSize(uint32_t w, uint32_t h) {
    surface_->SetGuestSurfaceSize(w, h);
    surface_w_.store(surface_->GuestSurfaceWidth(), std::memory_order_release);
    surface_h_.store(surface_->GuestSurfaceHeight(), std::memory_order_release);
}

void QtEmulatorWindow::OnLcdEnabled() {
    RunOnUiThread([this] {
        uint32_t w = 0, h = 0;
        emu_.Get<cerfcore::FrameRenderer>().PresentedSize(w, h);
        LOG(Lcd, "QtEmulatorWindow: LCD resize, presented %ux%u\n", w, h);
        if (w == 0 || h == 0) return;
        SetGuestSurfaceSize(w, h);
        RefitIfFollowingGuest();
    });
}

void QtEmulatorWindow::ApplyPresentation() {
    surface_->SetPresentation(cerffrontend::ViewPresentation{emu_.Get<cerffrontend::HudSelection>().Frame(),
                                                          emu_.Get<cerffrontend::ViewRotation>().PresentedQuarter()});
}

void QtEmulatorWindow::OnPresentationChanged() {
    RunOnUiThread([this] {
        ApplyPresentation();
        surface_->Repaint();
        emu_.Get<EmulatorWindowHost>().RefitForPresentation();
        controller_->RefreshHud();
    });
}

void QtEmulatorWindow::NotifyGuestRemoded(uint32_t w, uint32_t h) {
    if (OnUiThread()) {
        SetGuestSurfaceSize(w, h);
        return;
    }
    RunOnUiThread([this, w, h] { SetGuestSurfaceSize(w, h); });
}

void QtEmulatorWindow::RunOnUiThread(std::function<void()> job) {
    std::lock_guard<std::mutex> lock(held_mutex_);
    if (!open_) {
        held_.push_back(std::move(job));
        return;
    }
    Post(std::move(job));
}

void QtEmulatorWindow::Post(std::function<void()> job) {
    QMetaObject::invokeMethod(
        &jobs_,
        [alive = alive_, job = gate_.Bind(std::move(job))]() mutable {
            if (*alive) job();
        },
        Qt::QueuedConnection);
}

bool QtEmulatorWindow::CaptureGuestSurface(std::vector<uint32_t>& out, uint32_t& w, uint32_t& h) {
    return surface_->CaptureSurface(emu_.Get<cerfcore::FrameRenderer>(), out, w, h);
}

void QtEmulatorWindow::ShowCards() { surface_->ShowCards(emu_); }

void QtEmulatorWindow::OnRowKeysChanged() { controller_->RefreshRowKeys(); }

bool QtEmulatorWindow::RequestShadedCapture() {
    if (!window_ || !window_->isExposed()) return false;
    surface_->RequestShadedCapture();
    return true;
}

void QtEmulatorWindow::CloseRequested() {
    const auto prompt = [this] {
        const bool begun = emu_.Get<cerffrontend::ShutdownPrompt>().BeginCloseRequest();
        LOG(Manager, "QtEmulatorWindow: close requested, prompt %s\n", begun ? "queued" : "already pending");
        if (begun) RunOnUiThread([this] { RunShutdownPrompt(); });
    };
    if (!emu_.Get<cerffrontend::KioskMode>().Active()) {
        prompt();
        return;
    }
    RunOnUiThread([this, prompt] { emu_.Get<cerffrontend::KioskMode>().CloseRequested(prompt); });
}

void QtEmulatorWindow::RunShutdownPrompt() {
    emu_.Get<QtShutdownDialog>().Show(cerffrontend::ShutdownTrigger::WindowClose);
}

void QtEmulatorWindow::BeginShutdownTeardown() {
    if (emu_.Get<cerffrontend::ShutdownTeardown>().Begin()) teardown_timer_->start();
}

void QtEmulatorWindow::PollTeardown() {
    switch (emu_.Get<cerffrontend::ShutdownTeardown>().Poll()) {
        case cerffrontend::ShutdownTeardown::Step::kWaiting:
            return;
        case cerffrontend::ShutdownTeardown::Step::kStopped:
            teardown_timer_->stop();
            return;
        case cerffrontend::ShutdownTeardown::Step::kWedged:
            teardown_timer_->stop();
            OnTeardownWedged();
            return;
    }
}

void QtEmulatorWindow::OnTeardownWedged() { emu_.Get<EmulatorWindowHost>().OnTeardownWedged(); }

bool QtEmulatorWindow::IsFullscreen() const { return emu_.Get<EmulatorWindowHost>().IsFullscreen(); }

void QtEmulatorWindow::ToggleFullscreen() {
    if (IsFullscreen() && emu_.Get<cerffrontend::KioskMode>().Active()) return;
    emu_.Get<EmulatorWindowHost>().ToggleFullscreen();
}

void QtEmulatorWindow::MatchGuestSize() { emu_.Get<EmulatorWindowHost>().MatchGuestSize(); }

void QtEmulatorWindow::RefitIfFollowingGuest() { emu_.Get<EmulatorWindowHost>().RefitIfFollowingGuest(); }

void QtEmulatorWindow::FitToResolution(uint32_t w, uint32_t h) { emu_.Get<EmulatorWindowHost>().FitToResolution(w, h); }

void QtEmulatorWindow::Raise() {
    RunOnUiThread([this] { emu_.Get<EmulatorWindowHost>().Raise(); });
}

void QtEmulatorWindow::SetKeyboardGrab(bool on) {
    RunOnUiThread([this, on] {
        if (window_) window_->setKeyboardGrabEnabled(on);
    });
}

void QtEmulatorWindow::SurfaceForCanvas(uint32_t canvas_w, uint32_t canvas_h, uint32_t& w, uint32_t& h) const {
    surface_->Layout().SurfaceFor(static_cast<int>(canvas_w), static_cast<int>(canvas_h), w, h);
}

cerffrontend::ViewportMode QtEmulatorWindow::Mode() const { return surface_->ViewportMode(); }

int QtEmulatorWindow::IntegerFactor() const { return surface_->IntegerFactor(); }

void QtEmulatorWindow::SetViewportMode(cerffrontend::ViewportMode mode) { surface_->SetViewportMode(mode); }

void QtEmulatorWindow::SetIntegerScale(int factor) { surface_->SetIntegerScale(factor); }

void QtEmulatorWindow::ReturnToManager() {
    auto&      actions = emu_.Get<cerffrontend::PasswordGatedActions>();
    const auto leave   = [this] { window_->hide(); };
    if (emu_.Get<cerffrontend::KioskMode>().Active()) actions.RunSignedIn(leave);
    else                                              actions.OpenCerfman(leave);
}

QQuickWindow* QtEmulatorWindow::Window() const { return window_.data(); }

GuestSurface* QtEmulatorWindow::Surface() const { return surface_.data(); }

EmulatorController* QtEmulatorWindow::Controller() const { return controller_.data(); }

BarWidgetList* QtEmulatorWindow::StatusBar() const { return status_bar_.data(); }

std::vector<cerffrontend::MenuItem> QtEmulatorWindow::PointerMenu() {
    using cerffrontend::MenuItem;
    std::vector<MenuItem> items;
    if (!surface_->RelativePointer()) {
        const bool cursor = surface_->CursorMode();
        items.push_back(MenuItem::Radio("Stylus", !cursor, [this] { surface_->SetCursorMode(false); }));
        items.push_back(MenuItem::Radio("Cursor", cursor, [this] { surface_->SetCursorMode(true); }));
    }
    if (auto* widget = emu_.Get<cerffrontend::BarWidgets>().ForObject(&emu_.Get<cerfcore::PointerRouter>())) {
        std::vector<cerffrontend::MenuItem> controls = widget->Menu();
        if (!controls.empty() && !items.empty()) items.push_back(cerffrontend::MenuItem{});
        for (cerffrontend::MenuItem& entry : controls) items.push_back(std::move(entry));
    }
    return items;
}

std::vector<cerffrontend::MenuItem> QtEmulatorWindow::GearMenu() {
    using cerffrontend::MenuItem;
    const ViewMode        view = surface_->CurrentViewMode();
    auto&                 tabs = emu_.Get<cerffrontend::TabMenu>();
    std::vector<MenuItem> items;
    std::vector<MenuItem> device;
    if (TouchPlatform::Active())
        device.push_back(MenuItem::IconAction("Return to my devices", "home", [this] { ReturnToManager(); }));
    device.push_back(MenuItem::IconAction("Save screenshot", "photo_camera", [this] { SaveScreenshot(); }));
    device.push_back(MenuItem::IconAction("Power off/reset", "power_settings_new", [this] { CloseRequested(); }));
    items.push_back(MenuItem::Row("Device", std::move(device)));
    if (emu_.Get<cerfcore::AutoCalibration>().CanPress())
        items.push_back(MenuItem::Action("Calibrate screen", [this] {
            emu_.Get<cerfcore::AutoCalibration>().Request(cerfcore::CalibrationRequest{});
        }));
    items.push_back(MenuItem{});
    items.push_back(tabs.Item(Tab::Hw));
    items.push_back(tabs.Item(Tab::Framebuffer));
    items.push_back(MenuItem{});
    items.push_back(MenuItem::Radio("Fit the screen", view == ViewMode::FitScreen,
                                    [this] { surface_->SetViewMode(ViewMode::FitScreen); }));
    items.push_back(MenuItem::Radio("Fit the safe zone", view == ViewMode::FitSafeZone,
                                    [this] { surface_->SetViewMode(ViewMode::FitSafeZone); }));
    items.push_back(MenuItem::Radio("Original scale", view == ViewMode::OriginalScale,
                                    [this] { surface_->SetViewMode(ViewMode::OriginalScale); }));
    if (!TouchPlatform::Active())
        items.push_back(emu_.Get<cerffrontend::FullscreenMenu>().Item(IsFullscreen(), [this] { ToggleFullscreen(); }));
    auto& lock_gestures = emu_.Get<cerffrontend::LockGestures>();
    items.push_back(MenuItem::Check(cerffrontend::LockGestures::kLabel, lock_gestures.Enabled(),
                                    [&lock_gestures] { lock_gestures.Toggle(); }));
    items.push_back(MenuItem::Action("RetroArch Shaders…", [this] {
        emu_.Get<cerffrontend::LivePropertySheet>().Open(sheet_page::kShaders, false);
    }));
    items.push_back(MenuItem{});
    items.push_back(emu_.Get<cerffrontend::ViewRotation>().MenuRow());
    for (MenuItem& item : emu_.Get<cerffrontend::EnterpriseMenu>().Items()) items.push_back(std::move(item));
    return items;
}

QObject* QtEmulatorWindow::CreateDialog(const QString& type_name, const QVariantMap& properties) {
    MakeWindow();
    ShowHostWindow();
    QVariant created;
    QMetaObject::invokeMethod(window_.data(), "createDialog", Q_RETURN_ARG(QVariant, created),
                              Q_ARG(QVariant, type_name), Q_ARG(QVariant, properties));
    return created.value<QObject*>();
}

QVariant QtEmulatorWindow::RunDialog(const QString& type_name, const QVariantMap& properties,
                                     const std::function<void(QObject*)>& opened) {
    QObject*        dialog = CreateDialog(type_name, properties);
    QmlDialogWaiter waiter;
    waiter.Watch(dialog);
    QMetaObject::invokeMethod(dialog, "open");
    if (opened) opened(dialog);
    waiter.Wait(emu_.Get<NestedEventLoops>());
    return waiter.Result();
}

QObject* QtEmulatorWindow::CreateExternalDisplay() {
    QVariant created;
    QMetaObject::invokeMethod(window_.data(), "createExternalDisplay", Q_RETURN_ARG(QVariant, created));
    return created.value<QObject*>();
}

void QtEmulatorWindow::SaveScreenshot() {
    emu_.Get<cerffrontend::Screenshots>().Save([this](bool saved) {
        ShowHint(saved ? QString::fromLatin1(emu_.Get<cerffrontend::ScreenshotStore>().SavedText())
                       : QStringLiteral("Screenshot not saved"),
                 kScreenshotHintMs, cerffrontend::BalloonHint::kCanvasBottomGap);
    });
}

void QtEmulatorWindow::ShowHint(const QString& text, uint32_t hold_ms, int bottom_gap) {
    QMetaObject::invokeMethod(window_.data(), "showHint", Q_ARG(QVariant, text),
                              Q_ARG(QVariant, static_cast<int>(hold_ms)), Q_ARG(QVariant, bottom_gap));
}

void QtEmulatorWindow::ShowHintAt(const QString& text, uint32_t hold_ms, const QRectF& anchor) {
    QMetaObject::invokeMethod(window_.data(), "showHintAt", Q_ARG(QVariant, text),
                              Q_ARG(QVariant, static_cast<int>(hold_ms)), Q_ARG(QVariant, anchor));
}

void QtEmulatorWindow::CloseDialogs() {
    if (window_) QMetaObject::invokeMethod(window_.data(), "closeDialogs");
}
