#include "window_dpi_events.h"

#include <QAbstractNativeEventFilter>
#include <QCoreApplication>
#include <QMetaObject>
#include <QWindow>

#include <utility>

#define NOMINMAX
#include <windows.h>

class WindowDpiFilter final : public QAbstractNativeEventFilter {
public:
    WindowDpiFilter(QWindow& window, QObject& context, WindowDpiEvents::Callbacks callbacks)
        : window_(&window), context_(&context), callbacks_(std::move(callbacks)) {
        QCoreApplication::instance()->installNativeEventFilter(this);
    }

    bool nativeEventFilter(const QByteArray& type, void* message, qintptr*) override {
        const auto* msg = static_cast<const MSG*>(message);
        if (type != "windows_generic_MSG") return false;
        if (msg->message != WM_ENTERSIZEMOVE && msg->message != WM_EXITSIZEMOVE && msg->message != WM_DPICHANGED)
            return false;
        if (!window_->handle() || msg->hwnd != reinterpret_cast<HWND>(window_->winId())) return false;
        switch (msg->message) {
            case WM_ENTERSIZEMOVE:
                in_move_loop_ = true;
                break;
            case WM_EXITSIZEMOVE:
                in_move_loop_ = false;
                QMetaObject::invokeMethod(context_, callbacks_.move_loop_ended, Qt::QueuedConnection);
                break;
            default:
                QMetaObject::invokeMethod(context_, callbacks_.dpi_changed, Qt::QueuedConnection);
                break;
        }
        return false;
    }

    bool InMoveLoop() const { return in_move_loop_; }

private:
    QWindow*                   window_;
    QObject*                   context_;
    WindowDpiEvents::Callbacks callbacks_;
    bool                       in_move_loop_ = false;
};

WindowDpiEvents::WindowDpiEvents(QWindow& window, QObject& context, Callbacks callbacks)
    : filter_(std::make_unique<WindowDpiFilter>(window, context, std::move(callbacks))) {}

WindowDpiEvents::~WindowDpiEvents() = default;

bool WindowDpiEvents::InMoveLoop() const { return filter_->InMoveLoop(); }
