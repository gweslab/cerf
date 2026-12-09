#pragma once

#include <functional>
#include <memory>

class QObject;
class QWindow;
class WindowDpiFilter;

class WindowDpiEvents {
public:
    struct Callbacks {
        std::function<void()> dpi_changed;
        std::function<void()> move_loop_ended;
    };

    WindowDpiEvents(QWindow& window, QObject& context, Callbacks callbacks);
    ~WindowDpiEvents();

    bool InMoveLoop() const;

private:
    std::unique_ptr<WindowDpiFilter> filter_;
};
