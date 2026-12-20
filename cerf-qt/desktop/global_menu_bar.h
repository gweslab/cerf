#pragma once

#include <cerfcore/core/callback_list.h>

#include <QObject>

#include <functional>
#include <memory>
#include <utility>

class MenuSource;
class QWindow;

class GlobalMenuBar : public QObject {
public:
    struct Native;

    GlobalMenuBar(QWindow& window, MenuSource& source);
    ~GlobalMenuBar() override;

    void OnMenuShownChanged(std::function<void(bool)> listener) { menu_shown_changed_.Add(std::move(listener)); }

private:
    cerfcore::CallbackList<bool> menu_shown_changed_;
    std::unique_ptr<Native>      native_;
};
