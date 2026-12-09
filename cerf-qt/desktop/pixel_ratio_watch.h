#pragma once

#include "window_dpi_events.h"

#include <QObject>

class QWindow;

class PixelRatioWatch final : public QObject {
    Q_OBJECT

public:
    explicit PixelRatioWatch(QWindow& window);

signals:
    void settled();

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void MarkChanged();
    void Settle();

    WindowDpiEvents window_dpi_;
    bool            pending_ = false;
};
