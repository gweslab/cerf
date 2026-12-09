#include "pixel_ratio_watch.h"

#include <QEvent>
#include <QMetaObject>
#include <QWindow>

PixelRatioWatch::PixelRatioWatch(QWindow& window)
    : QObject(&window),
      window_dpi_(window, *this, {[this] { MarkChanged(); }, [this] { Settle(); }}) {
    window.installEventFilter(this);
}

bool PixelRatioWatch::eventFilter(QObject* watched, QEvent* event) {
    if (event->type() == QEvent::DevicePixelRatioChange)
        QMetaObject::invokeMethod(this, &PixelRatioWatch::MarkChanged, Qt::QueuedConnection);
    return QObject::eventFilter(watched, event);
}

void PixelRatioWatch::MarkChanged() {
    pending_ = true;
    Settle();
}

void PixelRatioWatch::Settle() {
    if (!pending_ || window_dpi_.InMoveLoop()) return;
    pending_ = false;
    emit settled();
}
