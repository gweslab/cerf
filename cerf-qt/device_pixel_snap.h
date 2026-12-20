#pragma once

#include <QMetaObject>
#include <QObject>
#include <QPointF>
#include <QPointer>
#include <QQuickItem>
#include <QTransform>

#include <optional>

class QQuickWindow;
class WindowPixelScale;

class DevicePixelSnap : public QObject {
    Q_OBJECT

public:
    explicit DevicePixelSnap(QQuickItem* item);

    QPointF Scale() const;
    QPointF OffsetIn(const QQuickItem& frame, const QPointF& point) const;

signals:
    void scaleChanged();
    void moved();

private:
    void WatchWindow(QQuickWindow* window);
    void Track();

    QQuickItem*                item_;
    QPointer<WindowPixelScale> pixel_scale_;
    QMetaObject::Connection    scale_watch_;
    QMetaObject::Connection    frame_watch_;
    std::optional<QTransform>  placed_;
};
