#include "device_pixel_snap.h"

#include "window_pixel_scale.h"

#include <QQuickItem>
#include <QQuickWindow>

#include <cmath>

DevicePixelSnap::DevicePixelSnap(QQuickItem* item) : item_(item) {
    connect(item_, &QQuickItem::windowChanged, this, &DevicePixelSnap::WatchWindow);
    WatchWindow(item_->window());
}

QPointF DevicePixelSnap::Scale() const { return pixel_scale_ ? pixel_scale_->Scale() : QPointF(1.0, 1.0); }

QPointF DevicePixelSnap::OffsetIn(const QQuickItem& frame, const QPointF& point) const {
    const QPointF scale = Scale();
    const QPointF scene = frame.mapToScene(point);
    const QPointF snapped(std::round(scene.x() * scale.x()) / scale.x(), std::round(scene.y() * scale.y()) / scale.y());
    return frame.mapFromScene(snapped) - point;
}

void DevicePixelSnap::WatchWindow(QQuickWindow* window) {
    disconnect(scale_watch_);
    disconnect(frame_watch_);
    placed_.reset();
    pixel_scale_ = window != nullptr ? WindowPixelScale::Of(window) : nullptr;
    if (window == nullptr) return;
    scale_watch_ = connect(pixel_scale_, &WindowPixelScale::scaleChanged, this, &DevicePixelSnap::scaleChanged);
    frame_watch_ = connect(window, &QQuickWindow::afterAnimating, this, &DevicePixelSnap::Track);
}

void DevicePixelSnap::Track() {
    const QTransform placed = item_->itemTransform(nullptr, nullptr);
    if (placed_ == placed) return;
    placed_ = placed;
    emit moved();
}
