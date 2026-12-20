#include "device_pixel_anchor.h"

#include <QQuickWindow>
#include <QTransform>

#include <cmath>

namespace {

qreal DevicePixelsPerUnit(qreal scene_x, qreal scene_y, const QPointF& scale) {
    const qreal length = std::hypot(scene_x, scene_y);
    return length > 0 ? std::hypot(scene_x * scale.x(), scene_y * scale.y()) / length : 0;
}

}

DevicePixelAnchor::DevicePixelAnchor(QQuickItem* parent) : QQuickItem(parent), snap_(this) {
    connect(&snap_, &DevicePixelSnap::moved, this, &DevicePixelAnchor::Update);
    connect(&snap_, &DevicePixelSnap::scaleChanged, this, &DevicePixelAnchor::Update);
}

void DevicePixelAnchor::SetTextureSize(const QSize& size) {
    if (texture_ == size) return;
    texture_ = size;
    emit textureSizeChanged();
    Update();
}

void DevicePixelAnchor::itemChange(ItemChange change, const ItemChangeData& value) {
    QQuickItem::itemChange(change, value);
    if (change == ItemDevicePixelRatioHasChanged) Update();
}

void DevicePixelAnchor::Update() {
    const QTransform placed = itemTransform(nullptr, nullptr);
    const QPointF    scale  = snap_.Scale();
    const qreal      across = DevicePixelsPerUnit(placed.m11(), placed.m12(), scale);
    const qreal      down   = DevicePixelsPerUnit(placed.m21(), placed.m22(), scale);
    if (across > 0 && down > 0) {
        const qreal  ratio   = window() != nullptr ? window()->effectiveDevicePixelRatio() : 1.0;
        const QSize  texture = texture_ * ratio;
        const QSizeF drawn(texture.width() / across, texture.height() / down);
        if (drawn.width() != drawn_.width() || drawn.height() != drawn_.height()) {
            drawn_ = drawn;
            emit drawnSizeChanged();
        }
    }
    const QPointF offset = snap_.OffsetIn(*this, QPointF(0, 0));
    if (offset.x() != offset_.x() || offset.y() != offset_.y()) {
        offset_ = offset;
        emit offsetChanged();
    }
}
