#pragma once

#include "../device_pixel_snap.h"

#include <QPointF>
#include <QQuickItem>
#include <QSize>
#include <QSizeF>
#include <QtQml/qqmlregistration.h>

class DevicePixelAnchor : public QQuickItem {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QPointF offset READ Offset NOTIFY offsetChanged)
    Q_PROPERTY(QSize textureSize READ TextureSize WRITE SetTextureSize NOTIFY textureSizeChanged)
    Q_PROPERTY(QSizeF drawnSize READ DrawnSize NOTIFY drawnSizeChanged)

public:
    explicit DevicePixelAnchor(QQuickItem* parent = nullptr);

    QPointF Offset() const { return offset_; }
    QSize   TextureSize() const { return texture_; }
    void    SetTextureSize(const QSize& size);
    QSizeF  DrawnSize() const { return drawn_; }

signals:
    void offsetChanged();
    void textureSizeChanged();
    void drawnSizeChanged();

protected:
    void itemChange(ItemChange change, const ItemChangeData& value) override;

private:
    void Update();

    DevicePixelSnap snap_;
    QSize           texture_;
    QPointF         offset_;
    QSizeF          drawn_;
};
