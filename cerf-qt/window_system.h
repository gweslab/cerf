#pragma once

#include <QObject>
#include <QtQml/qqmlregistration.h>

class WindowSystem : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(bool wayland READ IsWayland CONSTANT FINAL)

public:
    using QObject::QObject;

    static bool Wayland();
    bool        IsWayland() const { return Wayland(); }
};
