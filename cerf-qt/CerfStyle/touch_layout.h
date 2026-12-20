#pragma once

#include <QObject>
#include <QtQml/qqmlregistration.h>

class QJSEngine;
class QQmlEngine;

class TouchLayout : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(bool active READ IsActive CONSTANT FINAL)

public:
    static void         Install(QQmlEngine& engine, bool active);
    static TouchLayout* create(QQmlEngine* qml, QJSEngine* js);

    bool IsActive() const { return active_; }

private:
    TouchLayout(QQmlEngine& engine, bool active);

    const bool active_;
};
