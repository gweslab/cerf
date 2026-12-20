#include "touch_layout.h"

#include <QJSEngine>
#include <QQmlEngine>

TouchLayout::TouchLayout(QQmlEngine& engine, bool active) : QObject(&engine), active_(active) {}

void TouchLayout::Install(QQmlEngine& engine, bool active) { new TouchLayout(engine, active); }

TouchLayout* TouchLayout::create(QQmlEngine* qml, QJSEngine*) {
    auto* layout = qml->findChild<TouchLayout*>(QString(), Qt::FindDirectChildrenOnly);
    QJSEngine::setObjectOwnership(layout, QJSEngine::CppOwnership);
    return layout;
}
