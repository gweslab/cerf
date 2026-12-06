#pragma once

#include "manager_qml_engine.h"

#include <cerfcore/core/service.h>

#include <QObject>
#include <QString>
#include <QVariant>
#include <QVariantList>
#include <QtQml/qqmlregistration.h>

class GaColorSchemeCatalog : public QObject, public cerfcore::Service {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

public:
    explicit GaColorSchemeCatalog(cerfcore::CerfEmulator& emu) : cerfcore::Service(emu) {}
    static GaColorSchemeCatalog* create(QQmlEngine* qml, QJSEngine*) {
        return ManagerQmlEngine::Singleton<GaColorSchemeCatalog>(qml);
    }

    Q_INVOKABLE QVariantList Choices() const;
    Q_INVOKABLE QVariant     ChoiceOf(const QVariant& colors) const;
    Q_INVOKABLE QString      Label(const QVariant& choice) const;
    Q_INVOKABLE QVariant     ColorsOf(const QVariant& choice) const;
};
