#pragma once

#include "manager_qml_engine.h"

#include <cerfcore/core/service.h>

#include <QObject>
#include <QString>
#include <QUrl>
#include <QVariantList>
#include <QtQml/qqmlregistration.h>

class HostFolderBrowser : public QObject, public cerfcore::Service {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

public:
    explicit HostFolderBrowser(cerfcore::CerfEmulator& emu) : cerfcore::Service(emu) {}
    static HostFolderBrowser* create(QQmlEngine* qml, QJSEngine*) {
        return ManagerQmlEngine::Singleton<HostFolderBrowser>(qml);
    }

    Q_INVOKABLE QString      LastFolder() const;
    Q_INVOKABLE void         RememberFolder(const QString& folder);
    Q_INVOKABLE QVariantList Entries(const QString& folder) const;
    Q_INVOKABLE QString      ParentOf(const QString& folder) const;
    Q_INVOKABLE QString      Adopt(const QUrl& url) const;
};
