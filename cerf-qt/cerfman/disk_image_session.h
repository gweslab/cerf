#pragma once

#include "manager_qml_engine.h"

#include <cerfcore/core/service.h>
#include <cerfcore/storage/disk_image_jobs.h>
#include <cerfcore/storage/disk_image_tree.h>

#include <QObject>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>
#include <QWindow>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <memory>
#include <string>

namespace cerfcore {
class MachineSocket;
}

class DiskImageSession : public QObject, public cerfcore::Service {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(bool active READ Active NOTIFY sessionChanged)
    Q_PROPERTY(QString imagePath READ ImagePath NOTIFY sessionChanged)
    Q_PROPERTY(QString imageName READ ImageName NOTIFY sessionChanged)
    Q_PROPERTY(bool dirty READ Dirty NOTIFY sessionChanged)
    Q_PROPERTY(bool held READ Held NOTIFY sessionChanged)
    Q_PROPERTY(QString fileSystem READ FileSystem WRITE SetFileSystem NOTIFY sessionChanged)
    Q_PROPERTY(int sizeMb READ SizeMb WRITE SetSizeMb NOTIFY sessionChanged)
    Q_PROPERTY(int minimumMb READ MinimumMb NOTIFY sessionChanged)
    Q_PROPERTY(int maximumMb READ MaximumMb NOTIFY sessionChanged)
    Q_PROPERTY(bool fits READ Fits NOTIFY sessionChanged)
    Q_PROPERTY(QString insertTarget READ InsertTarget NOTIFY targetChanged)
    Q_PROPERTY(bool busy READ Busy NOTIFY jobUpdated)
    Q_PROPERTY(int rootFolder READ RootFolder CONSTANT)

public:
    explicit DiskImageSession(cerfcore::CerfEmulator& emu) : cerfcore::Service(emu) {}
    static DiskImageSession* create(QQmlEngine* qml, QJSEngine*) {
        return ManagerQmlEngine::Singleton<DiskImageSession>(qml);
    }

    void OnReady() override;
    void OpenFor(cerfcore::MachineSocket& socket, const std::string& type_id, QWindow* owner,
                 const std::string& image);

    Q_INVOKABLE void         OpenWindow(QWindow* owner);
    Q_INVOKABLE QVariantList Recent() const;
    Q_INVOKABLE QString      OpenImage(const QString& path);
    Q_INVOKABLE QString      OpenPicked(const QUrl& url);
    Q_INVOKABLE QString      ResolveUnfinishedSave(const QString& path, bool restore);
    Q_INVOKABLE void         NewImage();
    Q_INVOKABLE void         CloseImage();
    Q_INVOKABLE QVariantList Entries(int folder) const;
    Q_INVOKABLE int          ParentOf(int id) const;
    Q_INVOKABLE QString      PathOf(int id) const;
    Q_INVOKABLE QStringList  Replaced(int folder, const QStringList& host_paths) const;
    Q_INVOKABLE QString      AddHost(int folder, const QStringList& host_paths);
    Q_INVOKABLE QString      NewFolder(int folder, const QString& name);
    Q_INVOKABLE QString      Rename(int id, const QString& name);
    Q_INVOKABLE QString      MoveTo(const QVariantList& ids, int folder);
    Q_INVOKABLE void         Remove(const QVariantList& ids);
    Q_INVOKABLE QString      Save();
    Q_INVOKABLE QString      SaveAs(const QUrl& url, bool insert);
    Q_INVOKABLE QString      Insert();
    Q_INVOKABLE QStringList  CopyOutReplaced(const QVariantList& ids, const QString& host_folder) const;
    Q_INVOKABLE QString      CopyOut(const QVariantList& ids, const QString& host_folder);
    Q_INVOKABLE void         Cancel();

    bool    Active() const { return tree_ != nullptr; }
    QString ImagePath() const { return QString::fromStdString(image_path_); }
    QString ImageName() const;
    bool    Dirty() const { return dirty_; }
    bool    Held() const { return held_; }
    QString FileSystem() const;
    void    SetFileSystem(const QString& fs);
    int     SizeMb() const { return size_mb_; }
    void    SetSizeMb(int mb);
    int     MinimumMb() const { return minimum_mb_; }
    int     MaximumMb() const;
    bool    Fits() const { return minimum_mb_ <= MaximumMb(); }
    QString InsertTarget() const;
    bool    Busy() const { return busy_; }
    int     RootFolder() const { return static_cast<int>(cerfcore::DiskImageTree::kRoot); }

signals:
    void sessionChanged();
    void targetChanged();
    void saveUnfinished(const QString& path, const QString& name);
    void inserted();
    void openRequested(const QString& path);
    void jobUpdated(const QVariantMap& job);

private:
    void     Changed();
    void     Measure();
    void     OnJob(const cerfcore::DiskImageJob& job);
    void     ShowWindow(QWindow* owner);
    bool     TargetHolds(const std::string& path) const;
    QString  StartSave(const std::string& target, bool insert, bool finishes);
    cerfcore::DiskImageCopyOut CopyOutOf(const QVariantList& ids, const QString& host_folder) const;
    uint64_t SaveBytes() const;

    std::shared_ptr<cerfcore::DiskImageTree> tree_;
    std::string                              image_path_;
    cerfcore::DiskFileSystem                 fs_            = cerfcore::DiskFileSystem::kFat16;
    int                                      size_mb_       = 0;
    int                                      minimum_mb_    = 0;
    bool                                     dirty_         = false;
    bool                                     held_          = false;
    bool                                     busy_          = false;
    uint64_t                                 own_job_       = 0;
    bool                                     save_finishes_ = false;
    cerfcore::MachineSocket*                 target_        = nullptr;
    std::string                              target_type_;
    std::string                              saved_kind_;
    uint64_t                                 target_max_bytes_ = 0;
};
