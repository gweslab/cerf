#include "disk_image_session.h"

#include "byte_size_text.h"
#include "disk_image_texts.h"
#include "file_access.h"
#include "manager_engine.h"
#include "window_registry.h"
#include "../CerfStyle/touch_platform.h"
#include "../recent_disk_images.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/machine_socket.h>
#include <cerfcore/platform/host_path_name.h>
#include <cerfcore/storage/disk_image_host_import.h>
#include <cerfcore/storage/disk_images.h>

#include <QMetaObject>
#include <QWindow>

#include <algorithm>
#include <variant>

REGISTER_SERVICE(DiskImageSession);

namespace {

constexpr char     kWindowKey[]  = "DiskImagesWindow";
constexpr uint64_t kMiB          = uint64_t{1} << 20;
constexpr char     kFat16Name[]  = "fat16";
constexpr char     kFat32Name[]  = "fat32";

int MbAbove(uint64_t bytes) { return static_cast<int>((bytes + kMiB - 1u) / kMiB); }

}

void DiskImageSession::OnReady() {
    emu_.Get<cerfcore::DiskImageJobs>().Subscribe([this](const cerfcore::DiskImageJob& job) {
        QMetaObject::invokeMethod(this, [this, job] { OnJob(job); }, Qt::QueuedConnection);
    });
}

void DiskImageSession::ShowWindow(QWindow* owner) {
    if (emu_.Get<WindowRegistry>().Raise(QString::fromLatin1(kWindowKey)) != nullptr) return;
    const bool  mobile = TouchPlatform::Active();
    QVariantMap properties{{QStringLiteral("transientParent"), QVariant::fromValue(owner)},
                           {QStringLiteral("mobile"), mobile}};
    if (mobile)
        properties.insert(QStringLiteral("visibility"), QVariant::fromValue(QWindow::Maximized));
    else
        properties.insert(QStringLiteral("visible"), true);
    QObject* opened = emu_.Get<ManagerEngine>().Open(QString::fromLatin1(kWindowKey), properties);
    emu_.Get<WindowRegistry>().Track(QString::fromLatin1(kWindowKey), qobject_cast<QWindow*>(opened));
}

void DiskImageSession::OpenFor(cerfcore::MachineSocket& socket, const std::string& type_id, QWindow* owner,
                               const std::string& image) {
    target_           = &socket;
    target_type_      = type_id;
    target_max_bytes_ = 0;
    for (const cerfcore::InsertableType& type : socket.Accepted())
        if (type.id == type_id)
            for (const cerfcore::InsertCommand& command : type.commands)
                if (command.image_path) target_max_bytes_ = command.maximum_bytes;
    emit targetChanged();
    Measure();
    ShowWindow(owner);
    if (!image.empty())
        QMetaObject::invokeMethod(
            this, [this, path = QString::fromStdString(image)] { emit openRequested(path); }, Qt::QueuedConnection);
}

void DiskImageSession::OpenWindow(QWindow* owner) {
    target_ = nullptr;
    target_type_.clear();
    target_max_bytes_ = 0;
    emit targetChanged();
    Measure();
    ShowWindow(owner);
}

QString DiskImageSession::InsertTarget() const {
    return target_ == nullptr ? QString() : QString::fromStdString(target_->ObjectName());
}

QVariantList DiskImageSession::Recent() const {
    QVariantList                  out;
    auto&                         recents = emu_.Get<cerffrontend::RecentDiskImages>();
    std::vector<std::string>      paths   = recents.RecentFor(target_type_);
    if (target_ == nullptr) {
        paths.clear();
        for (const cerffrontend::RecentDiskImages::Entry& entry : recents.Recent()) paths.push_back(entry.path);
    }
    for (const std::string& path : paths)
        out.push_back(QVariantMap{{QStringLiteral("path"), QString::fromStdString(path)},
                                  {QStringLiteral("name"),
                                   QString::fromStdString(cerfcore::host_platform::HostPathDisplayName(path))}});
    return out;
}

QString DiskImageSession::ImageName() const {
    if (image_path_.empty()) return QString();
    return QString::fromStdString(cerfcore::host_platform::HostPathDisplayName(image_path_));
}

bool DiskImageSession::TargetHolds(const std::string& path) const {
    if (target_ == nullptr) return false;
    const std::optional<cerfcore::InsertedItem> inserted = target_->Inserted();
    if (!inserted) return false;
    const auto* storage = std::get_if<cerfcore::StorageCardFacts>(&inserted->facts);
    return storage != nullptr && storage->image_path == path;
}

QString DiskImageSession::OpenImage(const QString& path) {
    const std::string               file   = path.toStdString();
    const cerfcore::DiskImageOpened opened = emu_.Get<cerfcore::DiskImages>().Open(file);
    if (opened.status == cerfcore::DiskImageOpened::Status::kSaveUnfinished) {
        emit saveUnfinished(path, QString::fromStdString(cerfcore::host_platform::HostPathDisplayName(file)));
        return QString();
    }
    if (opened.status != cerfcore::DiskImageOpened::Status::kOpened) {
        if (opened.status == cerfcore::DiskImageOpened::Status::kCannotOpen)
            emu_.Get<cerffrontend::RecentDiskImages>().Forget(file);
        return DiskImageTexts().OpenFailure(opened.status, file);
    }
    tree_       = opened.tree;
    image_path_ = file;
    fs_         = opened.file_system == cerfcore::DiskFileSystem::kFat32 ? cerfcore::DiskFileSystem::kFat32
                                                                         : cerfcore::DiskFileSystem::kFat16;
    size_mb_    = static_cast<int>(opened.bytes / kMiB);
    held_       = opened.held && !TargetHolds(file);
    dirty_      = false;
    emu_.Get<cerffrontend::RecentDiskImages>().Remember(file, std::string());
    Measure();
    return QString();
}

QString DiskImageSession::ResolveUnfinishedSave(const QString& path, bool restore) {
    const std::string file   = path.toStdString();
    const auto&       images = emu_.Get<cerfcore::DiskImages>();
    if (!(restore ? images.RestoreUnfinishedSave(file) : images.DiscardUnfinishedSave(file)))
        return DiskImageTexts().UnfinishedSave(restore, file);
    return OpenImage(path);
}

QString DiskImageSession::OpenPicked(const QUrl& url) {
    const QString path = emu_.Get<FileAccess>().LocalPath(url);
    return path.isEmpty() ? QString() : OpenImage(path);
}

void DiskImageSession::NewImage() {
    tree_ = std::make_shared<cerfcore::DiskImageTree>();
    image_path_.clear();
    fs_      = cerfcore::DiskFileSystem::kFat16;
    size_mb_ = 0;
    held_    = false;
    dirty_   = true;
    Measure();
}

void DiskImageSession::CloseImage() {
    tree_.reset();
    image_path_.clear();
    dirty_ = false;
    held_  = false;
    emit sessionChanged();
}

QString DiskImageSession::FileSystem() const {
    return QString::fromLatin1(fs_ == cerfcore::DiskFileSystem::kFat32 ? kFat32Name : kFat16Name);
}

void DiskImageSession::SetFileSystem(const QString& fs) {
    const cerfcore::DiskFileSystem picked =
        fs == QLatin1String(kFat32Name) ? cerfcore::DiskFileSystem::kFat32 : cerfcore::DiskFileSystem::kFat16;
    if (picked == fs_) return;
    fs_    = picked;
    dirty_ = true;
    Measure();
}

void DiskImageSession::SetSizeMb(int mb) {
    const int fitted = std::clamp(mb, minimum_mb_, std::max(minimum_mb_, MaximumMb()));
    if (fitted == size_mb_) return;
    size_mb_ = fitted;
    dirty_   = true;
    emit sessionChanged();
}

int DiskImageSession::MaximumMb() const {
    const uint64_t limit = target_max_bytes_ != 0u ? target_max_bytes_ : UINT64_MAX;
    return static_cast<int>(emu_.Get<cerfcore::DiskImages>().MaximumBytes(fs_, limit) / kMiB);
}

void DiskImageSession::Measure() {
    if (tree_) {
        const uint64_t minimum = emu_.Get<cerfcore::DiskImages>().MinimumBytes(*tree_, fs_);
        minimum_mb_            = minimum == 0u ? MaximumMb() + 1 : MbAbove(minimum);
        size_mb_               = std::max(size_mb_, minimum_mb_);
    }
    emit sessionChanged();
}

void DiskImageSession::Changed() {
    dirty_ = true;
    Measure();
}

QVariantList DiskImageSession::Entries(int folder) const {
    QVariantList out;
    if (!tree_) return out;
    std::vector<uint32_t> ids = tree_->Children(static_cast<uint32_t>(folder));
    std::sort(ids.begin(), ids.end(), [this](uint32_t a, uint32_t b) {
        const cerfcore::DiskImageNode& na = *tree_->Node(a);
        const cerfcore::DiskImageNode& nb = *tree_->Node(b);
        if (na.directory != nb.directory) return na.directory;
        return QString::fromStdString(na.name).compare(QString::fromStdString(nb.name), Qt::CaseInsensitive) < 0;
    });
    for (const uint32_t id : ids) {
        const cerfcore::DiskImageNode& node = *tree_->Node(id);
        out.push_back(QVariantMap{{QStringLiteral("id"), static_cast<int>(id)},
                                  {QStringLiteral("name"), QString::fromStdString(node.name)},
                                  {QStringLiteral("directory"), node.directory},
                                  {QStringLiteral("sizeText"),
                                   node.directory ? QString() : FormatSize(static_cast<qint64>(node.size))}});
    }
    return out;
}

int DiskImageSession::ParentOf(int id) const {
    const cerfcore::DiskImageNode* node = tree_ ? tree_->Node(static_cast<uint32_t>(id)) : nullptr;
    return node == nullptr || node->id == cerfcore::DiskImageTree::kRoot ? 0 : static_cast<int>(node->parent);
}

QString DiskImageSession::PathOf(int id) const {
    return tree_ ? QString::fromStdString(tree_->PathOf(static_cast<uint32_t>(id))) : QString();
}

QStringList DiskImageSession::Replaced(int folder, const QStringList& host_paths) const {
    std::vector<std::string> paths;
    for (const QString& path : host_paths) paths.push_back(path.toStdString());
    QStringList names;
    for (const std::string& name :
         cerfcore::DiskImageHostImport().Replaced(*tree_, static_cast<uint32_t>(folder), paths))
        names << QString::fromStdString(name);
    return names;
}

QString DiskImageSession::AddHost(int folder, const QStringList& host_paths) {
    std::vector<std::string> paths;
    for (const QString& path : host_paths) paths.push_back(path.toStdString());
    const cerfcore::DiskImageImport report =
        cerfcore::DiskImageHostImport().Import(*tree_, static_cast<uint32_t>(folder), paths);
    if (report.added != 0u) Changed();
    return DiskImageTexts().Import(report);
}

QString DiskImageSession::NewFolder(int folder, const QString& name) {
    uint32_t                      created = 0;
    const cerfcore::DiskImageEdit edit =
        tree_->AddFolder(static_cast<uint32_t>(folder), name.toStdString(), cerfcore::DiskImageTree::NowMs(), created);
    if (edit == cerfcore::DiskImageEdit::kDone) Changed();
    return DiskImageTexts().Edit(edit, name);
}

QString DiskImageSession::Rename(int id, const QString& name) {
    const cerfcore::DiskImageEdit edit = tree_->Rename(static_cast<uint32_t>(id), name.toStdString());
    if (edit == cerfcore::DiskImageEdit::kDone) Changed();
    return DiskImageTexts().Edit(edit, name);
}

QString DiskImageSession::MoveTo(const QVariantList& ids, int folder) {
    bool moved = false;
    for (const QVariant& id : ids) {
        const cerfcore::DiskImageEdit edit = tree_->Move(id.toUInt(), static_cast<uint32_t>(folder));
        if (edit != cerfcore::DiskImageEdit::kDone) {
            if (moved) Changed();
            return DiskImageTexts().Edit(edit, QString::fromStdString(tree_->Node(id.toUInt())->name));
        }
        moved = true;
    }
    if (moved) Changed();
    return QString();
}

void DiskImageSession::Remove(const QVariantList& ids) {
    for (const QVariant& id : ids) tree_->Remove(id.toUInt());
    Changed();
}

uint64_t DiskImageSession::SaveBytes() const {
    const auto&    images  = emu_.Get<cerfcore::DiskImages>();
    const uint64_t minimum = images.MinimumBytes(*tree_, fs_);
    return images.FittedBytes(std::max<uint64_t>(uint64_t(size_mb_) * kMiB, minimum));
}

QString DiskImageSession::StartSave(const std::string& target, bool insert, bool finishes) {
    cerfcore::DiskImageSave save;
    save.tree         = std::make_shared<const cerfcore::DiskImageTree>(*tree_);
    save.source_image = image_path_;
    save.target       = target;
    save.file_system  = fs_;
    save.bytes        = SaveBytes();
    if (insert && target_ != nullptr) {
        save.insert_into = target_;
        save.insert_type = target_type_;
    }
    const std::string kind  = save.insert_type;
    const QString     error =
        DiskImageTexts().Start(emu_.Get<cerfcore::DiskImageJobs>().StartSave(std::move(save), &own_job_));
    if (error.isEmpty()) {
        saved_kind_    = kind;
        save_finishes_ = finishes;
    }
    return error;
}

QString DiskImageSession::Save() { return StartSave(image_path_, TargetHolds(image_path_), false); }

QString DiskImageSession::SaveAs(const QUrl& url, bool insert) {
    const QString path = emu_.Get<FileAccess>().LocalPath(url);
    return path.isEmpty() ? QString() : StartSave(path.toStdString(), insert, insert);
}

QString DiskImageSession::Insert() {
    if (dirty_ || held_) return StartSave(image_path_, true, true);
    if (!TargetHolds(image_path_)) target_->Insert(target_type_, cerfcore::kInsertImageCommand, image_path_);
    emu_.Get<cerffrontend::RecentDiskImages>().Remember(image_path_, target_type_);
    emit inserted();
    return QString();
}

cerfcore::DiskImageCopyOut DiskImageSession::CopyOutOf(const QVariantList& ids, const QString& host_folder) const {
    cerfcore::DiskImageCopyOut copy;
    copy.tree         = std::make_shared<const cerfcore::DiskImageTree>(*tree_);
    copy.source_image = image_path_;
    copy.host_folder  = host_folder.toStdString();
    for (const QVariant& id : ids) copy.nodes.push_back(id.toUInt());
    return copy;
}

QStringList DiskImageSession::CopyOutReplaced(const QVariantList& ids, const QString& host_folder) const {
    QStringList names;
    for (const std::string& name :
         emu_.Get<cerfcore::DiskImageJobs>().CopyOutReplaces(CopyOutOf(ids, host_folder)))
        names << QString::fromStdString(name);
    return names;
}

QString DiskImageSession::CopyOut(const QVariantList& ids, const QString& host_folder) {
    return DiskImageTexts().Start(
        emu_.Get<cerfcore::DiskImageJobs>().StartCopyOut(CopyOutOf(ids, host_folder), &own_job_));
}

void DiskImageSession::Cancel() { emu_.Get<cerfcore::DiskImageJobs>().Cancel(); }

void DiskImageSession::OnJob(const cerfcore::DiskImageJob& job) {
    if (job.id != own_job_) return;
    busy_ = job.phase == cerfcore::DiskImageJob::Phase::kRunning;
    QVariantMap update{{QStringLiteral("save"), job.kind == cerfcore::DiskImageJob::Kind::kSave},
                       {QStringLiteral("running"), busy_},
                       {QStringLiteral("done"), job.phase == cerfcore::DiskImageJob::Phase::kDone},
                       {QStringLiteral("cancelled"), job.phase == cerfcore::DiskImageJob::Phase::kCancelled},
                       {QStringLiteral("doneBytes"), static_cast<qulonglong>(job.done_bytes)},
                       {QStringLiteral("totalBytes"), static_cast<qulonglong>(job.total_bytes)},
                       {QStringLiteral("error"), job.phase == cerfcore::DiskImageJob::Phase::kFailed
                                                     ? DiskImageTexts().JobFailure(job.reason, job.subject)
                                                     : QString()}};
    const bool saved =
        job.kind == cerfcore::DiskImageJob::Kind::kSave && job.phase == cerfcore::DiskImageJob::Phase::kDone;
    if (saved) {
        OpenImage(QString::fromStdString(job.target));
        if (!saved_kind_.empty()) emu_.Get<cerffrontend::RecentDiskImages>().Remember(job.target, saved_kind_);
    }
    emit jobUpdated(update);
    if (saved && save_finishes_) emit inserted();
}
