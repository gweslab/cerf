#include "host_folder_browser.h"

#include "byte_size_text.h"
#include "file_access.h"
#include "host_folder_start.h"
#include "../recent_disk_images.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/cerf_paths.h>
#include <cerfcore/platform/host_directory_entries.h>

#include <QDir>
#include <QFileInfo>
#include <QVariantMap>

#include <algorithm>
#include <vector>

REGISTER_SERVICE(HostFolderBrowser);

namespace {

QVariantMap EntryMap(const cerfcore::host_platform::HostDirectoryEntry& entry) {
    return {{QStringLiteral("path"), QString::fromStdString(entry.path)},
            {QStringLiteral("name"), QString::fromStdString(entry.name)},
            {QStringLiteral("directory"), entry.directory},
            {QStringLiteral("sizeText"),
             entry.directory ? QString() : FormatSize(static_cast<qint64>(entry.size))}};
}

}

QString HostFolderBrowser::LastFolder() const {
    const std::string folder = emu_.Get<cerffrontend::RecentDiskImages>().HostFolder();
    return folder.empty() ? HostFolderStart() : QString::fromStdString(folder);
}

void HostFolderBrowser::RememberFolder(const QString& folder) {
    emu_.Get<cerffrontend::RecentDiskImages>().RememberHostFolder(folder.toStdString());
}

QVariantList HostFolderBrowser::Entries(const QString& folder) const {
    std::vector<cerfcore::host_platform::HostDirectoryEntry> entries;
    cerfcore::host_platform::ListHostDirectory(folder.toStdString(), entries);
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
        if (a.directory != b.directory) return a.directory;
        return QString::fromStdString(a.name).compare(QString::fromStdString(b.name), Qt::CaseInsensitive) < 0;
    });
    QVariantList out;
    for (const auto& entry : entries) out.push_back(EntryMap(entry));
    return out;
}

QString HostFolderBrowser::ParentOf(const QString& folder) const {
    if (folder.isEmpty() || cerfcore::IsHostDocumentPath(folder.toStdString())) return QString();
    const QFileInfo info(folder);
    QDir            parent = info.dir();
    if (info.isRoot() || parent.absolutePath() == info.absoluteFilePath()) return QString();
    return QDir::toNativeSeparators(parent.absolutePath());
}

QString HostFolderBrowser::Adopt(const QUrl& url) const { return emu_.Get<FileAccess>().LocalPath(url); }
