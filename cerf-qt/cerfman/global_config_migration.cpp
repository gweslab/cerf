#include "global_config_migration.h"

#include "../install_root_files.h"
#include "../recent_disk_images.h"

#include <cerfcore/core/config_json.h>

#include <QDir>

#include <array>
#include <utility>
#include <vector>

namespace {

using cerffrontend::RecentDiskImages;

constexpr std::array<std::pair<const char*, const char*>, 2> kOldDiskImages = {{
    {cerffrontend::kOldCfImageName, "cf"},
    {cerffrontend::kOldSdImageName, "sd_card"},
}};

std::vector<RecentDiskImages::Entry> OldDiskImages(const QDir& root) {
    std::vector<RecentDiskImages::Entry> found;
    for (const auto& [name, kind] : kOldDiskImages) {
        const std::string path = QDir::toNativeSeparators(root.filePath(QString::fromLatin1(name))).toStdString();
        if (RecentDiskImages::IsImageFile(path)) found.push_back({path, kind});
    }
    return found;
}

}

bool MigrateGlobalConfig(const QString& install_root, QString& error) {
    const QDir                                 root(install_root);
    const std::vector<RecentDiskImages::Entry> old_images = OldDiskImages(root);
    if (old_images.empty()) return true;
    const QString config = root.filePath(QString::fromLatin1(cerffrontend::kGlobalConfigFileName));
    std::string   message;
    if (cerfcore::CfgUpdateJsonFile(
            config.toStdString(),
            [&](nlohmann::ordered_json& installed) {
                if (!installed.contains(RecentDiskImages::ListKey()))
                    installed[RecentDiskImages::ListKey()] = RecentDiskImages::ListJson(old_images);
            },
            cerfcore::CfgEmptyObject::kWrite, message))
        return true;
    error = QString::fromStdString(message);
    return false;
}
