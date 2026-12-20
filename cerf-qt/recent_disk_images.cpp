#include "recent_disk_images.h"

#include "frontend_config.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/platform/host_directory_entries.h>

#include <algorithm>
#include <utility>

namespace cerffrontend {

REGISTER_SERVICE(RecentDiskImages);

namespace {

using json = nlohmann::ordered_json;

constexpr char kSection[]    = "disk_images";
constexpr char kRecent[]     = "recent";
constexpr char kHostFolder[] = "host_folder";
constexpr char kPath[]       = "path";
constexpr char kKind[]       = "kind";

FrontendConfig::Key KeyOf(const char* name) { return FrontendConfig::Key() / kSection / name; }

}

json::json_pointer RecentDiskImages::ListKey() { return KeyOf(kRecent); }

std::vector<RecentDiskImages::Entry> RecentDiskImages::ParseList(const json& list) {
    std::vector<Entry> entries;
    for (const json& item : list)
        if (item.is_object()) entries.push_back(Entry{item.value(kPath, ""), item.value(kKind, "")});
    return entries;
}

json RecentDiskImages::ListJson(const std::vector<Entry>& entries) {
    json list = json::array();
    for (const Entry& entry : entries) {
        json item{{kPath, entry.path}};
        if (!entry.kind.empty()) item[kKind] = entry.kind;
        list.push_back(std::move(item));
    }
    return list;
}

bool RecentDiskImages::IsImageFile(const std::string& path) {
    cerfcore::host_platform::HostDirectoryEntry entry;
    return cerfcore::host_platform::QueryHostEntry(path, entry) && !entry.directory;
}

std::vector<RecentDiskImages::Entry> RecentDiskImages::Stored() const {
    return ParseList(emu_.Get<FrontendConfig>().Read().at(ListKey()));
}

std::vector<RecentDiskImages::Entry> RecentDiskImages::Recent() const {
    std::vector<Entry> entries = Stored();
    const auto         missing = [](const Entry& e) { return !IsImageFile(e.path); };
    entries.erase(std::remove_if(entries.begin(), entries.end(), missing), entries.end());
    return entries;
}

std::vector<std::string> RecentDiskImages::RecentFor(const std::string& kind) const {
    std::vector<std::string> paths;
    for (const Entry& entry : Recent())
        if (entry.kind.empty() || entry.kind == kind) paths.push_back(entry.path);
    return paths;
}

void RecentDiskImages::Store(const std::vector<Entry>& recent) {
    const json  list   = ListJson(recent);
    auto&       config = emu_.Get<FrontendConfig>();
    std::string error;
    config.Write([&](json& root) { config.Assign(root, ListKey(), list); }, error);
}

void RecentDiskImages::Remember(const std::string& path, const std::string& kind) {
    std::vector<Entry> recent = Stored();
    const auto known = std::find_if(recent.begin(), recent.end(), [&](const Entry& e) { return e.path == path; });
    Entry      entry{path, kind.empty() && known != recent.end() ? known->kind : kind};
    if (known != recent.end()) recent.erase(known);
    recent.insert(recent.begin(), std::move(entry));
    if (recent.size() > kMaxRecent) recent.resize(kMaxRecent);
    Store(recent);
}

void RecentDiskImages::Forget(const std::string& path) {
    std::vector<Entry> recent = Stored();
    recent.erase(std::remove_if(recent.begin(), recent.end(), [&](const Entry& e) { return e.path == path; }),
                 recent.end());
    Store(recent);
}

std::string RecentDiskImages::HostFolder() const {
    const json folder = emu_.Get<FrontendConfig>().Read().at(KeyOf(kHostFolder));
    return folder.is_string() ? folder.get<std::string>() : std::string();
}

void RecentDiskImages::RememberHostFolder(const std::string& folder) {
    auto&       config = emu_.Get<FrontendConfig>();
    std::string error;
    config.Write([&](json& root) { config.Assign(root, KeyOf(kHostFolder), folder); }, error);
}

}
