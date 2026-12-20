#pragma once

#include <cerfcore/core/service.h>

#include <nlohmann/json.hpp>

#include <cstddef>
#include <string>
#include <vector>

namespace cerffrontend {

class RecentDiskImages : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    static constexpr std::size_t kMaxRecent = 10;

    struct Entry {
        std::string path;
        std::string kind;
    };

    static nlohmann::ordered_json::json_pointer ListKey();
    static std::vector<Entry>                   ParseList(const nlohmann::ordered_json& list);
    static nlohmann::ordered_json               ListJson(const std::vector<Entry>& entries);
    static bool                                 IsImageFile(const std::string& path);

    std::vector<Entry>       Recent() const;
    std::vector<std::string> RecentFor(const std::string& kind) const;
    void                     Remember(const std::string& path, const std::string& kind);
    void                     Forget(const std::string& path);
    std::string              HostFolder() const;
    void                     RememberHostFolder(const std::string& folder);

private:
    std::vector<Entry> Stored() const;
    void               Store(const std::vector<Entry>& recent);
};

}
