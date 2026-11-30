#include "process_search.h"

#include "path_containment.h"
#include "process_matching.h"

#include <QFileInfo>

bool ProcessesRunningImage(const QString& executable_path, std::vector<uint32_t>& pids, QString& error) {
    const QString wanted = QFileInfo(executable_path).canonicalFilePath();
    return ProcessesMatching([&](const QString& image) { return image == wanted; }, pids, error);
}

bool ProcessesRunningFrom(const QString& directory, std::vector<uint32_t>& pids, QString& error) {
    const QString root = QFileInfo(directory).canonicalFilePath();
    if (root.isEmpty()) {
        pids.clear();
        return true;
    }
    return ProcessesMatching([&](const QString& image) { return PathBelow(root, image); }, pids, error);
}
