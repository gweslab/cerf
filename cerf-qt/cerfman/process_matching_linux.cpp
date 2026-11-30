#include "process_matching.h"

#include "filesystem_path.h"
#include "process_watch.h"

#include <QDir>

#include <unistd.h>

bool ProcessesMatching(const std::function<bool(const QString& image)>& match, std::vector<uint32_t>& pids,
                       QString& error) {
    pids.clear();
    const QDir proc(QStringLiteral("/proc"));
    if (!EntryExists(PathOf(proc.path()))) {
        error = QStringLiteral("cannot enumerate running processes (/proc is missing)");
        return false;
    }
    const QString self = QString::number(getpid());
    for (const QString& entry : proc.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool           numeric = false;
        const uint32_t pid     = entry.toUInt(&numeric);
        if (!numeric || entry == self) continue;
        QString image;
        if (ProcessImagePath(pid, image) && match(image)) pids.push_back(pid);
    }
    return true;
}
