#include "process_matching.h"

#include "process_watch.h"

#include <cerfcore/platform/host_error.h>

#include <libproc.h>
#include <unistd.h>

#include <cerrno>

bool ProcessesMatching(const std::function<bool(const QString& image)>& match, std::vector<uint32_t>& pids,
                       QString& error) {
    pids.clear();
    const int count = proc_listallpids(nullptr, 0);
    if (count <= 0) {
        error = QStringLiteral("cannot enumerate running processes (%1)")
                    .arg(QString::fromStdString(cerfcore::host_platform::ErrorText(uint32_t(errno))));
        return false;
    }
    std::vector<pid_t> all(size_t(count) + 64);
    const int          listed = proc_listallpids(all.data(), int(all.size() * sizeof(pid_t)));
    if (listed <= 0) {
        error = QStringLiteral("cannot enumerate running processes (%1)")
                    .arg(QString::fromStdString(cerfcore::host_platform::ErrorText(uint32_t(errno))));
        return false;
    }
    for (int i = 0; i < listed; ++i) {
        const pid_t pid = all[size_t(i)];
        if (pid <= 0 || pid == getpid()) continue;
        QString image;
        if (ProcessImagePath(uint32_t(pid), image) && match(image)) pids.push_back(uint32_t(pid));
    }
    return true;
}
