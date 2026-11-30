#include "process_search.h"

#include "../../uninstaller-win32/process_wait.h"

#include <QDir>

bool ProcessesRunningImage(const QString& executable_path, std::vector<uint32_t>& pids, QString& error) {
    std::wstring failure;
    if (process_wait::ProcessesRunningImage(QDir::toNativeSeparators(executable_path).toStdWString(), pids, failure))
        return true;
    error = QString::fromStdWString(failure);
    return false;
}

bool ProcessesRunningFrom(const QString& directory, std::vector<uint32_t>& pids, QString& error) {
    std::wstring failure;
    if (process_wait::ProcessesRunningFrom(QDir::toNativeSeparators(directory).toStdWString(), pids, failure))
        return true;
    error = QString::fromStdWString(failure);
    return false;
}
