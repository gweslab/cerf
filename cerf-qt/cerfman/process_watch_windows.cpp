#include "process_watch.h"

#include "../../uninstaller-win32/process_wait.h"

#include <QFileInfo>

bool WaitForProcessExit(uint32_t pid, int timeout_ms, QString& error) {
    std::wstring failure;
    if (process_wait::WaitForPidExit(pid, uint32_t(timeout_ms), failure)) return true;
    error = QString::fromStdWString(failure);
    return false;
}

bool ProcessImagePath(uint32_t pid, QString& path) {
    std::wstring image;
    if (!process_wait::ImagePath(pid, image)) return false;
    path = QFileInfo(QString::fromStdWString(image)).canonicalFilePath();
    return !path.isEmpty();
}
