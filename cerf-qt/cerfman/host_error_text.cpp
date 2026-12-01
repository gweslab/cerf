#include "host_error_text.h"

#include <cerfcore/platform/host_error.h>

#include <QDir>

QString HostErrorText(uint32_t code) { return QString::fromStdString(cerfcore::host_platform::ErrorText(code)); }

QString PathErrorText(const QString& path, const QString& cause) {
    return QStringLiteral("%1: %2").arg(QDir::toNativeSeparators(path), cause);
}

QString HostPathErrorText(const QString& path, uint32_t code) { return PathErrorText(path, HostErrorText(code)); }
