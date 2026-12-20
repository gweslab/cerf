#include "legacy_windows_host.h"

#include <QOperatingSystemVersion>

bool LegacyWindowsHost::Active() {
    return QOperatingSystemVersion::currentType() == QOperatingSystemVersion::Windows &&
           QOperatingSystemVersion::current() < QOperatingSystemVersion::Windows8;
}
