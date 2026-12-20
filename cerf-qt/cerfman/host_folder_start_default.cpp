#include "host_folder_start.h"

#include <QDir>

QString HostFolderStart() { return QDir::toNativeSeparators(QDir::homePath()); }
