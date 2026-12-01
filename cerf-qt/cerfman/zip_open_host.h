#pragma once

#include <zip.h>

#include <QString>

zip_t* OpenZipPath(const QString& path, int flags, QString& error);
