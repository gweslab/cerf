#include "zip_open_host.h"

#include "host_error_text.h"

#include <QDir>

#include <string>

zip_t* OpenZipPath(const QString& path, int flags, QString& error) {
    zip_error_t failure;
    zip_error_init(&failure);
    const std::wstring wide    = QDir::toNativeSeparators(path).toStdWString();
    zip_source_t*      source  = zip_source_win32w_create(wide.c_str(), 0, -1, &failure);
    zip_t*             archive = source != nullptr ? zip_open_from_source(source, flags, &failure) : nullptr;
    if (archive == nullptr) {
        error = PathErrorText(path, QString::fromUtf8(zip_error_strerror(&failure)));
        if (source != nullptr) zip_source_free(source);
    }
    zip_error_fini(&failure);
    return archive;
}
