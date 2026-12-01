#include "zip_open_host.h"

#include "host_error_text.h"

#include <QFile>

zip_t* OpenZipPath(const QString& path, int flags, QString& error) {
    int    code    = 0;
    zip_t* archive = zip_open(QFile::encodeName(path).constData(), flags, &code);
    if (archive != nullptr) return archive;
    zip_error_t failure;
    zip_error_init_with_code(&failure, code);
    error = PathErrorText(path, QString::fromUtf8(zip_error_strerror(&failure)));
    zip_error_fini(&failure);
    return nullptr;
}
