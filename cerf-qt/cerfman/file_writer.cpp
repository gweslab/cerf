#include "file_writer.h"

#include "host_error_text.h"

bool FileWriter::Open(QString& error) {
    if (file_.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Unbuffered)) return true;
    error = Failure();
    return false;
}

bool FileWriter::Write(const char* data, qint64 size, QString& error) {
    while (size > 0) {
        const qint64 written = file_.write(data, size);
        if (written <= 0) {
            error = Failure();
            return false;
        }
        data += written;
        size -= written;
    }
    return true;
}

bool FileWriter::Close(QString& error) {
    file_.close();
    if (file_.error() == QFileDevice::NoError) return true;
    error = Failure();
    return false;
}

QString FileWriter::Failure() const { return PathErrorText(file_.fileName(), file_.errorString()); }
