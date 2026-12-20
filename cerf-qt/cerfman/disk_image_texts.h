#pragma once

#include <cerfcore/storage/disk_image_host_import.h>
#include <cerfcore/storage/disk_image_jobs.h>
#include <cerfcore/storage/disk_image_tree.h>
#include <cerfcore/storage/disk_images.h>

#include <QString>

#include <string>

class DiskImageTexts {
public:
    QString JobFailure(const std::string& reason, const std::string& subject) const;
    QString OpenFailure(cerfcore::DiskImageOpened::Status status, const std::string& path) const;
    QString Edit(cerfcore::DiskImageEdit edit, const QString& name) const;
    QString Import(const cerfcore::DiskImageImport& report) const;
    QString Start(cerfcore::DiskImageStart start) const;
    QString UnfinishedSave(bool restore, const std::string& path) const;
};
