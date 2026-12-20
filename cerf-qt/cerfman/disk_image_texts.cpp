#include "disk_image_texts.h"

#include <cerfcore/platform/host_path_name.h>

#include <QCoreApplication>
#include <QStringList>

namespace {

QString Tr(const char* text) { return QCoreApplication::translate("DiskImages", text); }

QString Shown(const std::string& path) {
    return QString::fromStdString(cerfcore::host_platform::HostLocationName(path));
}

QString Listed(const std::vector<std::string>& paths) {
    QStringList lines;
    for (const std::string& path : paths) lines << Shown(path);
    return lines.join(QLatin1Char('\n'));
}

}

QString DiskImageTexts::JobFailure(const std::string& reason, const std::string& subject) const {
    const QString item = Shown(subject);
    if (reason == cerfcore::disk_image_reason::kTargetInUse)
        return Tr("%1 is in use by a running device. Save the image to another file.").arg(item);
    if (reason == cerfcore::disk_image_reason::kTargetSaving)
        return Tr("A save of %1 is running. Save again when it ends.").arg(item);
    if (reason == cerfcore::disk_image_reason::kTargetUnwritable) return Tr("CERF cannot write %1.").arg(item);
    if (reason == cerfcore::disk_image_reason::kSourceFailed)
        return Tr("CERF cannot read %1. It changed or went away after you added it.").arg(item);
    if (reason == cerfcore::disk_image_reason::kWriteFailed)
        return Tr("Writing %1 failed. The host disk can be full.").arg(item);
    if (reason == cerfcore::disk_image_reason::kCopyFailed) return Tr("CERF cannot copy %1 to the host.").arg(item);
    return Tr("The operation failed: %1 %2").arg(QString::fromStdString(reason), item);
}

QString DiskImageTexts::OpenFailure(cerfcore::DiskImageOpened::Status status, const std::string& path) const {
    const QString item = Shown(path);
    switch (status) {
        case cerfcore::DiskImageOpened::Status::kCannotOpen: return Tr("CERF cannot open %1.").arg(item);
        case cerfcore::DiskImageOpened::Status::kNotFat:
            return Tr("%1 holds no FAT file system that CERF can read.").arg(item);
        case cerfcore::DiskImageOpened::Status::kDamaged:
            return Tr("The FAT file system in %1 is damaged.").arg(item);
        case cerfcore::DiskImageOpened::Status::kSaveRunning:
            return Tr("A save of %1 is running. Open it when the save ends.").arg(item);
        case cerfcore::DiskImageOpened::Status::kSaveUnfinished:
        case cerfcore::DiskImageOpened::Status::kOpened: break;
    }
    return QString();
}

QString DiskImageTexts::UnfinishedSave(bool restore, const std::string& path) const {
    const QString item = Shown(path);
    return restore ? Tr("CERF cannot write the old image back into %1.").arg(item)
                   : Tr("CERF cannot delete the old copy of %1.").arg(item);
}

QString DiskImageTexts::Edit(cerfcore::DiskImageEdit edit, const QString& name) const {
    switch (edit) {
        case cerfcore::DiskImageEdit::kDone:        return QString();
        case cerfcore::DiskImageEdit::kInvalidName: return Tr("A FAT file system cannot store the name \"%1\".").arg(name);
        case cerfcore::DiskImageEdit::kNameTaken:   return Tr("\"%1\" already exists in this folder.").arg(name);
        case cerfcore::DiskImageEdit::kNotFound:    return Tr("\"%1\" no longer exists.").arg(name);
        case cerfcore::DiskImageEdit::kIntoItself:  return Tr("A folder cannot go into itself.");
        case cerfcore::DiskImageEdit::kNotFolder:   return Tr("\"%1\" is not a folder.").arg(name);
        case cerfcore::DiskImageEdit::kRoot:        return Tr("The root folder cannot change.");
    }
    return QString();
}

QString DiskImageTexts::Import(const cerfcore::DiskImageImport& report) const {
    QStringList parts;
    if (!report.invalid_names.empty())
        parts << Tr("A FAT file system cannot store these names:") + QLatin1Char('\n') + Listed(report.invalid_names);
    if (!report.too_large.empty())
        parts << Tr("FAT files cannot be 4 GB or larger:") + QLatin1Char('\n') + Listed(report.too_large);
    if (!report.unreadable.empty())
        parts << Tr("CERF cannot read these items:") + QLatin1Char('\n') + Listed(report.unreadable);
    return parts.join(QStringLiteral("\n\n"));
}

QString DiskImageTexts::Start(cerfcore::DiskImageStart start) const {
    switch (start) {
        case cerfcore::DiskImageStart::kStarted:    return QString();
        case cerfcore::DiskImageStart::kBusy:       return Tr("Another disk image operation is running.");
        case cerfcore::DiskImageStart::kInvalid:    return Tr("The operation has nothing to do.");
        case cerfcore::DiskImageStart::kDoesNotFit:
            return Tr("The files do not fit an image of this size and file system.");
        case cerfcore::DiskImageStart::kSaveUnfinished:
            return Tr("The last save of this image did not finish. Open the image to restore it.");
    }
    return QString();
}
