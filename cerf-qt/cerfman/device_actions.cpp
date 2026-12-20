#include "device_actions.h"

#include "bundle_installer.h"
#include "byte_size_text.h"
#include "device_directory.h"
#include "device_meta.h"
#include "device_run_state.h"
#include "emulator_launcher.h"
#include "filesystem_path.h"
#include "flow_reply.h"
#include "local_manifest_store.h"
#include "manager_operations.h"
#include "starting_devices.h"

#include <cerfcore/core/cerf_config.h>
#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/log.h>
#include <cerfcore/state/state_image_format.h>
#include "../layout_option.h"
#include "../main_config.h"
#include "../saved_state_preview.h"

#include <QDir>
#include <QFileInfo>
#include <QStringList>

REGISTER_SERVICE(DeviceActions);

bool DeviceActions::VerboseLogs() const { return cerfcore::Log::GetEnabled() == cerfcore::Log::MASK_ALL; }

void DeviceActions::SetVerboseLogs(bool verbose) {
    if (verbose == VerboseLogs()) return;
    cerfcore::Log::SetEnabled(verbose ? cerfcore::Log::MASK_ALL : cerfcore::Log::MASK_PRODUCTION_DEFAULT);
    emit verboseLogsChanged();
}

bool DeviceActions::Running(const QString& name) const {
    return ReadRunningStatus(LocalManifestStore::DevicePath(name)).has_value() ||
           emu_.Get<StartingDevices>().Pending(name);
}

bool DeviceActions::HasSavedState(const QString& name) const {
    return ReadSavedState(LocalManifestStore::DevicePath(name)).has_value();
}

QVariantList DeviceActions::SavedStates(const QString& name) const {
    QVariantList out;
    for (const SavedStateInfo& state : ReadSavedStates(LocalManifestStore::DevicePath(name))) {
        out.append(QVariantMap{{QStringLiteral("file"), state.file},
                               {QStringLiteral("crash"), state.crash},
                               {QStringLiteral("label"), SavedStateCaption(state)},
                               {QStringLiteral("when"), SavedStateTime(state)},
                               {QStringLiteral("size"), FormatSize(state.size)},
                               {QStringLiteral("details"), SavedStateDetails(state)}});
    }
    return out;
}

QString DeviceActions::ResumeBoot() const { return QString::fromLatin1(cerfcore::kBootResume); }

QString DeviceActions::WarmBoot() const { return QString::fromLatin1(cerfcore::kBootWarm); }

QString DeviceActions::ColdBoot() const { return QString::fromLatin1(cerfcore::kBootCold); }

QVariantMap DeviceActions::Launch(const QString& name, const QString& boot, const QString& state, bool confirmed) {
    if (emu_.Get<StartingDevices>().Pending(name)) return {};
    QStringList args{QString::fromLatin1(cerffrontend::kArgDevice) + name};
    if (VerboseLogs())
        args.append(QString::fromLatin1(cerffrontend::kArgLog) + QString::fromLatin1(cerfcore::Log::kAllCategories));
    const bool crash = state == QString::fromLatin1(cerfcore::kCrashStateFile);
    const char* automatic = crash ? cerfcore::kBootWarm : cerfcore::kBootResume;
    args.append(QString::fromLatin1(cerfcore::kArgBoot) + (boot.isEmpty() ? QString::fromLatin1(automatic) : boot));
    if (!state.isEmpty()) args.append(QString::fromLatin1(cerfcore::kArgStatePath) + state);
    if (const std::optional<bool> touch = cerffrontend::TouchLayoutArgument(emu_.Argc(), emu_.Argv()))
        args.append(QString::fromLatin1(cerffrontend::kArgLayout) +
                    QString::fromLatin1(*touch ? cerffrontend::kLayoutTouch : cerffrontend::kLayoutDesktop));
    return emu_.Get<EmulatorLauncher>().Launch(name, args, confirmed);
}

QVariantMap DeviceActions::RefuseRunning(const QString& name) const {
    if (!Running(name)) return {};
    return FlowError(QStringLiteral("Device is running"),
                     QStringLiteral("%1 is running. Close it and try again.").arg(DisplayName(name)));
}

QVariantMap DeviceActions::DiscardSavedState(const QString& name, const QString& state) {
    if (QVariantMap refusal = RefuseRunning(name); !refusal.isEmpty()) return refusal;
    const QString path = LocalManifestStore::DevicePath(name);
    QStringList   files{state};
    const QString saved = QString::fromLatin1(cerfcore::kDefaultStateFile);
    if (state == saved || !QFileInfo(QDir(path).filePath(saved)).isFile())
        files.append(QString::fromLatin1(cerffrontend::kSavedStatePreviewFile));
    for (const QString& file : files) {
        QString error;
        if (!RemoveEntry(PathOf(QDir(path).filePath(file)), error))
            return FlowError(QStringLiteral("Delete failed"),
                             QStringLiteral("Could not delete the saved state:\n%1").arg(error));
    }
    return {};
}

QVariantMap DeviceActions::Remove(const QString& name) {
    if (QVariantMap refusal = RefuseRunning(name); !refusal.isEmpty()) return refusal;
    emu_.Get<ManagerOperations>().RunDeletion(name, emu_.Get<BundleInstaller>().Delete(name));
    return {};
}

QString DeviceActions::Directory(const QString& name) const { return LocalManifestStore::DevicePath(name); }

QString DeviceActions::DisplayName(const QString& name) const {
    return DeviceDirectory(LocalManifestStore::DevicePath(name)).ReadMeta().meta.DisplayNameOr(name);
}

QString DeviceActions::RelativePath(const QString& name) const { return LocalManifestStore::RelativeDevicePath(name); }

QString DeviceActions::Rename(const QString& name, const QString& display_name) {
    QString error;
    if (!DeviceDirectory(LocalManifestStore::DevicePath(name)).WriteUserName(display_name.trimmed(), error))
        return error;
    emit emu_.Get<ManagerOperations>().devicesChanged();
    return QString();
}
