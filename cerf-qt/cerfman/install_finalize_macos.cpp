#include "install_finalize.h"

#include "filesystem_path.h"

#include "../former_product_name_text.h"

#include <QDir>

void FinalizeInstall(const QString& install_dir, const QStringList& entries_before, const QString&,
                     const InstallOptions&, const InstallRetryGate& gate) {
    const QString name = QStringLiteral(CERF_FORMER_PRODUCT_NAME ".app");
    if (entries_before.contains(name)) return;
    gate.Run(QStringLiteral("Remove failed"), QStringLiteral("Removing %1").arg(name),
             QStringLiteral("%1 not removed").arg(name),
             [&](QString& error) { return RemoveEntry(PathOf(QDir(install_dir).filePath(name)), error); });
}
