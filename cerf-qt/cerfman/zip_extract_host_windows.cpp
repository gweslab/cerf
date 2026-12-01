#include "zip_extract_host.h"

QString HostEntryName(const QString& name) {
    QString host = name;
    host.replace(QLatin1Char('\\'), QLatin1Char('/'));
    return host;
}

bool HostExtractsLinks() { return false; }

bool FinishUnixEntries(const QString&, const std::vector<ZipModeEntry>&, const std::vector<ZipLinkEntry>&,
                       QString&) {
    return true;
}
