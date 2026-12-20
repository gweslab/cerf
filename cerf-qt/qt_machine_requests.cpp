#include "cerfman/file_access.h"
#include "frontend_window.h"
#include "qt_emulator_window.h"
#include "qt_file_filters.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/service.h>
#include <cerfcore/host/machine_requests.h>

#include <QMetaObject>
#include <QPointer>
#include <QStringList>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace cerffrontend {

namespace {

class QtMachineRequests : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override {
        auto& requests = emu_.Get<cerfcore::MachineRequests>();
        requests.Subscribe([this](const cerfcore::MachineRequest& request) {
            emu_.Get<FrontendWindow>().RunOnUiThread([this, request] { Answer(request); });
        });
        requests.SubscribeSettled([this](uint64_t serial) {
            emu_.Get<FrontendWindow>().RunOnUiThread([this, serial] { Withdraw(serial); });
        });
    }

private:
    void Answer(const cerfcore::MachineRequest& request) {
        auto& requests = emu_.Get<cerfcore::MachineRequests>();
        if (!requests.Pending(request.serial)) return;
        cerfcore::MachineReply reply;
        switch (request.kind) {
            case cerfcore::MachineRequestKind::kPath:
                reply.path      = Pick(request);
                reply.cancelled = reply.path.empty();
                break;
            case cerfcore::MachineRequestKind::kText:
                reply.text      = AskText(request);
                reply.cancelled = reply.text.empty();
                break;
        }
        dialogs_.erase(request.serial);
        if (!requests.Pending(request.serial)) return;
        requests.Reply(request.serial, reply);
    }

    void Withdraw(uint64_t serial) {
        const auto open = dialogs_.find(serial);
        if (open == dialogs_.end() || !open->second) return;
        QMetaObject::invokeMethod(open->second.data(), "close");
    }

    QVariant RunRequestDialog(uint64_t serial, const QString& type_name, const QVariantMap& properties) {
        return emu_.Get<QtEmulatorWindow>().RunDialog(type_name, properties,
                                                      [this, serial](QObject* dialog) { dialogs_[serial] = dialog; });
    }

    std::string Pick(const cerfcore::MachineRequest& request) {
        QString     title = QStringLiteral("Choose file");
        QStringList filters;
        if (request.id == "sec_package") title = QStringLiteral("Choose SYNC 2 update package");
        if (request.id == "dell_axim_image") title = QStringLiteral("Choose Dell Axim ROM image");
        if (!request.extensions.empty()) {
            QStringList patterns;
            for (const std::string& ext : request.extensions) patterns << QStringLiteral("*.") + QString::fromStdString(ext);
            QString kind = QStringLiteral("Files");
            if (request.id == "sec_package") kind = QStringLiteral("SYNC 2 update packages");
            if (request.id == "dell_axim_image") kind = QStringLiteral("Dell Axim ROM images");
            filters << NameFilter(kind, patterns);
        }
        filters << AllFilesNameFilter();
        const QVariant result = RunRequestDialog(request.serial, QStringLiteral("EmulatorFileDialog"),
                                                 QVariantMap{{QStringLiteral("title"), title},
                                                             {QStringLiteral("nameFilters"), filters},
                                                             {QStringLiteral("multiple"), false}});
        const QVariantList urls = result.toList();
        if (urls.isEmpty()) return {};
        return emu_.Get<FileAccess>().LocalPath(QUrl(urls.front().toString())).toStdString();
    }

    std::string AskText(const cerfcore::MachineRequest& request) {
        QString title  = QStringLiteral("Serial port");
        QString prompt = QStringLiteral("Value:");
        if (request.id == "serial_tcp_listen") {
            title  = QStringLiteral("TCP server");
            prompt = QStringLiteral("Listen for a client on this address and port:");
        } else if (request.id == "serial_tcp_connect") {
            title  = QStringLiteral("TCP client");
            prompt = QStringLiteral("Connect to the server at this address and port:");
        } else if (request.id == "usbip_tcp_listen") {
            title  = QStringLiteral("USB/IP server");
            prompt = QStringLiteral("Listen for a USB/IP client on this address and port:");
        } else if (request.id == "serial_pipe") {
            title  = QStringLiteral("Pipe");
            prompt = QStringLiteral("Pipe name or path:");
        }
        const QVariant result =
            RunRequestDialog(request.serial, QStringLiteral("TextPromptDialog"),
                             QVariantMap{{QStringLiteral("title"), title},
                                         {QStringLiteral("prompt"), prompt},
                                         {QStringLiteral("value"), QString::fromStdString(request.recommended_text)}});
        return result.toString().toStdString();
    }

    std::map<uint64_t, QPointer<QObject>> dialogs_;
};

}

REGISTER_SERVICE(QtMachineRequests);

}
