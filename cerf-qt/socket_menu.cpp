#include "socket_menu.h"

#include "cerfman/disk_image_session.h"
#include "link_opener.h"
#include "password_gated_actions.h"
#include "qt_emulator_window.h"
#include "recent_disk_images.h"

#include <QQuickWindow>

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/host/user_alert.h>
#include <cerfcore/platform/host_path_name.h>

#include <cstdio>
#include <map>
#include <utility>
#include <variant>

namespace cerffrontend {

REGISTER_SERVICE(SocketMenu);

namespace {

constexpr char kActiveSyncUrl[]    = "https://cerf.cx/activesync";
constexpr char kGettingOnlineUrl[] = "https://cerf.cx/getting-online";

bool IsForward(const std::string& type_id) { return type_id == "forward"; }
bool IsModem(const std::string& type_id) { return type_id == "serial" || type_id == "modem"; }

bool ListsHostPorts(const cerfcore::InsertableType& type) {
    for (const cerfcore::InsertCommand& command : type.commands)
        if (command.id == "insert" && !command.arguments.empty()) return true;
    return false;
}

std::string LinkDetail(const std::string& name, const cerfcore::SerialLinkFacts& link) {
    switch (link.kind) {
        case cerfcore::SerialLinkKind::kHostPort:       return name + " -> host " + link.host_port;
        case cerfcore::SerialLinkKind::kTcpListen:      return name + " - listening on " + link.host_port;
        case cerfcore::SerialLinkKind::kTcpConnect:     return name + " -> " + link.host_port;
        case cerfcore::SerialLinkKind::kPipe:           return name + " - pipe " + link.host_port;
        case cerfcore::SerialLinkKind::kPseudoTerminal: return name + " - terminal " + link.host_port;
    }
    return name;
}

}

std::string SocketMenu::CommandLabel(const cerfcore::MachineSocket& socket, const cerfcore::InsertCommand& command,
                                     const cerfcore::InsertArgument* argument) const {
    if (command.id == "insert") return argument ? argument->name : "Insert";
    if (command.id == "tcp_listen") return "TCP server...";
    if (command.id == "tcp_connect") return "TCP client...";
    if (command.id == "pipe") return "Pipe...";
    if (command.id == "pty") return "Pseudo-terminal";
    if (command.id == "insert_bundled") {
        if (socket.ObjectKind() == cerfcore::MachineObjectKind::kMediaSocket) return argument->name;
        return "Insert - " + argument->name;
    }
    if (command.id == "choose_image") return "Choose image...";
    return command.id;
}

void SocketMenu::AppendImageCommand(cerfcore::MachineSocket& socket, const std::string& type_id,
                                    std::vector<MenuItem>& items) {
    const std::vector<std::string> recent = emu_.Get<RecentDiskImages>().RecentFor(type_id);
    std::map<std::string, int>     seen;
    for (const std::string& path : recent) ++seen[cerfcore::host_platform::HostPathDisplayName(path)];
    for (const std::string& path : recent) {
        const std::string name  = cerfcore::host_platform::HostPathDisplayName(path);
        const std::string label = seen[name] > 1 ? name + " (" + cerfcore::host_platform::HostLocationName(path) + ")"
                                                  : name;
        items.push_back(MenuItem::Action(label, [this, &socket, type_id, path, name] {
            emu_.Get<RecentDiskImages>().Remember(path, type_id);
            Insert(socket, type_id, cerfcore::kInsertImageCommand, path, name);
        }));
    }
    if (!recent.empty()) items.push_back(MenuItem{});
    items.push_back(MenuItem::Action("File system manager",
                                     [this, &socket, type_id] { OpenDiskImages(socket, type_id, {}); }));
}

void SocketMenu::OpenDiskImages(cerfcore::MachineSocket& socket, const std::string& type_id,
                                const std::string& image) {
    emu_.Get<PasswordGatedActions>().OpenCerfman([this, &socket, type_id, image] {
        emu_.Get<DiskImageSession>().OpenFor(socket, type_id, emu_.Get<QtEmulatorWindow>().Window(), image);
    });
}

bool SocketMenu::TakesImages(const cerfcore::MachineSocket& socket, const std::string& type_id) const {
    for (const cerfcore::InsertableType& type : socket.Accepted())
        if (type.id == type_id)
            for (const cerfcore::InsertCommand& command : type.commands)
                if (command.image_path) return true;
    return false;
}

void SocketMenu::Insert(cerfcore::MachineSocket& socket, const std::string& type_id, const std::string& command_id,
                        const std::string& argument, const std::string& item_name) {
    if (socket.Insert(type_id, command_id, argument) == cerfcore::InsertStatus::kAccepted) return;
    emu_.Get<cerfcore::UserAlert>().Post(cerfcore::AlertLevel::kWarning, socket.ObjectName(),
                                         item_name + " is no longer available.", [] {});
}

std::vector<MenuItem> SocketMenu::Commands(cerfcore::MachineSocket& socket, const cerfcore::InsertableType& type) {
    std::vector<MenuItem> items;
    for (const cerfcore::InsertCommand& command : type.commands) {
        if (command.image_path) {
            AppendImageCommand(socket, type.id, items);
            continue;
        }
        if (command.arguments.empty()) {
            items.push_back(MenuItem::Action(CommandLabel(socket, command, nullptr),
                                             [this, &socket, type_id = type.id, cmd = command.id, name = type.name] {
                                                 Insert(socket, type_id, cmd, {}, name);
                                             }));
            continue;
        }
        for (const cerfcore::InsertArgument& argument : command.arguments)
            items.push_back(MenuItem::Action(
                CommandLabel(socket, command, &argument),
                [this, &socket, type_id = type.id, cmd = command.id, arg = argument.id, name = argument.name] {
                    Insert(socket, type_id, cmd, arg, name);
                }));
    }
    return items;
}

void SocketMenu::AppendHints(const cerfcore::InsertableType& type, std::vector<MenuItem>& items) {
    std::vector<MenuItem> hints;
    if (type.id == "hpvga") hints.push_back(MenuItem::Info("Only HP devices include the driver"));
    if (IsForward(type.id)) {
        if (!ListsHostPorts(type)) hints.push_back(MenuItem::Info("   (no host serial ports found)"));
        hints.push_back(MenuItem::Action("Connecting to ActiveSync tutorial",
                                         [this] { emu_.Get<LinkOpener>().Open(kActiveSyncUrl); }));
    }
    if (IsModem(type.id))
        hints.push_back(MenuItem::Action("Getting online tutorial",
                                         [this] { emu_.Get<LinkOpener>().Open(kGettingOnlineUrl); }));
    if (hints.empty()) return;
    if (!items.empty()) items.push_back(MenuItem{});
    for (MenuItem& hint : hints) items.push_back(std::move(hint));
}

std::vector<MenuItem> SocketMenu::Entries(cerfcore::MachineSocket& socket) {
    const std::vector<cerfcore::InsertableType> types = socket.Accepted();
    std::vector<MenuItem>                       out;
    if (types.size() == 1) {
        out = Commands(socket, types.front());
        AppendHints(types.front(), out);
        return out;
    }
    for (const cerfcore::InsertableType& type : types) {
        std::vector<MenuItem> commands = Commands(socket, type);
        const bool            plain    = type.commands.size() == 1 && type.commands.front().id == "insert" &&
                                         type.commands.front().arguments.empty();
        std::vector<MenuItem> hinted;
        AppendHints(type, hinted);
        if (plain && hinted.empty()) {
            MenuItem item = std::move(commands.front());
            item.label    = type.name;
            out.push_back(std::move(item));
            continue;
        }
        AppendHints(type, commands);
        out.push_back(MenuItem::Submenu(type.name, std::move(commands)));
    }
    return out;
}

std::vector<MenuItem> SocketMenu::Build(cerfcore::MachineSocket& socket, const char* insert_label) {
    const std::optional<cerfcore::InsertedItem> inserted = socket.Inserted();
    std::vector<MenuItem>                       out;
    if (!inserted) {
        out.push_back(MenuItem::Submenu(insert_label, Entries(socket)));
        return out;
    }
    out.push_back(MenuItem::Info(inserted->name));
    out.push_back(MenuItem::Action("Eject", [&socket] { socket.Eject(); }));
    const auto* storage = std::get_if<cerfcore::StorageCardFacts>(&inserted->facts);
    if (storage != nullptr && !storage->image_path.empty() && TakesImages(socket, inserted->type_id))
        out.push_back(MenuItem::Action("Manage current disk",
                                       [this, &socket, type_id = inserted->type_id, image = storage->image_path] {
                                           OpenDiskImages(socket, type_id, image);
                                       }));
    out.push_back(MenuItem::Submenu("Eject and insert", Entries(socket)));
    if (const auto* net = std::get_if<cerfcore::NetworkCardFacts>(&inserted->facts)) {
        char mac[32];
        std::snprintf(mac, sizeof(mac), "MAC  %02X:%02X:%02X:%02X:%02X:%02X", net->mac[0], net->mac[1], net->mac[2],
                      net->mac[3], net->mac[4], net->mac[5]);
        out.push_back(MenuItem{});
        out.push_back(MenuItem::Info(mac));
    }
    return out;
}

std::string SocketMenu::Detail(const cerfcore::InsertedItem& item) const {
    if (const auto* storage = std::get_if<cerfcore::StorageCardFacts>(&item.facts)) {
        if (storage->capacity_bytes == 0) return item.name + " - image not found";
        return item.name + " - " + std::to_string(storage->capacity_bytes >> 20) + " MB";
    }
    if (const auto* net = std::get_if<cerfcore::NetworkCardFacts>(&item.facts)) {
        char text[48];
        std::snprintf(text, sizeof(text), "%s  %02X:%02X:%02X:%02X:%02X:%02X",
                      net->medium == cerfcore::NetworkMedium::kWifi ? "Wi-Fi" : "Ethernet", net->mac[0],
                      net->mac[1], net->mac[2], net->mac[3], net->mac[4], net->mac[5]);
        return text;
    }
    if (const auto* serial = std::get_if<cerfcore::SerialLinkFacts>(&item.facts))
        return LinkDetail(item.name, *serial);
    if (const auto* usbip = std::get_if<cerfcore::UsbIpLinkFacts>(&item.facts))
        return item.name + " - listening on " + usbip->address;
    return item.name;
}

}
