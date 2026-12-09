#include "automation_params.h"
#include "automation_server.h"

#include "../automation_option.h"
#include "../host_holds_release.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/service.h>
#include <cerfcore/host/character_keys.h>
#include <cerfcore/host/keyboard_router.h>
#include <cerfcore/host/machine_keyboard.h>
#include <cerfcore/host/machine_object_tree.h>
#include <cerfcore/host/virtual_key_names.h>

#include <QList>
#include <QString>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace cerffrontend {

namespace {

constexpr int64_t kLastVirtualKey = 0xFE;

struct KeyTarget {
    bool                     stock = false;
    std::vector<std::string> keyboard;
};

class AutomationKeyboardCommands : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    bool ShouldRegister() override { return AutomationRequested(emu_.Argc(), emu_.Argv()); }

    void OnReady() override {
        auto&                 server = emu_.Get<AutomationServer>();
        const AutomationParam key{"key", "int|string", true,
                                  "a Windows virtual-key code from 1 to 254, or its name such as VK_RETURN"};
        const AutomationParam stock{"stock", "bool", false,
                                    "true sends the key to the stock keyboard of the device"};
        const AutomationParam keyboard{"keyboard", "string[]", false,
                                       "the id path of a keyboard object, from objects.list; the key goes to it"};
        server.AddMethod("keyboard.press", "Presses a key and holds it until keyboard.release.", {key, stock, keyboard},
                         "empty object", [this](const AutomationCall& call) { Key(call, false); });
        server.AddMethod("keyboard.release", "Releases a key that this connection pressed.", {key}, "empty object",
                         [this](const AutomationCall& call) { Key(call, true); });
        server.AddMethod("keyboard.keys_for_text",
                         "Gives the keys that type a text on the device, one for each character.",
                         {{"text", "string", true, "the text"}}, "array of {vk, shift}",
                         [](const AutomationCall& call) { KeysForText(call); });
        server.AddMethod("keyboard.ctrl_alt_del", "Sends Ctrl+Alt+Del to the guest.", {}, "empty object",
                         [this](const AutomationCall& call) {
                             emu_.Get<cerfcore::KeyboardRouter>().SendCtrlAltDel();
                             call.Reply(AutomationJson::object());
                         });
        server.AddDisconnectListener([this](uint64_t connection) { ReleaseAll(connection); });
        emu_.Get<HostHoldsRelease>().Add([this] {
            while (!held_.empty()) ReleaseAll(held_.begin()->first);
        });
    }

private:
    static uint8_t KeyOf(const AutomationParams& params) {
        const AutomationJson* key = params.Find("key");
        if (key != nullptr && key->is_number_integer()) {
            const int64_t vk = key->get<int64_t>();
            if (vk >= 1 && vk <= kLastVirtualKey) return static_cast<uint8_t>(vk);
        }
        if (key != nullptr && key->is_string()) {
            if (const std::optional<uint8_t> vk = cerfcore::VirtualKeyByName(key->get<std::string>())) return *vk;
        }
        throw AutomationError(AutomationServer::kInvalidParams,
                              "key must be a virtual-key code from 1 to 254 or a known key name");
    }

    void Key(const AutomationCall& call, bool key_up) {
        const AutomationParams params(call.Params());
        const uint8_t          vk   = KeyOf(params);
        auto&                  keys = held_[call.Connection()];
        KeyTarget              target;
        if (key_up) {
            const auto held = keys.find(vk);
            if (held == keys.end())
                throw AutomationError(AutomationServer::kRefused, "this connection does not hold that key");
            target = held->second;
            keys.erase(held);
        } else {
            if (keys.count(vk) != 0)
                throw AutomationError(AutomationServer::kRefused, "this connection already holds that key");
            target.stock = params.OptionalBoolean("stock").value_or(false);
            if (params.Find("keyboard") != nullptr) {
                target.keyboard = params.Strings("keyboard");
                const cerfcore::MachineKeyboard* keyboard = KeyboardAt(target.keyboard);
                if (keyboard == nullptr)
                    throw AutomationError(AutomationServer::kInvalidParams, "no keyboard object has that path");
                if (!keyboard->Available())
                    throw AutomationError(AutomationServer::kRefused, "the guest does not use that keyboard now");
            }
            if (!Send(vk, false, target))
                throw AutomationError(AutomationServer::kRefused, "that keyboard has no such key");
            keys[vk] = target;
            call.Reply(AutomationJson::object());
            return;
        }
        Send(vk, true, target);
        call.Reply(AutomationJson::object());
    }

    cerfcore::MachineKeyboard* KeyboardAt(const std::vector<std::string>& path) {
        return emu_.Get<cerfcore::MachineObjectTree>().FindAs<cerfcore::MachineKeyboard>(path);
    }

    bool Send(uint8_t vk, bool key_up, const KeyTarget& target) {
        if (!target.keyboard.empty()) {
            cerfcore::MachineKeyboard* keyboard = KeyboardAt(target.keyboard);
            return keyboard != nullptr && keyboard->Key(vk, key_up);
        }
        auto& router = emu_.Get<cerfcore::KeyboardRouter>();
        if (target.stock) router.OnStockKey(vk, key_up);
        else              router.OnHostKey(vk, key_up);
        return true;
    }

    static void KeysForText(const AutomationCall& call) {
        const QList<uint> characters = QString::fromStdString(AutomationParams(call.Params()).String("text")).toUcs4();
        AutomationJson    keys       = AutomationJson::array();
        for (qsizetype i = 0; i < characters.size(); ++i) {
            cerfcore::TypedKey key;
            if (!cerfcore::KeyForCharacter(static_cast<char32_t>(characters[i]), key))
                throw AutomationError(AutomationServer::kRefused,
                                      "character " + std::to_string(i) + " of the text has no key on the device");
            keys.push_back(AutomationJson{{"vk", key.vk}, {"shift", key.shift}});
        }
        call.Reply(std::move(keys));
    }

    void ReleaseAll(uint64_t connection) {
        const auto it = held_.find(connection);
        if (it == held_.end()) return;
        const std::map<uint8_t, KeyTarget> keys = it->second;
        held_.erase(it);
        for (const auto& [vk, target] : keys) Send(vk, true, target);
    }

    std::map<uint64_t, std::map<uint8_t, KeyTarget>> held_;
};

}

REGISTER_SERVICE(AutomationKeyboardCommands);

}
