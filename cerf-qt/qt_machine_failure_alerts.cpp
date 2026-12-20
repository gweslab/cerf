#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/product_name.h>
#include <cerfcore/core/service.h>
#include <cerfcore/host/machine_object_tree.h>
#include <cerfcore/host/user_alert.h>
#include <cerfcore/platform/host_path_name.h>

#include <string>

namespace cerffrontend {

namespace {

class QtMachineFailureAlerts : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    void OnReady() override {
        emu_.Get<cerfcore::MachineObjectTree>().Subscribe([this](const cerfcore::MachineEvent& event) {
            if (event.kind == cerfcore::MachineEventKind::kFailed) Alert(event);
        });
    }

private:
    static std::string SerialDetail(const cerfcore::MachineEvent& event) {
        const std::string code = std::to_string(event.code);
        if (event.reason == "link_open_failed") return "The port could not be opened (error " + code + ").";
        if (event.reason == "read_failed") return "Reading from the port failed (error " + code + ").";
        if (event.reason == "write_failed") return "Writing to the port failed (error " + code + ").";
        if (event.reason == "link_failed") return "The port stopped taking connections (error " + code + ").";
        if (event.reason == "link_unsupported") return "This computer does not support this kind of port.";
        return "The port stopped accepting data (write timed out).";
    }

    static bool SerialReason(const std::string& reason) {
        return reason == "read_failed" || reason == "write_failed" || reason == "write_timeout" ||
               reason == "link_failed";
    }

    static bool SerialRefusal(const std::string& reason) {
        return reason == "link_open_failed" || reason == "link_unsupported";
    }

    void Alert(const cerfcore::MachineEvent& event) {
        auto&             alert = emu_.Get<cerfcore::UserAlert>();
        const std::string shown = cerfcore::host_platform::HostLocationName(event.subject);
        if (event.reason == "link_address_invalid") {
            alert.Post(cerfcore::AlertLevel::kWarning, "Serial port forwarder - " CERF_PRODUCT_NAME,
                       "\"" + event.subject + "\" is not a valid address.", [] {});
            return;
        }
        if (event.reason == "usbip_address_invalid") {
            alert.Post(cerfcore::AlertLevel::kWarning, "USB/IP server - " CERF_PRODUCT_NAME,
                       "\"" + event.subject + "\" is not a valid address.", [] {});
            return;
        }
        if (event.reason == "usbip_listen_failed") {
            alert.Post(cerfcore::AlertLevel::kWarning, "USB/IP server - " CERF_PRODUCT_NAME,
                       "The USB/IP server could not listen on " + event.subject +
                           ".\n\nCheck that no other program uses this address, then insert the cable again.",
                       [] {});
            return;
        }
        if (SerialRefusal(event.reason)) {
            const std::string advice = event.reason == "link_open_failed"
                                           ? "\n\nCheck that the port is not in use by another application, then "
                                             "insert it again."
                                           : "";
            alert.Post(cerfcore::AlertLevel::kWarning, "Serial port forwarder - " CERF_PRODUCT_NAME,
                       "The serial port forwarder could not open " + event.subject + ".\n\n" + SerialDetail(event) +
                           advice,
                       [] {});
            return;
        }
        if (SerialReason(event.reason)) {
            alert.Post(cerfcore::AlertLevel::kWarning, "Serial port forwarder - " CERF_PRODUCT_NAME,
                       "The serial port forwarder lost " + event.subject + ".\n\n" + SerialDetail(event) +
                           "\n\nThe port has been ejected. Check that the port exists and is not in use by another "
                           "application, then insert it again.",
                       [] {});
            return;
        }
        if (event.reason == "sd_card_too_small") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, "SD card",
                       "This file is too small to be an SD card image: " + shown);
            return;
        }
        if (event.reason == "sd_card_image_open_failed") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, "SD card",
                       "Cannot open the SD card image: " + shown);
            return;
        }
        if (event.reason == "image_save_unfinished") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, event.object->ObjectName(),
                       "The last save of " + shown + " did not finish. Open it in the file system manager to restore it.");
            return;
        }
        if (event.reason == "image_save_running") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, event.object->ObjectName(),
                       "A save of " + shown + " is running. Insert it when the save ends.");
            return;
        }
        if (event.reason == "cf_card_image_open_failed") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, "CompactFlash card",
                       "Cannot open the CompactFlash card image: " + shown);
            return;
        }
        if (event.reason == "image_open_failed") {
            alert.Show(cerfcore::AlertLevel::kError, cerfcore::AlertPlacement::kOverWindow, "Media Hub",
                       "Cannot open existing media image: " + shown);
            return;
        }
        if (event.reason == "sec_package_open_failed") {
            alert.Post(cerfcore::AlertLevel::kWarning, "Factory Flashing Tool - " CERF_PRODUCT_NAME,
                       "This file is not a complete SYNC 2 update package: " + shown, [] {});
            return;
        }
        if (event.reason == "dell_axim_image_open_failed") {
            alert.Post(cerfcore::AlertLevel::kWarning, "ROM Update Utility - " CERF_PRODUCT_NAME,
                       "This file is not a Dell Axim ROM image that the update utility can send: " + shown,
                       [] {});
            return;
        }
#if !CERF_DEV_MODE
        if (event.reason == "panic_reboot_request") {
            alert.Show(cerfcore::AlertLevel::kWarning, cerfcore::AlertPlacement::kTopmost,
                       "Sync 2 panic reboot - " CERF_PRODUCT_NAME,
                       "Sync 2 has panicked and requested a reboot over VMCU.\n\n"
                       "One possibility is a dirty/corrupted NAND image: delete " +
                           shown +
                           " and try flashing again.\n\n"
                           "CERF does not restart the guest, so it stays alive for debugging.");
        }
#endif
    }
};

}

REGISTER_SERVICE(QtMachineFailureAlerts);

}
