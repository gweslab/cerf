import QtQuick
import QtQuick.Layouts
import CerfStyle

ScrollPage {
    id: page
    property string channel: SettingsModel.UpdateChannel()
    property int scale: SettingsModel.DefaultScale()
    property var saved: ({})

    function snapshot() {
        return {"hostKey": JSON.stringify(capture.vks), "channel": channel, "scale": scale,
                "discord": discord.checked, "crashState": crashState.checked, "touch": touch.checked}
    }

    function accept(done) {
        DeviceActions.verboseLogs = verbose.checked
        if (JSON.stringify(snapshot()) === JSON.stringify(saved)) {
            done()
            return
        }
        const error = SettingsModel.Save(capture.vks, channel, scale, discord.checked, crashState.checked,
                                         touch.checked)
        if (error !== "") {
            Dialogs.inform(page, qsTr("Settings"), qsTr("Could not save:\n%1").arg(error))
            return
        }
        saved = snapshot()
        Dialogs.inform(page, qsTr("Settings saved"), qsTr("Emulator settings take effect only in newly launched instances."), done)
    }

    Component.onCompleted: saved = snapshot()

    SettingsGroup {
        SettingsRow {
            title: qsTr("File system manager")
            description: qsTr("Create and edit CompactFlash, SD card and disk images.")
            divider: false

            Button {
                width: parent.width
                text: qsTr("Open")
                onClicked: DiskImageSession.OpenWindow(page.Window.window)
            }
        }
    }

    SettingsGroup {
        SettingsRow {
            visible: !Theme.touchPlatform
            title: qsTr("Host key")
            description: qsTr("Reassign a key you use to defocus keyboard/mouse from guest")
            divider: false

            RowLayout {
                width: parent.width
                spacing: Theme.spaceS

                Button {
                    Layout.fillWidth: true
                    text: capture.label
                    onClicked: capture.Begin()

                    HostKeyCapture {
                        id: capture
                        anchors.fill: parent
                        vks: SettingsModel.HostKeyVks()
                        resetVks: SettingsModel.ResetHostKeyVks()
                    }
                }
                Button {
                    text: qsTr("Reset")
                    onClicked: capture.Reset()
                }
            }
        }
        SettingsRow {
            title: qsTr("Update channel")
            description: qsTr("Choose which updates %1 offers.").arg(ProductLinks.productName)
            divider: !Theme.touchPlatform

            ColumnLayout {
                width: parent.width
                spacing: Theme.spaceXS

                ChoiceBox {
                    Layout.fillWidth: true
                    values: SettingsModel.ChannelValues()
                    current: page.channel
                    labelOf: v => SettingsModel.ChannelLabel(v)
                    onPicked: value => page.channel = value
                }
                CaptionLabel {
                    Layout.fillWidth: true
                    text: SettingsModel.ChannelHint(page.channel)
                    wrapMode: Text.Wrap
                }
            }
        }
        SettingsRow {
            visible: !Theme.touchPlatform
            title: qsTr("Default scale")

            ChoiceBox {
                values: SettingsModel.ScaleValues()
                current: page.scale
                labelOf: v => SettingsModel.ScaleLabel(v)
                onPicked: value => page.scale = value
            }
        }
        SwitchRow {
            id: crashState
            title: qsTr("Save state on crash")
            description: qsTr("When a device stops on an error, keep its state so that you can boot it again with its memory.")
            checked: SettingsModel.SaveStateOnCrash()
        }
        SwitchRow {
            id: touch
            visible: !Theme.touchPlatform
            title: qsTr("Touch screen mode")
            checked: SettingsModel.TouchScreenMode()
        }
        SwitchRow {
            id: discord
            visible: !Theme.touchPlatform
            title: qsTr("Discord Rich Presence")
            description: qsTr("Shows the device and OS version in your Discord profile.")
            checked: SettingsModel.DiscordRichPresence()
        }
        SwitchRow {
            id: verbose
            title: qsTr("Verbose logs")
            description: qsTr("Resets when %1 restarts.").arg(ProductLinks.productName)
            checked: DeviceActions.verboseLogs
        }
    }
}
