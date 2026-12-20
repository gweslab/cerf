import QtQuick
import QtQuick.Controls.Material
import QtQuick.Controls.Material as M

M.TabButton {
    id: control

    contentItem: ControlContent {
        control: control
        textColor: !control.enabled ? control.Material.hintTextColor
                 : control.down || control.checked ? control.Material.accentColor
                 : control.Material.foreground
    }
}
