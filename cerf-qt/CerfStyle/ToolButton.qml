import QtQuick
import QtQuick.Controls.Material
import QtQuick.Controls.Material as M

M.ToolButton {
    id: control

    contentItem: ControlContent {
        control: control
        textColor: !control.enabled ? control.Material.hintTextColor
                 : control.checked || control.highlighted ? control.Material.accent
                 : control.Material.foreground
    }
}
