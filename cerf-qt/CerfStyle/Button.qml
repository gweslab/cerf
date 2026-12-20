import QtQuick
import QtQuick.Controls.Material
import QtQuick.Controls.Material as M

M.Button {
    id: control
    property int textElide: Text.ElideRight

    icon.color: !enabled ? Material.hintTextColor
              : highlighted && !flat ? Theme.onAccent
              : (flat && highlighted) || (checked && !highlighted) ? Material.accentColor
              : Material.foreground

    contentItem: ControlContent {
        control: control
        elide: control.textElide
    }
}
