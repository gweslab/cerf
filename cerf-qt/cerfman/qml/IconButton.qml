import QtQuick
import CerfStyle

Button {
    required property string symbol
    required property string tip

    icon.source: IconSources.Icon(symbol)
    Accessible.name: tip
    ToolTip.visible: hovered
    ToolTip.text: tip
}
