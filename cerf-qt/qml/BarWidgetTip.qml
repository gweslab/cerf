import QtQuick
import QtQuick.Layouts
import CerfStyle

ToolTip {
    id: tip
    required property Item bar
    property Item box: null
    readonly property real iconUnit: 3

    text: box?.tooltip ?? ""
    font.pixelSize: Theme.barTipFontSize

    contentItem: RowLayout {
        spacing: Theme.spaceL

        BarWidgetIcon {
            Layout.preferredWidth: tip.bar.boxWidth * tip.iconUnit
            Layout.preferredHeight: tip.bar.boxHeight * tip.iconUnit
            unit: tip.iconUnit
            kind: tip.box?.kind ?? ""
            source: tip.box?.source ?? ""
            percent: tip.box?.percent ?? 0
            unplugged: tip.box?.unplugged ?? false
            level: tip.box?.level ?? ""
            failed: tip.box?.failed ?? false
            vibrating: tip.box?.vibrating ?? false
            starts: tip.box?.starts ?? 0
            symbol: tip.box?.symbol ?? ""
            symbolActive: tip.box?.symbolActive ?? false
            ink: tip.Material.foreground
            activeInk: tip.bar.activeInk
        }

        Text {
            text: tip.text
            font: tip.font
            color: tip.Material.foreground
        }
    }
}
