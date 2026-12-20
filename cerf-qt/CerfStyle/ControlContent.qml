import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T

Item {
    id: content
    required property T.AbstractButton control
    property color textColor: control.icon.color
    property int elide: Text.ElideRight
    readonly property bool showIcon: control.icon.source.toString() !== "" && control.display !== T.AbstractButton.TextOnly
    readonly property bool showText: control.text !== "" && control.display !== T.AbstractButton.IconOnly

    implicitWidth: grid.implicitWidth
    implicitHeight: grid.implicitHeight

    GridLayout {
        id: grid
        anchors.centerIn: parent
        width: Math.min(implicitWidth, parent.width)
        columns: content.control.display === T.AbstractButton.TextUnderIcon ? 1 : 2
        rowSpacing: content.control.spacing
        columnSpacing: content.control.spacing
        layoutDirection: content.control.mirrored ? Qt.RightToLeft : Qt.LeftToRight

        ControlIcon {
            Layout.alignment: Qt.AlignCenter
            visible: content.showIcon
            symbol: content.control.icon.source
            tint: content.control.icon.color.a > 0 ? content.control.icon.color : content.textColor
            iconSize: Qt.size(content.control.icon.width, content.control.icon.height)
        }
        Text {
            Layout.fillWidth: true
            visible: content.showText
            text: content.control.text
            font: content.control.font
            color: content.textColor
            elide: content.elide
            horizontalAlignment: Text.AlignHCenter
        }
    }
}
