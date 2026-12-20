import QtQuick
import QtQuick.Layouts
import CerfStyle

RowLayout {
    id: buttons
    property bool bar: false
    signal openRequested()

    spacing: bar ? 0 : Theme.spaceS

    Action {
        id: openAction
        text: qsTr("Open image")
        icon.source: IconSources.Icon("folder_open")
        onTriggered: buttons.openRequested()
    }
    Action {
        id: newAction
        text: qsTr("New image")
        icon.source: IconSources.Icon("add")
        onTriggered: DiskImageSession.NewImage()
    }

    ToolButton {
        visible: buttons.bar
        action: openAction
        display: AbstractButton.IconOnly
    }
    ToolButton {
        visible: buttons.bar
        action: newAction
        display: AbstractButton.IconOnly
    }
    Button {
        visible: !buttons.bar
        action: openAction
    }
    Button {
        visible: !buttons.bar
        action: newAction
        highlighted: true
    }
}
