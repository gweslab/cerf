import QtQuick
import QtQuick.Layouts
import CerfStyle

RowLayout {
    id: buttons
    property bool bar: false
    readonly property bool hasTarget: DiskImageSession.insertTarget !== ""
    readonly property bool canSave: DiskImageSession.imagePath !== "" && !DiskImageSession.held
    readonly property bool ready: !DiskImageSession.busy && DiskImageSession.fits
    signal saveAsRequested(bool insert)
    signal failed(string message)

    function report(error) {
        if (error !== "")
            buttons.failed(error)
    }

    spacing: bar ? 0 : Theme.spaceS

    Action {
        id: saveAsAction
        text: qsTr("Save as")
        icon.source: IconSources.Icon("save_as")
        enabled: buttons.ready
        onTriggered: buttons.saveAsRequested(false)
    }
    Action {
        id: saveAction
        text: qsTr("Save")
        icon.source: IconSources.Icon("save")
        enabled: buttons.ready && DiskImageSession.dirty
        onTriggered: buttons.report(DiskImageSession.Save())
    }
    Action {
        id: insertAction
        text: DiskImageSession.dirty || !buttons.canSave ? qsTr("Save + insert") : qsTr("Insert")
        icon.source: IconSources.Icon("input")
        enabled: buttons.ready
        onTriggered: {
            if (buttons.canSave)
                buttons.report(DiskImageSession.Insert())
            else
                buttons.saveAsRequested(true)
        }
    }

    ToolButton {
        visible: buttons.bar
        action: saveAsAction
        display: AbstractButton.IconOnly
    }
    ToolButton {
        visible: buttons.bar && buttons.canSave
        action: saveAction
        display: AbstractButton.IconOnly
    }
    ToolButton {
        visible: buttons.bar && buttons.hasTarget
        action: insertAction
        display: AbstractButton.IconOnly
    }
    Button {
        visible: !buttons.bar
        action: saveAsAction
        highlighted: !buttons.hasTarget && !buttons.canSave
    }
    Button {
        visible: !buttons.bar && buttons.canSave
        action: saveAction
        highlighted: !buttons.hasTarget
    }
    Button {
        visible: !buttons.bar && buttons.hasTarget
        action: insertAction
        highlighted: true
    }
}
