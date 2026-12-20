import QtQuick
import CerfStyle

PageWindow {
    id: win
    property bool mobile: false
    property bool discarding: false
    readonly property string imageTitle: DiskImageSession.imageName !== "" ? DiskImageSession.imageName
                                                                         : qsTr("New image")

    function goBack() {
        if (stack.depth > 1)
            closeImage()
        else
            win.close()
        return true
    }

    function askDiscard(discarded) {
        Dialogs.ask(stack.currentItem, {"title": qsTr("Unsaved changes"),
                                        "message": qsTr("Discard the changes to %1?").arg(win.imageTitle)},
                    discarded)
    }

    function openImage(path) {
        const error = DiskImageSession.OpenImage(path)
        if (error !== "")
            Dialogs.inform(stack.currentItem, qsTr("File system manager"), error)
    }

    function closeImage() {
        if (DiskImageSession.dirty)
            askDiscard(() => DiskImageSession.CloseImage())
        else
            DiskImageSession.CloseImage()
    }

    function followSession() {
        if (DiskImageSession.active && stack.depth === 1)
            stack.push(editorPage)
        else if (!DiskImageSession.active && stack.depth > 1)
            stack.pop()
    }

    title: DiskImageSession.active ? qsTr("%1 - File system manager").arg(win.imageTitle)
                                   : qsTr("File system manager")
    width: 980
    height: 640
    minimumWidth: mobile ? 0 : Theme.sheetWindowMinimumWidth
    minimumHeight: mobile ? 0 : Theme.sheetWindowMinimumHeight
    modal: false

    onClosing: close => {
        if (win.discarding || !DiskImageSession.dirty) {
            if (!DiskImageSession.busy)
                DiskImageSession.CloseImage()
            return
        }
        close.accepted = false
        askDiscard(() => {
            win.discarding = true
            win.close()
        })
    }

    function askUnfinishedSave(path, name) {
        const restore = qsTr("Restore")
        const keep = qsTr("Keep")
        const message = qsTr("The last save of %1 did not finish. Restore the image from before that save, or keep the image as it is now?")
        Dialogs.choose(stack.currentItem, {"title": qsTr("Unfinished save"), "message": message.arg(name)},
                       [restore, keep], choice => {
            if (choice !== restore && choice !== keep)
                return
            const error = DiskImageSession.ResolveUnfinishedSave(path, choice === restore)
            if (error !== "")
                Dialogs.inform(stack.currentItem, qsTr("File system manager"), error)
        })
    }

    Connections {
        target: DiskImageSession
        function onSessionChanged() {
            win.followSession()
        }
        function onSaveUnfinished(path, name) {
            win.askUnfinishedSave(path, name)
        }
        function onInserted() {
            win.close()
        }
        function onOpenRequested(path) {
            if (DiskImageSession.active && DiskImageSession.imagePath === path)
                return
            if (DiskImageSession.dirty)
                win.askDiscard(() => win.openImage(path))
            else
                win.openImage(path)
        }
    }

    StackView {
        id: stack
        anchors.fill: parent
        initialItem: DiskImagesHomePage {
            mobile: win.mobile
            onBack: win.close()
            onCancel: win.close()
        }
        Component.onCompleted: win.followSession()
    }

    Component {
        id: editorPage
        DiskImageEditorPage {
            mobile: win.mobile
            onBack: win.closeImage()
            onCancel: win.close()
        }
    }
}
