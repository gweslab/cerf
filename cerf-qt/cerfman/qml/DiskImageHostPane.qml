import QtQuick
import QtQuick.Dialogs
import QtQuick.Layouts
import CerfStyle

ColumnLayout {
    id: pane
    property string folder: ""
    property var history: []
    property bool mobile: false
    signal addRequested(var paths)
    signal copyOutRequested(string folder)

    function refresh() {
        list.entries = folder === "" ? [] : HostFolderBrowser.Entries(folder)
    }

    function go(path) {
        if (folder !== "")
            history = history.concat([folder])
        folder = path
        HostFolderBrowser.RememberFolder(path)
        refresh()
    }

    function up() {
        const parent = HostFolderBrowser.ParentOf(folder)
        if (parent !== "") {
            go(parent)
            return
        }
        if (history.length === 0)
            return
        folder = history[history.length - 1]
        history = history.slice(0, history.length - 1)
        HostFolderBrowser.RememberFolder(folder)
        refresh()
    }

    function selectedPaths() {
        return list.selectedEntries().map(e => e.path)
    }

    Component.onCompleted: {
        folder = HostFolderBrowser.LastFolder()
        refresh()
    }

    spacing: Theme.spaceS

    RowLayout {
        Layout.fillWidth: true
        Layout.leftMargin: Theme.spaceXL
        Layout.rightMargin: Theme.spaceXL
        Layout.topMargin: Theme.spaceL
        spacing: Theme.spaceS

        IconButton {
            symbol: "arrow_upward"
            tip: qsTr("Up")
            enabled: HostFolderBrowser.ParentOf(pane.folder) !== "" || pane.history.length > 0
            onClicked: pane.up()
        }
        Button {
            Layout.fillWidth: true
            icon.source: IconSources.Icon("folder_open")
            text: pane.folder === "" ? qsTr("Choose folder") : FileAccess.DisplayText(pane.folder)
            textElide: Text.ElideLeft
            Accessible.name: qsTr("Choose folder")
            ToolTip.visible: hovered
            ToolTip.text: qsTr("Choose folder")
            onClicked: folderDialog.open()
        }
    }
    DiskImageEntryList {
        id: list
        keyField: "path"
        dragKey: pane.mobile ? "" : hostItemFormat
        dropKeys: [imageItemFormat]
        listDropKeys: [imageItemFormat]
        onOpenEntry: entry => {
            if (entry.directory)
                pane.go(entry.path)
        }
        onDroppedOnEntry: (entry, key) => pane.copyOutRequested(entry.path)
        onDroppedOnList: drop => pane.copyOutRequested(pane.folder)
    }
    IconButton {
        Layout.alignment: Qt.AlignRight
        Layout.rightMargin: Theme.spaceXL
        Layout.bottomMargin: Theme.spaceL
        symbol: "arrow_forward"
        tip: qsTr("Add to image")
        text: qsTr("Add")
        enabled: list.selected.length > 0
        onClicked: pane.addRequested(pane.selectedPaths())
    }

    FolderDialog {
        id: folderDialog
        title: qsTr("Choose a host folder")
        currentFolder: FileAccess.FileUrl(pane.folder, "")
        onAccepted: {
            const picked = HostFolderBrowser.Adopt(selectedFolder)
            if (picked !== "")
                pane.go(picked)
        }
    }
}
