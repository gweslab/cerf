import QtQuick
import QtQuick.Layouts
import CerfStyle

ColumnLayout {
    id: pane
    property int folder: DiskImageSession.rootFolder
    property bool mobile: false
    readonly property int rootFolder: DiskImageSession.rootFolder
    signal addRequested(int folder)
    signal hostFilesDropped(int folder, var paths)
    signal copyOutRequested(var ids)
    signal renameRequested(var entry)
    signal newFolderRequested(int folder)

    function refresh() {
        list.entries = DiskImageSession.active ? DiskImageSession.Entries(folder) : []
    }

    function selectedIds() {
        return list.selectedEntries().map(e => e.id)
    }

    function go(id) {
        folder = id
        refresh()
    }

    Connections {
        target: DiskImageSession
        function onSessionChanged() {
            if (DiskImageSession.active && DiskImageSession.PathOf(pane.folder) === "")
                pane.folder = pane.rootFolder
            pane.refresh()
        }
    }

    Component.onCompleted: refresh()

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
            enabled: pane.folder !== pane.rootFolder
            onClicked: pane.go(DiskImageSession.ParentOf(pane.folder))
        }
        Label {
            Layout.fillWidth: true
            text: DiskImageSession.PathOf(pane.folder)
            elide: Text.ElideLeft
        }
        IconButton {
            symbol: "create_new_folder"
            tip: qsTr("New folder")
            onClicked: pane.newFolderRequested(pane.folder)
        }
    }
    DiskImageEntryList {
        id: list
        keyField: "id"
        dragKey: pane.mobile ? "" : imageItemFormat
        dropKeys: [hostItemFormat, imageItemFormat]
        listDropKeys: [hostItemFormat, "text/uri-list"]
        onOpenEntry: entry => {
            if (entry.directory)
                pane.go(entry.id)
        }
        onDroppedOnEntry: (entry, key) => {
            if (key === list.hostItemFormat)
                pane.addRequested(entry.id)
            else
                DiskImageSession.MoveTo(pane.selectedIds(), entry.id)
        }
        onDroppedOnList: drop => {
            if (drop.hasUrls)
                pane.hostFilesDropped(pane.folder, drop.urls)
            else
                pane.addRequested(pane.folder)
        }
    }
    RowLayout {
        Layout.fillWidth: true
        Layout.leftMargin: Theme.spaceXL
        Layout.rightMargin: Theme.spaceXL
        Layout.bottomMargin: Theme.spaceL
        spacing: Theme.spaceS

        IconButton {
            symbol: "arrow_back"
            tip: qsTr("Copy to host")
            text: qsTr("Copy")
            enabled: list.selected.length > 0
            onClicked: pane.copyOutRequested(pane.selectedIds())
        }
        Item {
            Layout.fillWidth: true
        }
        IconButton {
            symbol: "edit"
            tip: qsTr("Rename")
            enabled: list.selected.length === 1
            onClicked: pane.renameRequested(list.selectedEntries()[0])
        }
        IconButton {
            symbol: "delete"
            tip: qsTr("Delete")
            enabled: list.selected.length > 0
            onClicked: DiskImageSession.Remove(pane.selectedIds())
        }
    }
}
