import QtQuick
import CerfStyle

TableListView {
    id: list
    readonly property string hostItemFormat: "application/x-cerf-host-item"
    readonly property string imageItemFormat: "application/x-cerf-image-item"
    property var entries: []
    property string keyField: ""
    property string dragKey: ""
    property var dropKeys: []
    property var listDropKeys: []
    property var selected: []
    property int anchorIndex: -1
    signal openEntry(var entry)
    signal droppedOnEntry(var entry, string key)
    signal droppedOnList(var drop)

    function keyOf(entry) {
        return entry[keyField]
    }

    function selectAll() {
        selected = entries.map(keyOf)
    }

    function selectedEntries() {
        return entries.filter(e => selected.indexOf(keyOf(e)) >= 0)
    }

    function pick(index, modifiers) {
        const key = keyOf(entries[index])
        if (modifiers & Qt.ShiftModifier && anchorIndex >= 0) {
            const low = Math.min(anchorIndex, index)
            const high = Math.max(anchorIndex, index)
            selected = entries.slice(low, high + 1).map(keyOf)
            return
        }
        anchorIndex = index
        if (modifiers & (Qt.ControlModifier | Qt.MetaModifier)) {
            selected = selected.indexOf(key) >= 0 ? selected.filter(k => k !== key) : selected.concat([key])
            return
        }
        selected = [key]
    }

    onEntriesChanged: {
        selected = []
        anchorIndex = -1
    }

    model: entries
    focus: true
    keyNavigationEnabled: true
    activeFocusOnTab: true

    Shortcut {
        sequences: [StandardKey.SelectAll]
        enabled: list.activeFocus
        onActivated: list.selectAll()
    }

    DropArea {
        parent: list
        anchors.fill: parent
        z: -1
        enabled: list.listDropKeys.length > 0
        keys: list.listDropKeys
        onDropped: drop => {
            drop.accept()
            list.droppedOnList(drop)
        }
    }

    delegate: Item {
        id: slot
        required property var modelData
        required property int index
        width: ListView.view.width
        implicitHeight: row.implicitHeight

        DiskImageEntryRow {
            id: row
            width: slot.width
            entry: slot.modelData
            dragKey: list.dragKey
            selected: list.selected.indexOf(list.keyOf(slot.modelData)) >= 0
            onPicked: modifiers => {
                list.forceActiveFocus()
                list.pick(slot.index, modifiers)
            }
            onOpened: list.openEntry(slot.modelData)
        }
        DropArea {
            anchors.fill: parent
            enabled: slot.modelData.directory && list.dropKeys.length > 0
            keys: list.dropKeys
            onDropped: drop => {
                if (drop.source === row)
                    return
                drop.accept()
                list.droppedOnEntry(slot.modelData, drop.keys[0])
            }
        }
    }
}
