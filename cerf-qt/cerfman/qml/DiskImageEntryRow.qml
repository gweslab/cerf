import QtQuick
import QtQuick.Layouts
import CerfStyle

RowDelegate {
    id: row
    property var entry
    property bool selected: false
    property string dragKey: ""
    readonly property int iconSize: 20
    signal picked(int modifiers)
    signal opened()

    columns: 3
    highlighted: selected

    Drag.active: dragHandler.active
    Drag.dragType: Drag.Automatic
    Drag.supportedActions: Qt.CopyAction | Qt.MoveAction
    Drag.mimeData: ({[row.dragKey]: row.entry.name})
    Drag.source: row

    DragHandler {
        id: dragHandler
        parent: row
        enabled: row.dragKey !== ""
        target: null
        onActiveChanged: {
            if (active && !row.selected)
                row.picked(Qt.NoModifier)
        }
    }

    TapHandler {
        id: tap
        parent: row
        onTapped: row.picked(tap.point.modifiers)
        onDoubleTapped: row.opened()
        onLongPressed: {
            if (!dragHandler.active)
                row.picked(Qt.ControlModifier)
        }
    }

    SymbolIcon {
        name: row.entry.directory ? "folder_fill" : "docs"
        size: row.iconSize
    }
    Label {
        Layout.fillWidth: true
        text: row.entry.name
        elide: Text.ElideMiddle
    }
    CaptionLabel {
        text: row.entry.sizeText
    }
}
