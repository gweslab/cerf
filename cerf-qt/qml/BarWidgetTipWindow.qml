import QtQuick
import CerfStyle
import Cerfman

ApplicationWindow {
    id: host
    required property Item bar
    property Item box: null
    property bool shown: false
    readonly property bool compositorFits: WindowSystem.wayland

    flags: Qt.ToolTip | Qt.FramelessWindowHint | Qt.WindowDoesNotAcceptFocus
    color: Theme.windowClear
    width: tip.implicitWidth
    height: tip.implicitHeight
    x: anchorX(box, width)
    y: anchorY(box, height)
    visible: shown && box !== null

    function anchorX(item, w) {
        if (item === null)
            return 0
        const left = Math.round(item.mapToGlobal(item.width / 2, 0).x - w / 2)
        if (compositorFits)
            return left
        const area = bar.screenArea
        return Math.max(area.x, Math.min(area.x + area.width - w, left))
    }

    function anchorY(item, h) {
        if (item === null)
            return 0
        const top = bar.mapToGlobal(0, 0).y
        const above = Math.round(top - h - Theme.spaceS)
        return compositorFits || above >= bar.screenArea.y ? above : Math.round(top + bar.height + Theme.spaceS)
    }

    BarWidgetTip {
        id: tip
        bar: host.bar
        box: host.box
        visible: host.visible
        x: 0
        y: 0
        leftMargin: 0
        topMargin: 0
        rightMargin: 0
        bottomMargin: 0
    }
}
