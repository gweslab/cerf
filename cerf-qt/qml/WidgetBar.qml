import QtQuick
import CerfStyle

Item {
    id: root

    component BarRow: Row {
        id: row
        property Item bar
        property var items
        property bool firstRow
        property alias boxes: repeater

        anchors.right: parent.right
        onPositioningComplete: bar.rowPositioned(row)

        Repeater {
            id: repeater
            model: row.items

            onCountChanged: Qt.callLater(row.bar.report)

            delegate: BarWidgetBox {
                bar: row.bar
                topRow: row.firstRow
            }
        }
    }

    property alias list: widgets
    property bool strip: false
    property real unit: 1
    property real maxHeight: 0
    property color backdrop: Theme.windowBarBg
    property color ink: Material.foreground
    property color activeInk: Theme.accentFill
    property bool chrome: false
    property bool menuOpen: false

    readonly property int boxWidth: 26
    readonly property int boxHeight: 24
    readonly property real minFitScale: 0.8
    readonly property int dotRadius: 3
    readonly property real rxDotInset: 0.5
    readonly property real txDotInset: 1.5
    readonly property real dotBottomInset: 1.5
    readonly property int glowMs: 300
    readonly property int revealMs: 240
    readonly property int flashInMs: 90
    readonly property int flashOutMs: 360
    readonly property int scrollPerNotch: 2 * boxWidth
    readonly property int notchAngle: 120

    readonly property int count: topRow.boxes.count
    property bool twoRows: false
    property real fitScale: 1
    readonly property int topCount: twoRows ? Math.ceil(count / 2) : count
    readonly property real cell: unit * fitScale
    readonly property real cellWidth: boxWidth * cell
    readonly property real cellHeight: boxHeight * cell
    readonly property real contentWidth: Math.max(topRow.width, bottomRow.width)
    property real scrollX: 0
    property Item tipBox: null
    property bool filled: false
    property var settleOrigins: null
    readonly property rect screenArea: Qt.rect(Screen.virtualX, Screen.virtualY, Screen.width, Screen.height)

    implicitWidth: contentWidth
    implicitHeight: (twoRows ? 2 : 1) * cellHeight

    onCellChanged: Qt.callLater(root.report)
    onTopCountChanged: Qt.callLater(root.report)
    onWidthChanged: Qt.callLater(root.fit)
    onMaxHeightChanged: Qt.callLater(root.fit)
    onCountChanged: Qt.callLater(root.fit)
    onUnitChanged: Qt.callLater(root.fit)

    function fit() {
        const rowScale = maxHeight / (2 * boxHeight * unit)
        const wrap = rowScale >= minFitScale && count > 1 && count * boxWidth * unit > width
        const top = wrap ? Math.ceil(count / 2) : count
        const scale = wrap ? Math.min(1, rowScale, Math.max(minFitScale, width / (top * boxWidth * unit))) : 1
        if (wrap === twoRows && scale === fitScale)
            return
        if (filled && revealing())
            captureOrigins()
        twoRows = wrap
        fitScale = scale
    }

    function shownBox(i) {
        return (i < topCount ? topRow : bottomRow).boxes.itemAt(i)
    }

    function revealing() {
        for (let i = 0; i < topRow.boxes.count; ++i) {
            const item = topRow.boxes.itemAt(i)
            if (item !== null && item.revealed < 1)
                return true
        }
        return false
    }

    function captureOrigins() {
        const out = {}
        for (const row of [topRow, bottomRow]) {
            for (let i = 0; i < row.boxes.count; ++i) {
                const item = row.boxes.itemAt(i)
                if (item === null || !item.shownAtLayout)
                    continue
                const drawn = item.mapToItem(content, 0, 0, item.width, item.height)
                out[item.key] = {right: content.width - drawn.x - drawn.width, top: drawn.y, height: drawn.height}
            }
        }
        settleOrigins = out
    }

    function rowPositioned(row) {
        settleRow(row)
        for (let i = 0; i < row.boxes.count; ++i) {
            const item = row.boxes.itemAt(i)
            if (item !== null)
                item.shownAtLayout = item.visible
        }
        Qt.callLater(root.report)
    }

    function settleRow(row) {
        if (settleOrigins === null)
            return
        for (let i = 0; i < row.boxes.count; ++i) {
            const item = row.boxes.itemAt(i)
            if (item === null || !item.visible || item.width === 0)
                continue
            const from = settleOrigins[item.key]
            if (from === undefined)
                continue
            const x = row.x + item.x
            const y = row.y + item.y
            const top = Math.min(Math.max(from.top, 0), content.height - from.height)
            item.settleFrom(content.width - from.right - x - item.width, top - y, from.height / item.height)
        }
        Qt.callLater(root.endSettle)
    }

    function endSettle() {
        settleOrigins = null
    }

    function report() {
        for (let i = 0; i < count; ++i) {
            const item = shownBox(i)
            if (item !== null)
                widgets.PlaceWidget(i, item.mapToItem(null, 0, 0, item.width, item.height))
        }
    }

    function markFilled() {
        filled = true
    }

    function scroll(delta) {
        scrollX = Math.max(0, Math.min(contentWidth - view.width, scrollX - delta))
    }

    function scrollToEnd() {
        scrollX = Math.max(0, contentWidth - view.width)
    }

    BarWidgetList {
        id: widgets
        strip: root.strip
    }

    Rectangle {
        anchors.fill: parent
        visible: root.chrome
        color: root.backdrop
    }

    Rectangle {
        width: parent.width
        height: Theme.hairline
        visible: root.chrome
        color: Theme.windowBarLine
    }

    Item {
        id: view
        anchors.fill: parent
        clip: true

        onWidthChanged: root.scroll(0)

        Item {
            id: content
            x: Math.max(0, view.width - root.contentWidth) - root.scrollX
            width: root.contentWidth
            height: parent.height

            onWidthChanged: {
                root.scrollToEnd()
                Qt.callLater(root.report)
            }
            onXChanged: Qt.callLater(root.report)

            BarRow {
                id: topRow
                bar: root
                items: widgets.items
                firstRow: true
            }

            BarRow {
                id: bottomRow
                anchors.top: topRow.bottom
                bar: root
                items: widgets.items
                firstRow: false
            }
        }
    }

    Loader {
        active: root.chrome
        sourceComponent: BarWidgetTipWindow {
            bar: root
            box: root.tipBox
            shown: root.tipBox !== null && !root.tipBox.held && !root.menuOpen && root.tipBox.tooltip !== ""
        }
    }

    WheelHandler {
        enabled: root.chrome
        onWheel: event => {
            const pixels = event.pixelDelta.x !== 0 ? event.pixelDelta.x : event.pixelDelta.y
            const angle = event.angleDelta.x !== 0 ? event.angleDelta.x : event.angleDelta.y
            root.scroll(pixels !== 0 ? pixels : angle * root.scrollPerNotch / root.notchAngle)
        }
    }

    Connections {
        target: root.Window.window
        function onWidthChanged() {
            Qt.callLater(root.report)
        }
        function onHeightChanged() {
            Qt.callLater(root.report)
        }
    }
}
