import QtQuick
import CerfStyle

Item {
    id: box

    component ActivityDot: Rectangle {
        property real unit: 1
        property int dotRadius
        property real bottomInset
        anchors.bottom: parent.bottom
        anchors.bottomMargin: unit * bottomInset
        width: unit * (2 * dotRadius + 1)
        height: width
        radius: width / 2
        border.color: Theme.barDotRim
        border.width: unit
    }

    property Item bar
    property bool topRow

    required property int index
    required property string key
    required property string kind
    required property string tooltip
    required property bool usable
    required property real rxCount
    required property real txCount
    required property url source
    required property int percent
    required property bool unplugged
    required property string level
    required property bool failed
    required property bool vibrating
    required property real starts
    required property string symbol
    required property bool symbolActive

    readonly property bool held: tap.pressed
    property bool rxLit: false
    property bool txLit: false
    property real revealed: 1
    property real flash: 0
    property bool shownAtLayout: false

    function settleFrom(dx, dy, scale) {
        settleMove.x = dx
        settleMove.y = dy
        settleScale.xScale = scale
        settleScale.yScale = scale
        settle.restart()
    }

    visible: (index < bar.topCount) === topRow
    width: bar.cellWidth * revealed
    height: bar.cellHeight
    clip: revealed < 1
    transform: [
        Scale {
            id: settleScale
            origin.x: box.width
        },
        Translate {
            id: settleMove
        }
    ]

    Component.onCompleted: {
        if (bar.filled) {
            bar.captureOrigins()
            revealed = 0
            appear.restart()
        } else {
            Qt.callLater(bar.markFilled)
        }
    }
    onRxCountChanged: {
        rxLit = true
        rxGlow.restart()
    }
    onTxCountChanged: {
        txLit = true
        txGlow.restart()
    }

    Timer {
        id: rxGlow
        interval: box.bar.glowMs
        onTriggered: box.rxLit = false
    }

    Timer {
        id: txGlow
        interval: box.bar.glowMs
        onTriggered: box.txLit = false
    }

    SequentialAnimation {
        id: appear
        NumberAnimation {
            target: box
            property: "revealed"
            from: 0
            to: 1
            duration: box.bar.revealMs
            easing.type: Easing.OutCubic
        }
        NumberAnimation {
            target: box
            property: "flash"
            from: 0
            to: 1
            duration: box.bar.flashInMs
            easing.type: Easing.OutQuad
        }
        NumberAnimation {
            target: box
            property: "flash"
            to: 0
            duration: box.bar.flashOutMs
            easing.type: Easing.InQuad
        }
    }

    ParallelAnimation {
        id: settle
        onFinished: Qt.callLater(box.bar.report)
        NumberAnimation {
            target: settleMove
            properties: "x,y"
            to: 0
            duration: box.bar.revealMs
            easing.type: Easing.OutCubic
        }
        NumberAnimation {
            target: settleScale
            properties: "xScale,yScale"
            to: 1
            duration: box.bar.revealMs
            easing.type: Easing.OutCubic
        }
    }

    Item {
        anchors.right: parent.right
        width: box.bar.cellWidth
        height: parent.height

        Rectangle {
            anchors.fill: parent
            anchors.topMargin: Theme.hairline
            visible: box.bar.chrome && hover.hovered
            color: Theme.windowBarHover
        }

        Rectangle {
            anchors.fill: parent
            anchors.topMargin: Theme.hairline
            visible: box.flash > 0
            opacity: box.flash
            color: Theme.barNewWidgetFlash
        }

        BarWidgetIcon {
            anchors.fill: parent
            unit: box.bar.cell
            kind: box.kind
            source: box.source
            percent: box.percent
            unplugged: box.unplugged
            level: box.level
            failed: box.failed
            vibrating: box.vibrating
            starts: box.starts
            symbol: box.symbol
            symbolActive: box.symbolActive
            ink: box.bar.ink
            activeInk: box.bar.activeInk
        }

        Rectangle {
            anchors.fill: parent
            visible: !box.usable
            color: box.bar.backdrop
            opacity: Theme.barDisabledOpacity
        }

        ActivityDot {
            visible: box.usable && box.rxLit
            anchors.left: parent.left
            anchors.leftMargin: box.bar.cell * box.bar.rxDotInset
            unit: box.bar.cell
            dotRadius: box.bar.dotRadius
            bottomInset: box.bar.dotBottomInset
            color: Theme.barRx
        }

        ActivityDot {
            visible: box.usable && box.txLit
            anchors.right: parent.right
            anchors.rightMargin: box.bar.cell * box.bar.txDotInset
            unit: box.bar.cell
            dotRadius: box.bar.dotRadius
            bottomInset: box.bar.dotBottomInset
            color: Theme.barTx
        }
    }

    HoverHandler {
        id: hover
        enabled: box.bar.chrome
        onHoveredChanged: {
            if (hovered)
                box.bar.tipBox = box
            else if (box.bar.tipBox === box)
                box.bar.tipBox = null
        }
    }

    TapHandler {
        id: tap
        acceptedButtons: Qt.LeftButton | Qt.RightButton
        onTapped: (point, button) => box.bar.list.Activate(box.index, box.mapToItem(null, point.position),
                                                           button === Qt.RightButton)
        onLongPressed: box.bar.list.Activate(box.index, box.mapToItem(null, point.position), true)
    }
}
