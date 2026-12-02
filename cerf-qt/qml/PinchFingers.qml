import QtQuick
import CerfStyle

Item {
    id: root
    property point base
    property point first
    property point second
    property bool touching

    readonly property real fingerSize: 36
    readonly property real baseSize: 10
    readonly property real ringWidth: 2

    component Finger: TouchMark {
        size: root.fingerSize
        ringWidth: root.ringWidth
        ring: root.touching ? Theme.overlayActive : Theme.tapBubbleRing
    }

    TouchMark {
        at: root.base
        size: root.baseSize
        color: Theme.tapBubbleRing
    }

    Finger {
        at: root.first
    }

    Finger {
        at: root.second
    }
}
