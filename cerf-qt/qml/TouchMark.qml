import QtQuick
import CerfStyle

Rectangle {
    property point at
    property real size
    property real ringWidth
    property color ring: Theme.tapBubbleRing

    x: at.x - width / 2
    y: at.y - height / 2
    width: size
    height: size
    radius: width / 2
    color: Theme.tapBubble
    border.color: ring
    border.width: ringWidth
}
