import QtQuick

Item {
    id: root
    property alias source: image.source
    property alias sourceSize: image.sourceSize

    implicitWidth: image.implicitWidth
    implicitHeight: image.implicitHeight

    DevicePixelAnchor {
        id: corner
        x: (root.width - corner.drawnSize.width) / 2
        y: (root.height - corner.drawnSize.height) / 2
        textureSize: image.sourceSize
    }

    Image {
        id: image
        x: corner.x + corner.offset.x
        y: corner.y + corner.offset.y
        width: corner.drawnSize.width
        height: corner.drawnSize.height
    }
}
