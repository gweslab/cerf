import QtQuick
import CerfStyle

PixelImage {
    property string name
    property color color: Material.foreground
    property int size: 20

    width: size
    height: size
    sourceSize: Qt.size(size, size)
    source: size > 0 && name !== "" ? IconSources.Tinted(name, color) : ""
}
