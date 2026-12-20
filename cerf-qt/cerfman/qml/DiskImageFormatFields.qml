import QtQuick
import QtQuick.Layouts
import CerfStyle

RowLayout {
    spacing: Theme.spaceS
    enabled: !DiskImageSession.busy

    ComboBox {
        Accessible.name: qsTr("File system")
        model: [{"key": "fat16", "text": qsTr("FAT16")}, {"key": "fat32", "text": qsTr("FAT32")}]
        textRole: "text"
        valueRole: "key"
        currentIndex: count > 0 ? indexOfValue(DiskImageSession.fileSystem) : -1
        onActivated: DiskImageSession.fileSystem = currentValue
    }
    SpinBox {
        Accessible.name: qsTr("Size (MB)")
        editable: true
        from: DiskImageSession.minimumMb
        to: Math.max(DiskImageSession.minimumMb, DiskImageSession.maximumMb)
        value: DiskImageSession.sizeMb
        onValueModified: DiskImageSession.sizeMb = value
    }
    Label {
        text: qsTr("MB")
    }
    CaptionLabel {
        visible: !DiskImageSession.fits
        text: qsTr("The files do not fit this file system.")
    }
}
