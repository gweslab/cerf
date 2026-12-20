import QtQuick
import QtQuick.Dialogs
import QtQuick.Layouts
import CerfStyle

WizardPage {
    id: page
    property var recent: DiskImageSession.Recent()

    function report(error) {
        recent = DiskImageSession.Recent()
        if (error !== "")
            Dialogs.inform(page, qsTr("File system manager"), error)
    }

    footerBack: false
    footerCancel: false
    footerLeading: [
        DiskImageOpenButtons {
            onOpenRequested: openDialog.open()
        }
    ]
    barActions: [
        DiskImageOpenButtons {
            bar: true
            onOpenRequested: openDialog.open()
        }
    ]
    StackView.onActivated: recent = DiskImageSession.Recent()

    Connections {
        target: DiskImageSession
        function onTargetChanged() {
            page.recent = DiskImageSession.Recent()
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: Theme.spaceS

        SectionLabel {
            Layout.leftMargin: Theme.spaceXL
            Layout.rightMargin: Theme.spaceXL
            Layout.topMargin: Theme.spaceL
            text: qsTr("Recent images")
        }
        CaptionLabel {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spaceXL
            Layout.rightMargin: Theme.spaceXL
            visible: page.recent.length === 0
            text: qsTr("No recent images.")
        }
        TableListView {
            model: page.recent
            delegate: RowDelegate {
                required property var modelData
                width: ListView.view.width
                columns: 2
                onClicked: page.report(DiskImageSession.OpenImage(modelData.path))

                Label {
                    text: modelData.name
                }
                CaptionLabel {
                    Layout.fillWidth: true
                    visible: text !== modelData.name
                    text: FileAccess.DisplayText(modelData.path)
                    elide: Text.ElideLeft
                }
            }
        }
    }

    FileDialog {
        id: openDialog
        title: qsTr("Open a disk image")
        nameFilters: [qsTr("Disk images (*.img *.ima *.bin)"), qsTr("All files (*)")]
        onAccepted: page.report(DiskImageSession.OpenPicked(selectedFile))
    }
}
