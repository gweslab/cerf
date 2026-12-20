import QtQuick
import QtQuick.Dialogs
import QtQuick.Layouts
import CerfStyle

WizardPage {
    id: page
    property real progress: 0
    property bool insertAfterSave: false

    function inform(message) {
        Dialogs.inform(page, qsTr("File system manager"), message)
    }

    function report(error) {
        if (error !== "")
            inform(error)
    }

    function prompt(title, text, value, done) {
        const dialog = promptDialog.createObject(page, {"title": title, "prompt": text, "value": value})
        dialog.done.connect(done)
        dialog.open()
    }

    function runReplacing(replaced, run) {
        if (replaced.length === 0) {
            run()
            return
        }
        Dialogs.ask(page, {"title": qsTr("Replace items"),
                           "message": qsTr("These items already exist and will be replaced:\n%1")
                                      .arg(replaced.join("\n"))}, run)
    }

    function addHost(folder, paths) {
        if (paths.length === 0)
            return
        page.runReplacing(DiskImageSession.Replaced(folder, paths),
                          () => page.report(DiskImageSession.AddHost(folder, paths)))
    }

    function copyOut(ids, folder) {
        page.runReplacing(DiskImageSession.CopyOutReplaced(ids, folder),
                          () => page.report(DiskImageSession.CopyOut(ids, folder)))
    }

    function saveAs(insert) {
        insertAfterSave = insert
        saveDialog.open()
    }

    footerStacked: page.narrow
    footerCancel: false
    footerLeading: [
        DiskImageFormatFields {}
    ]
    footerActions: [
        DiskImageSaveButtons {
            onSaveAsRequested: insert => page.saveAs(insert)
            onFailed: message => page.inform(message)
        }
    ]
    barActions: [
        DiskImageSaveButtons {
            bar: true
            onSaveAsRequested: insert => page.saveAs(insert)
            onFailed: message => page.inform(message)
        }
    ]
    filters: [
        DiskImageFormatFields {}
    ]

    Connections {
        target: DiskImageSession
        function onJobUpdated(job) {
            page.progress = job.totalBytes > 0 ? job.doneBytes / job.totalBytes : 0
            if (job.running)
                return
            if (job.error !== "")
                page.inform(job.error)
            else if (job.done && !job.save)
                hostPane.refresh()
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: Theme.spaceS

        TabBar {
            id: tabs
            Layout.fillWidth: true
            visible: page.mobile
            TabButton {
                text: qsTr("Host")
            }
            TabButton {
                text: qsTr("Image")
            }
        }
        GridLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            columns: page.mobile ? 1 : 3
            columnSpacing: 0

            DiskImageHostPane {
                id: hostPane
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.preferredWidth: 0
                visible: !page.mobile || tabs.currentIndex === 0
                mobile: page.mobile
                onAddRequested: paths => page.addHost(imagePane.folder, paths)
                onCopyOutRequested: folder => page.copyOut(imagePane.selectedIds(), folder)
            }
            Divider {
                Layout.fillHeight: true
                vertical: true
                visible: !page.mobile
            }
            DiskImageImagePane {
                id: imagePane
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.preferredWidth: 0
                visible: !page.mobile || tabs.currentIndex === 1
                mobile: page.mobile
                onAddRequested: folder => page.addHost(folder, hostPane.selectedPaths())
                onHostFilesDropped: (folder, urls) => page.addHost(folder, urls.map(u => FileAccess.LocalPath(u)))
                onCopyOutRequested: ids => page.copyOut(ids, hostPane.folder)
                onRenameRequested: entry => page.prompt(qsTr("Rename"), qsTr("New name:"), entry.name,
                                                        name => page.report(DiskImageSession.Rename(entry.id, name)))
                onNewFolderRequested: folder => page.prompt(qsTr("New folder"), qsTr("Folder name:"), "",
                                                            name => page.report(DiskImageSession.NewFolder(folder, name)))
            }
        }
        CaptionLabel {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spaceXL
            Layout.rightMargin: Theme.spaceXL
            visible: DiskImageSession.held
            text: qsTr("A running device uses this image. Save your changes to another file.")
            wrapMode: Text.Wrap
        }
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spaceXL
            Layout.rightMargin: Theme.spaceXL
            Layout.bottomMargin: Theme.spaceS
            spacing: Theme.spaceS
            visible: DiskImageSession.busy

            ProgressBar {
                Layout.fillWidth: true
                value: page.progress
            }
            Button {
                text: qsTr("Cancel")
                onClicked: DiskImageSession.Cancel()
            }
        }
    }

    Component {
        id: promptDialog
        TextPromptDialog {}
    }

    FileDialog {
        id: saveDialog
        title: qsTr("Save the disk image")
        fileMode: FileDialog.SaveFile
        nameFilters: [qsTr("Disk images (*.img)"), qsTr("All files (*)")]
        defaultSuffix: "img"
        onAccepted: page.report(DiskImageSession.SaveAs(selectedFile, page.insertAfterSave))
    }
}
