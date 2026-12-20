import QtQuick
import QtQuick.Layouts
import CerfStyle

PageFooter {
    id: footer
    property bool mobile: false
    property string actionName: ""
    property bool actionEnabled: true
    property bool backShown: true
    property bool cancelShown: true
    property alias actions: actionRow.data
    signal back()
    signal action()
    signal cancel()

    Button {
        visible: !footer.mobile && footer.backShown
        text: qsTr("Back")
        onClicked: footer.back()
    }
    RowLayout {
        id: actionRow
        visible: !footer.mobile && children.length > 0
        spacing: Theme.spaceS
    }
    Button {
        visible: !footer.mobile && footer.actionName !== ""
        text: footer.actionName
        highlighted: true
        enabled: footer.actionEnabled
        onClicked: footer.action()
    }
    Button {
        visible: !footer.mobile && footer.cancelShown
        text: footer.actionName !== "" ? qsTr("Cancel") : qsTr("Close")
        onClicked: footer.cancel()
    }
}
