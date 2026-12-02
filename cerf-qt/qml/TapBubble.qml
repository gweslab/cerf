import QtQuick

TouchMark {
    id: bubble

    readonly property int fadeMs: 600
    readonly property real startScale: 0.5
    readonly property real endScale: 1.4

    size: 56
    ringWidth: 3

    ParallelAnimation {
        running: true
        NumberAnimation { target: bubble; property: "opacity"; from: 1; to: 0; duration: bubble.fadeMs }
        NumberAnimation { target: bubble; property: "scale"; from: bubble.startScale; to: bubble.endScale; duration: bubble.fadeMs }
        onFinished: bubble.destroy()
    }
}
