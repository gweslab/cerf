import QtQuick
import QtQuick.Controls.Material as M

M.SpinBox {
    id: spinBox

    up.indicator.implicitWidth: Theme.fieldHeight
    up.indicator.implicitHeight: Theme.fieldHeight
    down.indicator.implicitWidth: Theme.fieldHeight
    down.indicator.implicitHeight: Theme.fieldHeight

    background: FieldBackground {
        control: spinBox
    }
}
