import QtQuick
import QtQuick.Effects
import CerfStyle
import Cerfman

ScreenWindow {
    id: root
    property alias surface: guestSurface
    property alias controller: controller
    readonly property QtObject widgetBar: root.touch ? stripWidgets.list : null
    readonly property QtObject statusBar: footerLoader.item ? footerLoader.item.list : null
    readonly property QtObject overlayArea: root.touch ? overlayTouch : null
    property var openDialogs: []
    property var menuTree: null
    property bool chromeShown: true
    readonly property bool modalChildren: false
    property bool touch: Theme.touchPlatform
    readonly property int stripSlideMs: 150
    readonly property int stripDismissPull: 24
    readonly property real stripUnit: 2

    title: ProductLinks.productName

    Component.onCompleted: WindowLifetime.DeleteWhenClosed(root)
    onActiveChanged: {
        if (!root.touch)
            return
        if (active)
            floatingBar.reveal()
        else if (menuTree !== null)
            menuTree.closeTree()
    }
    onChromeHeightChanged: {
        if (!root.touch)
            controller.ChromeChanged()
    }

    menuBar: Loader {
        id: menuRow
        active: !root.touch && !NativeMenuBar.active
        visible: active && root.chromeShown
        sourceComponent: HostMenuBar {
            titles: controller.menuTitles
            contentFor: (index, menu) => controller.Menu(index, menu)
            hudButton: true
            hudShown: controller.hudShown
            hudAvailable: controller.hudAvailable
            onPicked: (menu, id) => controller.MenuPicked(menu, id)
            onMenuOpening: controller.MenuOpening()
            onMenuClosing: controller.MenuClosing()
            onHudToggled: controller.ToggleHud()
        }
    }

    footer: Loader {
        id: footerLoader
        active: !root.touch
        visible: active && root.chromeShown
        sourceComponent: WidgetBar {
            chrome: true
            backdrop: Theme.windowBarBg
            maxHeight: controller.chromeHeightLimit - (menuRow.visible ? menuRow.height : 0)
            menuOpen: root.menuTree !== null || controller.nativeMenuShown
                      || (menuRow.item !== null && menuRow.item.menuOpen)
        }
    }

    EmulatorController {
        id: controller
    }

    Instantiator {
        model: ["topPadding", "bottomPadding", "leftPadding", "rightPadding"]
        delegate: Binding {
            required property string modelData
            target: root
            property: modelData
            value: 0
            when: Theme.touchPlatform
        }
    }

    GuestSurface {
        id: guestSurface
        anchors.fill: parent
        barInsets: Qt.size(verticalBar.visible ? verticalBar.width : 0, horizontalBar.visible ? horizontalBar.height : 0)
        fillColor: guestSurface.tabView.bootShown || guestSurface.tabView.consoleShown ? Theme.canvasTabBg : Theme.screenBg
        safeMargins: Theme.touchPlatform ? SafeArea.margins : undefined
        layer.enabled: guestSurface.overlays.dimmed
        layer.effect: MultiEffect {
            saturation: Theme.pausedSaturation
        }
    }

    Item {
        x: guestSurface.x + guestSurface.overlays.canvas.x
        y: guestSurface.y + guestSurface.overlays.canvas.y
        width: guestSurface.overlays.canvas.width
        height: guestSurface.overlays.canvas.height
        clip: true

        BootSplash {
            anchors.fill: parent
            visible: guestSurface.tabView.bootShown
            view: guestSurface.tabView
            uiFamily: guestSurface.overlays.uiFamily
            monoFamily: guestSurface.overlays.monoFamily
            pixelScale: guestSurface.overlays.pixelScale
            safeMargins: guestSurface.safeMargins
        }

        HardwareConsole {
            anchors.fill: parent
            visible: guestSurface.tabView.consoleShown
            view: guestSurface.tabView
            monoFamily: guestSurface.overlays.monoFamily
            pixelScale: guestSurface.overlays.pixelScale
            insetLeft: root.touch ? guestSurface.safeMargins.left : 0
            insetTop: root.touch ? guestSurface.safeMargins.top : 0
            insetRight: root.touch ? guestSurface.safeMargins.right : 0
            insetBottom: root.touch ? guestSurface.safeMargins.bottom : 0
        }

        Rectangle {
            anchors.fill: parent
            visible: guestSurface.overlays.dimmed
            color: Theme.pausedVeil
            opacity: Theme.pausedVeilOpacity
        }

        HudLayer {
            anchors.fill: parent
            model: guestSurface.overlays.hud
            uiFamily: guestSurface.overlays.uiFamily
            monoFamily: guestSurface.overlays.monoFamily
            pixelScale: guestSurface.overlays.pixelScale.y
        }

        NotificationCards {
            width: Math.min(parent.width, guestSurface.width - guestSurface.barInsets.width)
            height: Math.min(parent.height, guestSurface.height - guestSurface.barInsets.height)
            model: guestSurface.overlays.cards
            overlays: guestSurface.overlays
            uiFamily: guestSurface.overlays.uiFamily
            pixelScale: guestSurface.overlays.pixelScale.y
        }

        SurfaceCursorItem {
            anchors.fill: parent
            overlays: guestSurface.overlays
        }

        ArrowCursor {
            visible: guestSurface.overlays.arrowShown
            at: guestSurface.overlays.arrowAt
        }

        PinchFingers {
            anchors.fill: parent
            visible: guestSurface.overlays.pinchShown
            base: guestSurface.overlays.pinchBase
            first: guestSurface.overlays.pinchFirst
            second: guestSurface.overlays.pinchSecond
            touching: guestSurface.overlays.pinchTouching
        }
    }

    ScrollBar {
        id: verticalBar
        visible: !root.touch && guestSurface.scroll.vertical
        orientation: Qt.Vertical
        policy: ScrollBar.AlwaysOn
        anchors.top: parent.top
        anchors.right: parent.right
        anchors.bottom: horizontalBar.visible ? horizontalBar.top : parent.bottom
        size: guestSurface.scroll.verticalSize
        position: guestSurface.scroll.verticalPosition
        onPositionChanged: {
            if (pressed)
                guestSurface.scroll.ScrollTo(false, position)
        }
    }

    ScrollBar {
        id: horizontalBar
        visible: !root.touch && guestSurface.scroll.horizontal
        orientation: Qt.Horizontal
        policy: ScrollBar.AlwaysOn
        anchors.left: parent.left
        anchors.right: verticalBar.visible ? verticalBar.left : parent.right
        anchors.bottom: parent.bottom
        size: guestSurface.scroll.horizontalSize
        position: guestSurface.scroll.horizontalPosition
        onPositionChanged: {
            if (pressed)
                guestSurface.scroll.ScrollTo(true, position)
        }
    }

    OverlayTouchArea {
        id: overlayTouch
        anchors.fill: parent
        visible: root.touch
    }

    Rectangle {
        id: strip
        property bool shown: false
        property bool shownByKeyboard: false
        property var buttons: []
        width: root.width
        height: stripRow.height + strip.WindowInsets.bottom
        y: shown ? root.height - height : root.height
        visible: root.touch && y < root.height
        color: Theme.overlayStrip

        onShownChanged: {
            if (!shown)
                return
            buttons = controller.RowButtons(guestSurface.keyboardRequested)
            stripScroll.stop()
            stripFlick.contentX = 0
        }

        Behavior on y {
            NumberAnimation {
                duration: root.stripSlideMs
            }
        }

        DragHandler {
            property real pulled: 0
            target: null
            xAxis.enabled: false
            onActiveTranslationChanged: pulled = activeTranslation.y
            onActiveChanged: {
                if (!active && pulled > root.stripDismissPull)
                    strip.shown = false
                pulled = 0
            }
        }

        readonly property real widgetsPage: Math.min(widgetArea.x, Math.max(0, stripFlick.contentWidth - stripFlick.width))
        readonly property bool paged: widgetsPage > 0
        readonly property real pageProgress: paged ? Math.max(0, Math.min(1, stripFlick.contentX / widgetsPage)) : 0

        NumberAnimation {
            id: stripScroll
            target: stripFlick
            property: "contentX"
            duration: root.stripSlideMs
        }

        Flickable {
            id: stripFlick
            width: strip.width
            height: stripRow.height
            contentWidth: stripRow.width
            contentHeight: height
            flickableDirection: Flickable.HorizontalFlick
            boundsBehavior: Flickable.StopAtBounds
            clip: true

            Row {
                id: stripRow
                spacing: 0
                topPadding: Theme.spaceM
                bottomPadding: Theme.spaceM

                Repeater {
                    model: strip.buttons
                    delegate: SpecialKeyButton {
                        required property var modelData
                        required property int index
                        anchors.verticalCenter: parent.verticalCenter
                        leadingInset: index === 0 ? guestSurface.safeMargins.left : 0
                        label: modelData.label
                        symbol: modelData.symbol
                        held: controller.heldRowKeys.includes(modelData.vk)
                        holdMs: controller.rowHoldMs
                        Accessible.name: modelData.label
                        onKeyDown: controller.PressRowButton(modelData.index)
                        onKeyUp: controller.ReleaseRowButton(modelData.index)
                        onKeyCanceled: controller.CancelRowButton(modelData.index)
                        onHeldLong: controller.HoldRowButton(modelData.index)
                    }
                }
                Item {
                    id: widgetArea
                    readonly property real leadingInset: strip.buttons.length === 0 ? guestSurface.safeMargins.left : 0
                    readonly property real trailingInset: guestSurface.safeMargins.right
                    anchors.verticalCenter: parent.verticalCenter
                    width: leadingInset + stripWidgets.width + trailingInset
                    height: stripWidgets.height

                    WidgetBar {
                        id: stripWidgets
                        strip: true
                        unit: root.stripUnit
                        backdrop: Theme.overlayStrip
                        ink: Theme.overlayIcon
                        activeInk: Theme.overlayActive
                        x: widgetArea.leadingInset
                        width: implicitWidth
                        height: implicitHeight
                    }
                }
            }
        }
    }

    Connections {
        target: Theme.touchPlatform ? SystemBars : null
        function onShown() {
            floatingBar.reveal()
        }
    }

    Connections {
        target: Qt.application
        enabled: root.touch
        function onStateChanged() {
            if (Qt.application.state === Qt.ApplicationActive)
                floatingBar.reveal()
        }
    }

    Connections {
        target: guestSurface
        function onThreeFingerTapped() {
            floatingBar.reveal()
        }
        function onKeyboardRequestedChanged() {
            strip.buttons = controller.RowButtons(guestSurface.keyboardRequested)
            if (guestSurface.keyboardRequested) {
                if (!strip.shown) {
                    strip.shownByKeyboard = true
                    strip.shown = true
                }
            } else if (strip.shownByKeyboard) {
                strip.shownByKeyboard = false
                strip.shown = false
            }
        }
    }

    FloatingBar {
        id: floatingBar
        z: 1
        touch: root.touch
        surface: guestSurface
        emulator: controller
        areaWidth: root.width
        areaHeight: root.height
        stripShown: strip.shown
        stripPaged: strip.paged
        stripProgress: strip.pageProgress
        busy: strip.shown || root.menuTree !== null || root.openDialogs.length > 0
        onStripRequested: root.cycleStrip()
        onFaded: {
            if (Theme.touchPlatform && root.active && root.visibility === Window.FullScreen)
                SystemBars.Hide()
        }
    }

    ToolTip {
        id: hint
        property int bottomGap: 0
        x: (root.width - width) / 2
        y: (root.touch ? strip.y : root.contentItem.height) - height - bottomGap
    }

    ToolTip {
        id: anchoredHint
        property rect anchor: Qt.rect(0, 0, 0, 0)
        parent: Overlay.overlay
        x: Math.max(0, Math.min(Overlay.overlay.width - width, anchor.x + (anchor.width - width) / 2))
        y: anchor.y - height - Theme.spaceS
    }

    Component {
        id: tapBubble
        TapBubble {}
    }

    Component {
        id: menuComponent
        EmulatorMenu {
            onPicked: id => controller.MenuPicked(null, id)
            onAboutToShow: controller.MenuOpening()
            onAboutToHide: controller.MenuClosing()
        }
    }

    Component {
        id: externalDisplayComponent
        ExternalDisplayBox {
            area: Qt.rect(guestSurface.safeMargins.left, guestSurface.safeMargins.top,
                          root.width - guestSurface.safeMargins.left - guestSurface.safeMargins.right,
                          root.height - guestSurface.safeMargins.top - guestSurface.safeMargins.bottom)
            bottomLimit: strip.visible ? strip.y : root.height
        }
    }

    function cycleStrip() {
        if (!strip.shown) {
            strip.shown = true
            return
        }
        if (strip.paged && stripFlick.contentX < strip.widgetsPage - 1) {
            stripScroll.stop()
            stripScroll.from = stripFlick.contentX
            stripScroll.to = strip.widgetsPage
            stripScroll.start()
            return
        }
        strip.shownByKeyboard = false
        strip.shown = false
    }

    function showMenu(model, x, y) {
        if (menuTree !== null)
            menuTree.destroy()
        const menu = menuComponent.createObject(Overlay.overlay, {"model": model})
        menu.branchClosed.connect(() => Qt.callLater(root.settleMenu))
        menuTree = menu
        menu.noteOpenerPointer(Overlay.overlay.mapToGlobal(x, y))
        menu.popup(x, y)
    }

    function settleMenu() {
        if (menuTree === null || menuTree.treeVisible())
            return
        menuTree.destroy()
        menuTree = null
    }

    function goBack() {
        floatingBar.reveal()
        if (openDialogs.length > 0) {
            openDialogs[openDialogs.length - 1].close()
            return true
        }
        if (menuTree !== null && menuTree.treeVisible())
            menuTree.closeTree()
        else
            controller.RequestClose()
        return true
    }

    function createExternalDisplay() {
        return externalDisplayComponent.createObject(root.contentItem)
    }

    function showTapBubble(x, y) {
        tapBubble.createObject(root.contentItem, {"at": Qt.point(x, y)})
    }

    function showHint(text, ms, gap) {
        hint.bottomGap = gap
        hint.show(text, ms)
    }

    function showHintAt(text, ms, anchor) {
        anchoredHint.anchor = anchor
        anchoredHint.show(text, ms)
    }

    function openSettings(page, deviceLine) {
        Dialogs.openSettings(root, page, deviceLine)
    }

    function openTutorial() {
        Dialogs.openTutorial(root)
    }

    function createDialog(name, properties) {
        if (menuTree !== null)
            menuTree.closeTree()
        const dialog = Qt.createComponent(name + ".qml").createObject(root.contentItem, properties)
        openDialogs = openDialogs.concat([dialog])
        const ended = dialog.closed !== undefined ? dialog.closed : dialog.finished
        ended.connect(() => { openDialogs = openDialogs.filter(d => d !== dialog) })
        return dialog
    }

    function closeDialogs() {
        for (const dialog of openDialogs.slice()) dialog.close()
    }
}
