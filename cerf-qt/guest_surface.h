#pragma once

#include "canvas_tab_view.h"
#include "qt_emulator_view.h"
#include "qt_frame_presenter.h"
#include "gesture_pointer.h"
#include "relative_mouse_relay.h"
#include "surface_cursor.h"
#include "surface_host_pointer.h"
#include "surface_overlays.h"
#include "surface_scroll.h"
#include "surface_text_input.h"
#include "surface_touch_host.h"
#include "touch_gestures.h"
#include "view_placement.h"

#include "canvas_input.h"
#include "host_input_method.h"
#include "hud_screen_layout.h"

#include <cerfcore/core/instance_gate.h>

#include <QMarginsF>
#include <QPointF>
#include <QSizeF>
#include "frame_view_item.h"
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <memory>
#include <vector>

namespace cerfcore {
enum class PointerKind;
}

class GuestSurface : public FrameViewItem,
                     public cerffrontend::CanvasInputHost,
                     public GesturePointerHost,
                     public QtEmulatorView {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QString pointerIcon READ PointerIcon NOTIFY pointerIconChanged)
    Q_PROPERTY(bool pointerMenu READ PointerMenu NOTIFY pointerMenuChanged)
    Q_PROPERTY(bool keyboardButton READ KeyboardButton NOTIFY keyboardButtonChanged)
    Q_PROPERTY(QMarginsF safeMargins READ SafeMargins WRITE SetSafeMargins RESET ResetSafeMargins NOTIFY
                   safeMarginsChanged)
    Q_PROPERTY(Qt::InputMethodHints inputMethodHints READ InputMethodHints CONSTANT)
    Q_PROPERTY(bool keyboardRequested READ KeyboardRequested NOTIFY keyboardRequestedChanged)
    Q_PROPERTY(SurfaceScroll* scroll READ Scroll CONSTANT)
    Q_PROPERTY(QSizeF barInsets READ BarInsets WRITE SetBarInsets NOTIFY barInsetsChanged)
    Q_PROPERTY(SurfaceOverlays* overlays READ Overlays CONSTANT)
    Q_PROPERTY(CanvasTabView* tabView READ TabView CONSTANT)

public:
    explicit GuestSurface(QQuickItem* parent = nullptr);
    ~GuestSurface() override;

    void SetTouch(bool touch);
    void Prepare(uint32_t surf_w, uint32_t surf_h);
    void ShowContent(cerfcore::CerfEmulator& emu);
    void Attach(cerfcore::CerfEmulator& emu);
    void Detach();
    void ShowCards(cerfcore::CerfEmulator& emu);

    SurfaceOverlays*              Overlays() { return &overlays_; }
    CanvasTabView*                TabView() { return &tab_view_; }
    void                          SetGuestSurfaceSize(uint32_t w, uint32_t h) override;
    void                          SetPresentation(const cerffrontend::ViewPresentation& presentation) override;
    uint32_t                      GuestSurfaceWidth() const override;
    uint32_t                      GuestSurfaceHeight() const override;
    cerffrontend::ViewportLayout& Layout() { return presenter_->Layout(); }
    void                          Refit();
    void                          Relayout();
    ViewMode                      CurrentViewMode() const { return placement_.Mode(); }
    void                          SetViewMode(ViewMode mode);
    cerffrontend::ViewportMode    ViewportMode() const { return presenter_->Layout().Mode(); }
    int                           IntegerFactor() const { return presenter_->Layout().IntegerFactor(); }
    void                          SetViewportMode(cerffrontend::ViewportMode mode);
    void                          SetIntegerScale(int factor);
    void                          SetFramebufferActive(bool active) override;
    void                          Repaint() override { update(); }
    bool CaptureSurface(cerfcore::FrameSource& source, std::vector<uint32_t>& out, uint32_t& w,
                        uint32_t& h) override;
    void RequestShadedCapture() override;
    qreal                         Dpr() const;
    QSize                         ScreenRegionFor(QSizeF logical, const QMarginsF& safe) const;
    void                          ApplyPlacement();
    ViewPlacement&                PlacementState() { return placement_; }
    GesturePointer&               Pointer() { return pointer_; }
    const cerfcore::InstanceGate& Gate() const { return gate_; }
    cerfcore::PointerKind         ActiveKind() const;
    void SendCanvasMouse(cerffrontend::CanvasMouse::Kind kind, cerffrontend::MouseButton button, QPointF device_at,
                         uint32_t held) override;

    bool      CursorMode() const { return cursor_mode_; }
    void      SetCursorMode(bool on);
    bool      RelativePointer() const { return relative_pointer_; }
    QString   PointerIcon() const;
    bool      PointerMenu() const { return pointer_menu_; }
    bool      KeyboardButton() const { return text_.Keyboard().Offered(); }
    QMarginsF SafeMargins() const { return safe_margins_; }
    QSizeF    BarInsets() const { return bar_insets_; }
    void      SetBarInsets(const QSizeF& insets);
    void      SetSafeMargins(const QMarginsF& margins);
    void      ResetSafeMargins() { SetSafeMargins(QMarginsF()); }

    Qt::InputMethodHints InputMethodHints() const { return ::InputMethodHints(); }
    bool                 KeyboardRequested() const { return text_.Keyboard().Requested(); }
    SurfaceScroll*       Scroll() { return &scroll_; }

    Q_INVOKABLE void ToggleKeyboard();

    void SetMouseCapture(bool on) override;
    bool HasMouseCapture() const override { return grabbing_; }
    void FocusCanvas() override;
    void SetPointerHidden(bool hidden) override;
    bool WarpPointerTo(int x, int y) override;
    bool LockPointer() override;
    void UnlockPointer() override;
    void ClientSize(int& width, int& height) const override;
    bool HostToGuest(int x, int y, int& sx, int& sy) const override;
    void ClampGuest(int& sx, int& sy) const override;

signals:
    void threeFingerTapped();
    void pointerIconChanged();
    void pointerMenuChanged();
    void keyboardButtonChanged();
    void safeMarginsChanged();
    void barInsetsChanged();
    void keyboardRequestedChanged();
    void viewportChanged();

protected:
    void     geometryChange(const QRectF& new_geometry, const QRectF& old_geometry) override;
    void     itemChange(ItemChange change, const ItemChangeData& value) override;
    void     mousePressEvent(QMouseEvent* event) override;
    void     mouseMoveEvent(QMouseEvent* event) override;
    void     mouseReleaseEvent(QMouseEvent* event) override;
    void     mouseUngrabEvent() override;
    void     hoverEnterEvent(QHoverEvent* event) override;
    void     hoverMoveEvent(QHoverEvent* event) override;
    void     hoverLeaveEvent(QHoverEvent* event) override;
    void     wheelEvent(QWheelEvent* event) override;
    void     touchEvent(QTouchEvent* event) override;
    void     touchUngrabEvent() override;
    void     keyPressEvent(QKeyEvent* event) override;
    void     keyReleaseEvent(QKeyEvent* event) override;
    void     focusOutEvent(QFocusEvent* event) override;
    QVariant inputMethodQuery(Qt::InputMethodQuery query) const override;
    void     inputMethodEvent(QInputMethodEvent* event) override;
    bool     eventFilter(QObject* watched, QEvent* event) override;
    void     PixelScaleChanged() override { Relayout(); }

private:
    void                  HoldPointer(bool on);
    void                  RefreshRelativePointer();
    void                  RefreshPointerMenu();
    ViewArea              AreaFor(QSizeF logical, const QMarginsF& safe) const;
    void                  RefreshViewport();
    void                  SyncPlacementSurface();
    void                  RouteMouse(QMouseEvent* event, cerffrontend::CanvasMouse::Kind kind);
    void                  ApplyHostCursor(QPointF device_at);
    SurfaceCursor::View   CursorView() const;
    void                  RouteKey(QKeyEvent* event, bool key_up);
    bool                  RelativeGuestPointer() const override;
    QRectF                VisibleImage() const override;
    double                GuestScale() const override;
    void                  SendRelative(int dx, int dy, uint32_t buttons) override;
    const FrameLayers*    PresentLayers() override;

    enum class MouseRoute : uint8_t { kNone, kRelative, kCanvas };

    cerfcore::InstanceGate             gate_;
    bool                               touch_ = false;
    SurfaceHostPointer                 host_pointer_{*this, gate_};
    SurfaceScroll                      scroll_;
    std::unique_ptr<QtFramePresenter>  presenter_;
    SurfaceTouchHost                   touch_host_{*this};
    TouchGestures                      gestures_{touch_host_};
    GesturePointer                     pointer_{*this};
    RelativeMouseRelay                 relative_mouse_{touch_host_};
    SurfaceTextInput                   text_{*this, gate_};
    ViewPlacement                      placement_;
    SurfaceCursor                      cursor_;
    SurfaceOverlays                    overlays_;
    CanvasTabView                      tab_view_;
    QMarginsF                          safe_margins_;
    QSizeF                             bar_insets_;
    bool                               cursor_mode_      = false;
    bool                               relative_pointer_ = false;
    bool                               pointer_menu_     = true;
    bool                               grabbing_         = false;
    bool                               from_touch_       = true;
    bool                               pressed_          = false;
    bool                               touching_         = false;
    MouseRoute                         mouse_route_      = MouseRoute::kNone;
};
