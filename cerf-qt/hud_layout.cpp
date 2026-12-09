#include "hud_layout.h"

#include <algorithm>

namespace cerffrontend {

namespace {

using cerfcore::DbHud;
using cerfcore::HudAlign;
using cerfcore::HudNode;
using cerfcore::HudPanel;
using cerfcore::HudSide;

void Place(const HudNode& node, FrameRect rect, HudTurn turn, HudArrangement& out) {
    if (node.kind == HudNode::Kind::kButton || node.kind == HudNode::Kind::kDpad ||
        node.kind == HudNode::Kind::kSticker) {
        out.elements.push_back({&node, rect});
        return;
    }
    if (node.kind == HudNode::Kind::kSpace || node.children.empty()) return;
    const bool   is_row  = node.kind == HudNode::Kind::kRow;
    const bool   row     = is_row != (turn != HudTurn::kNone);
    const bool   reverse = turn == (is_row ? HudTurn::kCounterClockwise : HudTurn::kClockwise);
    const size_t count   = node.children.size();
    const auto   ordered = [&](size_t k) -> const HudNode& { return node.children[reverse ? count - 1 - k : k]; };
    double       total   = 0.0;
    for (const HudNode& child : node.children) total += child.grow;
    const double pitch = (row ? rect.w : rect.h) / total;
    double       at    = row ? rect.x : rect.y;
    for (size_t k = 0; k < count; ++k) {
        const HudNode& child  = ordered(k);
        const double   extent = pitch * child.grow;
        Place(child, row ? FrameRect{at, rect.y, extent, rect.h} : FrameRect{rect.x, at, rect.w, extent}, turn, out);
        at += extent;
    }
}

FramePoint Turned(double u, double v, HudTurn turn) {
    switch (turn) {
        case HudTurn::kClockwise:        return {1.0 - v, u};
        case HudTurn::kCounterClockwise: return {v, 1.0 - u};
        default:                         return {u, v};
    }
}

struct Grid {
    double across = 1.0;
    double down   = 1.0;
};

Grid GridOf(const HudNode& node) {
    if (node.kind != HudNode::Kind::kRow && node.kind != HudNode::Kind::kColumn) return {};
    const bool row = node.kind == HudNode::Kind::kRow;
    Grid       grid{0.0, 0.0};
    for (const HudNode& child : node.children) {
        const Grid inner = GridOf(child);
        if (row) {
            grid.across += child.grow;
            grid.down = std::max(grid.down, inner.down);
        } else {
            grid.down += child.grow;
            grid.across = std::max(grid.across, inner.across);
        }
    }
    return grid;
}

bool IsDevicePanel(const HudPanel& panel) { return !panel.device.empty(); }

HudExtent BoardExtent(const HudPanel& panel, double base, double cross) {
    const bool x_edge = HudAlongX(panel.side);
    return {(x_edge ? panel.width : panel.height) * (base + cross), (x_edge ? panel.height : panel.width) * base};
}

void PlaceIndicators(const HudPanel& panel, const HudPanelPlace& place, HudArrangement& out) {
    const FrameRect& r    = place.rect;
    const double     side = std::min(r.w, r.h);
    for (const cerfcore::HudIndicator& indicator : panel.indicators) {
        const FramePoint at     = Turned(indicator.x, indicator.y, place.turn);
        const double     tall   = indicator.size * side;
        const double     wide   = tall * indicator.aspect;
        const bool       turned = place.turn != HudTurn::kNone;
        const double     w      = turned ? tall : wide;
        const double     h      = turned ? wide : tall;
        out.elements.push_back({&indicator.node, FrameRect{r.x + at.x * r.w - w / 2.0, r.y + at.y * r.h - h / 2.0, w, h}});
    }
}

}

bool HudAlongX(HudSide side) { return side == HudSide::kTop || side == HudSide::kBottom; }

bool HudIsControl(const HudNode& node) { return node.kind == HudNode::Kind::kButton || node.kind == HudNode::Kind::kDpad; }

bool HudIsKeycap(const HudNode& node) { return HudIsControl(node) && node.button.face.lamp.object.empty(); }

double HudAligned(HudAlign align, double span, double extent) {
    switch (align) {
        case HudAlign::kStart: return 0.0;
        case HudAlign::kEnd:   return span - extent;
        default:               return (span - extent) / 2.0;
    }
}

void HudAddToSide(HudInsets& insets, HudSide side, double value) {
    switch (side) {
        case HudSide::kTop:    insets.top += value; break;
        case HudSide::kBottom: insets.bottom += value; break;
        case HudSide::kLeft:   insets.left += value; break;
        case HudSide::kRight:  insets.right += value; break;
    }
}

double HudOnSide(const HudInsets& insets, HudSide side) {
    switch (side) {
        case HudSide::kTop:    return insets.top;
        case HudSide::kBottom: return insets.bottom;
        case HudSide::kLeft:   return insets.left;
        default:               return insets.right;
    }
}

double HudBoardKey(const DbHud& hud, const cerfcore::DbLcdPanelSize& units) {
    if (std::none_of(hud.panels.begin(), hud.panels.end(), IsDevicePanel)) return 0.0;
    DbHud board = hud;
    std::erase_if(board.panels, IsDevicePanel);
    const HudFrame frame = HudOutside(board, units.width, units.height, units);
    return HudSmallest(HudArrange(frame).elements, HudIsControl,
                       [](const HudPlaced& placed) { return std::min(placed.rect.w, placed.rect.h); });
}

HudExtent HudDeviceExtent(const HudPanel& panel, double key) {
    const Grid grid   = GridOf(panel.root);
    const bool x_edge = HudAlongX(panel.side);
    return {(x_edge ? grid.across : grid.down) * key, (x_edge ? grid.down : grid.across) * key};
}

HudInsets HudEdgeDepths(const DbHud& hud, const cerfcore::DbLcdPanelSize& units) {
    const double key = HudBoardKey(hud, units);
    HudInsets    depths;
    for (const HudPanel& panel : hud.panels) {
        const bool   x_edge = HudAlongX(panel.side);
        const double base   = x_edge ? units.width : units.height;
        const double depth  = IsDevicePanel(panel) ? HudDeviceExtent(panel, key).depth : BoardExtent(panel, base, 0.0).depth;
        HudAddToSide(depths, panel.side, depth / base);
    }
    return depths;
}

HudFrame HudOutside(const DbHud& hud, double fb_w, double fb_h, const cerfcore::DbLcdPanelSize& units) {
    const double key = HudBoardKey(hud, units);
    HudFrame     frame{fb_w, fb_h, false, &hud.panels, {}};
    HudInsets    grown;
    for (const HudPanel& panel : hud.panels) {
        const bool      x_edge = HudAlongX(panel.side);
        const double    base   = x_edge ? units.width : units.height;
        const double    cross  = x_edge ? grown.left + grown.right : grown.top + grown.bottom;
        const HudExtent extent = IsDevicePanel(panel) ? HudDeviceExtent(panel, key) : BoardExtent(panel, base, cross);
        const double    depth  = extent.depth;
        const double    along  = extent.along;
        const double    span   = (x_edge ? fb_w : fb_h) + cross;
        const double  lo     = -(x_edge ? grown.left : grown.top);
        const double  at     = lo + HudAligned(panel.align, span, along);
        HudPanelPlace place{{}, lo, lo + span, panel.side, HudTurn::kNone};
        switch (panel.side) {
            case HudSide::kBottom: place.rect = {at, fb_h + grown.bottom, along, depth}; break;
            case HudSide::kTop:    place.rect = {at, -grown.top - depth, along, depth}; break;
            case HudSide::kRight:  place.rect = {fb_w + grown.right, at, depth, along}; break;
            case HudSide::kLeft:   place.rect = {-grown.left - depth, at, depth, along}; break;
        }
        HudAddToSide(grown, panel.side, depth);
        frame.places.push_back(place);
    }
    return frame;
}

ContentBox HudBox(const DbHud& hud, double fb_w, double fb_h) {
    if (fb_w <= 0.0 || fb_h <= 0.0) return {};
    double lo_x = 0.0, lo_y = 0.0, hi_x = fb_w, hi_y = fb_h;
    for (const HudPanelPlace& place : HudOutside(hud, fb_w, fb_h, hud.ScreenFor(fb_w, fb_h)).places) {
        const FrameRect& r = place.rect;
        lo_x = std::min(lo_x, r.x);
        lo_y = std::min(lo_y, r.y);
        hi_x = std::max(hi_x, r.x + r.w);
        hi_y = std::max(hi_y, r.y + r.h);
    }
    return {lo_x / fb_w, lo_y / fb_h, hi_x / fb_w, hi_y / fb_h};
}

void HudSurfaceFor(const DbHud& hud, double content_w, double content_h, double& fb_w, double& fb_h) {
    const auto fits = [&](const cerfcore::DbLcdPanelSize& units, double& w, double& h) {
        const HudInsets depths = HudEdgeDepths(hud, units);
        w = content_w - (depths.left + depths.right) * units.height;
        h = content_h - (depths.top + depths.bottom) * units.width;
        const cerfcore::DbLcdPanelSize& chosen = hud.ScreenFor(w, h);
        return chosen.width == units.width && chosen.height == units.height;
    };
    fb_w = fb_h = 0.0;
    for (const cerfcore::DbLcdPanelSize& units : hud.screens) {
        double w = 0.0, h = 0.0;
        if (fits(units, w, h) && w * h > fb_w * fb_h) {
            fb_w = w;
            fb_h = h;
        }
    }
    if (fb_w > 0.0 && fb_h > 0.0) return;
    fits(hud.ScreenFor(content_w, content_h), fb_w, fb_h);
}

HudArrangement HudArrange(const HudFrame& frame) {
    HudArrangement out;
    for (size_t i = 0; i < frame.places.size(); ++i) {
        const HudPanelPlace& place = frame.places[i];
        const HudPanel&      panel = (*frame.panels)[i];
        Place(panel.root, place.rect, place.turn, out);
        PlaceIndicators(panel, place, out);
    }
    return out;
}

HudArrangement HudArrangePanel(const HudNode& root, const FrameRect& rect, HudTurn turn) {
    HudArrangement out;
    Place(root, rect, turn, out);
    return out;
}

}
