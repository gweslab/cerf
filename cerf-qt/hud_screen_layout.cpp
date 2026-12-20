#include "hud_screen_layout.h"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <limits>

namespace cerffrontend {

namespace {

using cerfcore::DbHud;
using cerfcore::DbLcdPanelSize;
using cerfcore::HudNode;
using cerfcore::HudPanel;
using cerfcore::HudSide;

constexpr double kFingerDp = 64.0;

struct Slot {
    HudSide side   = HudSide::kBottom;
    HudTurn turn   = HudTurn::kNone;
    double  along  = 0.0;
    double  depth  = 0.0;
    bool    device = false;
};

struct Scales {
    double board  = 0.0;
    double device = 0.0;

    double Of(const Slot& slot) const { return slot.device ? device : board; }
};

struct Fit {
    Scales scales;
    double framebuffer = 0.0;
};

bool HasDpad(const HudNode& node, bool full) {
    if (node.kind == HudNode::Kind::kDpad) return !full || (!node.dpad.left.empty() && !node.dpad.right.empty());
    return std::any_of(node.children.begin(), node.children.end(),
                       [full](const HudNode& child) { return HasDpad(child, full); });
}

bool KeyMatrix(const HudNode& root) {
    return root.kind == HudNode::Kind::kColumn && root.children.size() >= 2 &&
           std::all_of(root.children.begin(), root.children.end(),
                       [](const HudNode& child) { return child.kind == HudNode::Kind::kRow; });
}

bool CanCross(const HudNode& root) {
    if (!KeyMatrix(root)) return true;
    size_t longest = 0;
    for (const HudNode& row : root.children) longest = std::max(longest, row.children.size());
    return root.children.size() >= longest;
}

Slot NativeSlot(const HudPanel& panel, const DbLcdPanelSize& units, double key) {
    if (!panel.device.empty()) {
        const HudExtent extent = HudDeviceExtent(panel, key);
        return {panel.side, HudTurn::kNone, extent.along, extent.depth, true};
    }
    const bool   x_edge = HudAlongX(panel.side);
    const double edge   = x_edge ? units.width : units.height;
    return {panel.side, HudTurn::kNone, (x_edge ? panel.width : panel.height) * edge,
            (x_edge ? panel.height : panel.width) * edge};
}

bool IsRocker(const HudNode& node) {
    return node.kind == HudNode::Kind::kDpad && node.dpad.left.empty() && node.dpad.right.empty();
}

double RockerDepth(const HudNode& root, double along, double depth, HudTurn turn) {
    const HudArrangement at   = HudArrangePanel(root, FrameRect{0.0, 0.0, along, depth}, turn);
    const HudArrangement more = HudArrangePanel(root, FrameRect{0.0, 0.0, along, depth + 1.0}, turn);
    double               need = depth;
    for (size_t i = 0; i < at.elements.size(); ++i) {
        const FrameRect& cell = at.elements[i].rect;
        if (!IsRocker(*at.elements[i].node) || cell.h >= cell.w) continue;
        need = std::max(need, depth + (cell.w - cell.h) / (more.elements[i].rect.h - cell.h));
    }
    return need;
}

HudSide CounterClockwiseOf(HudSide side) {
    switch (side) {
        case HudSide::kTop:    return HudSide::kLeft;
        case HudSide::kLeft:   return HudSide::kBottom;
        case HudSide::kBottom: return HudSide::kRight;
        default:               return HudSide::kTop;
    }
}

HudTurn TurnBetween(HudSide from, HudSide to) {
    return CounterClockwiseOf(from) == to ? HudTurn::kCounterClockwise : HudTurn::kClockwise;
}

Slot Crossed(Slot slot, HudSide side, const HudNode& root) {
    slot.turn = KeyMatrix(root) ? HudTurn::kNone : TurnBetween(slot.side, side);
    slot.side = side;
    if (slot.turn != HudTurn::kNone && HudAlongX(side))
        slot.depth = RockerDepth(root, slot.along, slot.depth, slot.turn);
    return slot;
}

int PrimaryPanel(const std::vector<HudPanel>& panels) {
    for (size_t i = 0; i < panels.size(); ++i)
        if (HasDpad(panels[i].root, true)) return static_cast<int>(i);
    return -1;
}

class ScreenPlanner {
public:
    ScreenPlanner(const DbHud& hud, double area_w, double area_h, double fb_w, double fb_h, double finger_px,
                  bool turned_clockwise)
        : hud_(hud), area_w_(area_w), area_h_(area_h), fb_w_(fb_w), fb_h_(fb_h), finger_px_(finger_px),
          turned_clockwise_(turned_clockwise), primary_(PrimaryPanel(hud.panels)) {}

    std::vector<Slot> Portrait(std::vector<Slot> slots) const {
        for (size_t i = 0; i < slots.size(); ++i) {
            const HudNode& root    = hud_.panels[i].root;
            const bool     primary = static_cast<int>(i) == primary_;
            if (HudAlongX(slots[i].side)) {
                if (primary) slots[i].side = HudSide::kBottom;
                continue;
            }
            if (!CanCross(root)) continue;
            slots[i] = Crossed(slots[i], primary || HasDpad(root, false) ? HudSide::kBottom : HudSide::kTop, root);
        }
        return slots;
    }

    std::vector<Slot> Landscape(const std::vector<Slot>& slots) const {
        std::vector<size_t> movable;
        for (size_t i = 0; i < slots.size(); ++i)
            if (HudAlongX(slots[i].side) && CanCross(hud_.panels[i].root)) movable.push_back(i);
        std::vector<Slot> best       = slots;
        double            best_fit   = Measure(best).framebuffer;
        int               best_moves = 0;
        for (uint32_t mask = 1; mask < (1u << movable.size()); ++mask) {
            std::vector<Slot> trial = slots;
            for (size_t bit = 0; bit < movable.size(); ++bit) {
                if ((mask & (1u << bit)) == 0) continue;
                const size_t i = movable[bit];
                trial[i] = Crossed(slots[i], LandscapeSide(slots[i].side), hud_.panels[i].root);
            }
            const double fit   = Measure(trial).framebuffer;
            const int    moves = std::popcount(mask);
            if (fit < best_fit || (fit == best_fit && moves >= best_moves)) continue;
            best       = std::move(trial);
            best_fit   = fit;
            best_moves = moves;
        }
        return best;
    }

    Fit Measure(const std::vector<Slot>& slots) const {
        const HudInsets depth    = Depths(slots, Scales{1.0, 0.0});
        const double    across_x = depth.left + depth.right;
        const double    across_y = depth.top + depth.bottom;
        const double    shared   = std::min(area_w_ / (fb_w_ + across_x), area_h_ / (fb_h_ + across_y));
        const double    smallest = SmallestControl(slots);
        Scales          scales;
        scales.board = smallest > 0.0 ? finger_px_ / smallest : shared;
        if (across_x > 0.0) scales.board = std::min(scales.board, (area_w_ - shared * fb_w_) / across_x);
        if (across_y > 0.0) scales.board = std::min(scales.board, (area_h_ - shared * fb_h_) / across_y);
        for (const Slot& slot : slots) {
            if (slot.device) continue;
            const double fit = HudAlongX(slot.side) ? area_w_ / slot.along : area_h_ / (slot.along + across_y);
            scales.board     = std::min(scales.board, fit);
        }
        scales.device = std::min(scales.board, DeviceRoom(slots, scales.board, across_x, across_y));
        const HudInsets all = Depths(slots, scales);
        return {scales, std::min((area_w_ - all.left - all.right) / fb_w_, (area_h_ - all.top - all.bottom) / fb_h_)};
    }

    std::vector<HudPanelPlace> Lay(const std::vector<Slot>& slots, const Scales& scales) const {
        const HudInsets     depth = Depths(slots, Scales{scales.board, 0.0});
        const bool          moved = primary_ >= 0 && slots[primary_].side != hud_.panels[primary_].side;
        std::vector<size_t> outward;
        for (size_t i = 0; i < slots.size(); ++i)
            if (!moved || static_cast<int>(i) != primary_) outward.push_back(i);
        if (moved) outward.push_back(static_cast<size_t>(primary_));
        HudInsets                  offset;
        std::vector<HudPanelPlace> out(slots.size());
        for (auto it = outward.rbegin(); it != outward.rend(); ++it) {
            const Slot&  slot   = slots[*it];
            const double d      = slot.depth * scales.Of(slot);
            const double along  = slot.along * scales.Of(slot);
            const bool   x_edge = HudAlongX(slot.side);
            const double lo     = x_edge ? (slot.device ? depth.left : 0.0) : depth.top;
            const double hi     = x_edge ? (slot.device ? area_w_ - depth.right : area_w_) : area_h_ - depth.bottom;
            const double at     = lo + HudAligned(cerfcore::HudAlign::kCenter, hi - lo, along);
            const double off    = HudOnSide(offset, slot.side);
            FrameRect    r;
            switch (slot.side) {
                case HudSide::kTop:    r = {at, off, along, d}; break;
                case HudSide::kBottom: r = {at, area_h_ - off - d, along, d}; break;
                case HudSide::kLeft:   r = {off, at, d, along}; break;
                case HudSide::kRight:  r = {area_w_ - off - d, at, d, along}; break;
            }
            HudAddToSide(offset, slot.side, d);
            out[*it] = {r, lo, hi, slot.side, slot.turn};
        }
        return out;
    }

private:
    HudSide LandscapeSide(HudSide side) const {
        return (side == HudSide::kTop) != turned_clockwise_ ? HudSide::kLeft : HudSide::kRight;
    }

    double DeviceRoom(const std::vector<Slot>& slots, double board, double across_x, double across_y) const {
        const double between_x = area_w_ - across_x * board;
        const double between_y = area_h_ - across_y * board;
        double       room      = std::numeric_limits<double>::infinity();
        double       device_x  = 0.0;
        double       device_y  = 0.0;
        for (const Slot& slot : slots) {
            if (!slot.device) continue;
            const bool x_edge = HudAlongX(slot.side);
            (x_edge ? device_y : device_x) += slot.depth;
            room = std::min(room, (x_edge ? between_x : between_y) / slot.along);
        }
        if (device_y > 0.0) room = std::min(room, between_y / device_y);
        if (device_x > 0.0) room = std::min(room, between_x / device_x);
        return std::max(room, 0.0);
    }

    static HudInsets Depths(const std::vector<Slot>& slots, const Scales& scales) {
        HudInsets depth;
        for (const Slot& slot : slots) HudAddToSide(depth, slot.side, slot.depth * scales.Of(slot));
        return depth;
    }

    double SmallestControl(const std::vector<Slot>& slots) const {
        const HudFrame unit{area_w_, area_h_, true, &hud_.panels, Lay(slots, Scales{1.0, 1.0})};
        return HudSmallest(HudArrange(unit).elements, HudIsControl,
                           [](const HudPlaced& placed) { return std::min(placed.rect.w, placed.rect.h); });
    }

    const DbHud& hud_;
    double       area_w_;
    double       area_h_;
    double       fb_w_;
    double       fb_h_;
    double       finger_px_;
    bool         turned_clockwise_;
    int          primary_;
};

}

HudFrame HudInside(const DbHud& hud, double area_w, double area_h, int quarter, double fb_w, double fb_h,
                   const HudScreenMetrics& metrics) {
    const std::optional<DbLcdPanelSize>& board = metrics.board_screen;
    const DbLcdPanelSize& units = board ? hud.ScreenFor(board->width, board->height) : hud.ScreenFor(fb_w, fb_h);
    const double          wide  = board ? units.width : fb_w;
    const double          tall  = board ? units.height : fb_h;
    const bool            turned = (quarter & 1) != 0;
    const ScreenPlanner   planner(hud, area_w, area_h, turned ? tall : wide, turned ? wide : tall,
                                  kFingerDp * metrics.px_per_dp, metrics.turned_clockwise);
    const double        key = HudBoardKey(hud, units);
    std::vector<Slot>   slots;
    for (const HudPanel& panel : hud.panels) slots.push_back(NativeSlot(panel, units, key));
    const std::vector<Slot> chosen = area_h > area_w ? planner.Portrait(slots) : planner.Landscape(slots);
    return {area_w, area_h, true, &hud.panels, planner.Lay(chosen, planner.Measure(chosen).scales)};
}

HudInsets HudInsideInsets(const HudFrame& frame) {
    HudInsets insets;
    for (const HudPanelPlace& place : frame.places)
        HudAddToSide(insets, place.side, HudAlongX(place.side) ? place.rect.h : place.rect.w);
    return insets;
}

}
