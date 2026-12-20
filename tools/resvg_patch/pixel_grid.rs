use tiny_skia::{FillRule, Mask, Paint, Path, PathBuilder, PathSegment, PixmapMut, Point, StrokeDash, Transform};

const GRID_TOLERANCE: f64 = 1e-3;
const SIDE_PROBE: f32 = 0.05;
const CURVE_STEPS: usize = 16;

#[derive(Clone, Copy)]
struct Edge {
    at: f32,
    from: f32,
    to: f32,
    side: i8,
}

impl Edge {
    fn overlaps(&self, other: &Edge) -> bool {
        (self.to.min(other.to) - self.from.max(other.from)) as f64 > GRID_TOLERANCE
    }
}

struct Outline {
    contours: Vec<Vec<Point>>,
    rule: FillRule,
}

fn append(contours: &mut [Vec<Point>], p: Point) {
    if let Some(contour) = contours.last_mut() {
        contour.push(p);
    }
}

impl Outline {
    fn new(path: &Path, rule: FillRule) -> Self {
        let mut contours: Vec<Vec<Point>> = Vec::new();
        let mut current = Point::zero();
        for segment in path.segments() {
            match segment {
                PathSegment::MoveTo(p) => contours.push(vec![p]),
                PathSegment::LineTo(p) => append(&mut contours, p),
                PathSegment::QuadTo(c, p) => {
                    for step in 1..=CURVE_STEPS {
                        let t = step as f32 / CURVE_STEPS as f32;
                        let u = 1.0 - t;
                        append(
                            &mut contours,
                            Point::from_xy(
                                u * u * current.x + 2.0 * u * t * c.x + t * t * p.x,
                                u * u * current.y + 2.0 * u * t * c.y + t * t * p.y,
                            ),
                        );
                    }
                }
                PathSegment::CubicTo(c1, c2, p) => {
                    for step in 1..=CURVE_STEPS {
                        let t = step as f32 / CURVE_STEPS as f32;
                        let u = 1.0 - t;
                        append(
                            &mut contours,
                            Point::from_xy(
                                u * u * u * current.x + 3.0 * u * u * t * c1.x + 3.0 * u * t * t * c2.x + t * t * t * p.x,
                                u * u * u * current.y + 3.0 * u * u * t * c1.y + 3.0 * u * t * t * c2.y + t * t * t * p.y,
                            ),
                        );
                    }
                }
                PathSegment::Close => {}
            }
            current = match segment {
                PathSegment::MoveTo(p) | PathSegment::LineTo(p) => p,
                PathSegment::QuadTo(_, p) | PathSegment::CubicTo(_, _, p) => p,
                PathSegment::Close => contours.last().and_then(|c| c.first().copied()).unwrap_or(current),
            };
        }
        Outline { contours, rule }
    }

    fn inside(&self, p: Point) -> bool {
        let mut winding = 0i32;
        for contour in &self.contours {
            for (i, a) in contour.iter().enumerate() {
                let b = contour[(i + 1) % contour.len()];
                let cross = (b.x - a.x) * (p.y - a.y) - (p.x - a.x) * (b.y - a.y);
                if a.y <= p.y {
                    if b.y > p.y && cross > 0.0 {
                        winding += 1;
                    }
                } else if b.y <= p.y && cross < 0.0 {
                    winding -= 1;
                }
            }
        }
        match self.rule {
            FillRule::Winding => winding != 0,
            FillRule::EvenOdd => winding % 2 != 0,
        }
    }

    fn side(&self, before: Point, after: Point) -> i8 {
        match (self.inside(before), self.inside(after)) {
            (false, true) => 1,
            (true, false) => -1,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct PixelGrid {
    origin_x: f64,
    origin_y: f64,
    step_x: f64,
    step_y: f64,
}

#[derive(Clone, Copy)]
struct AxisGrid {
    origin: f64,
    step: f64,
    offset: f64,
    center: bool,
}

impl AxisGrid {
    fn anchor(&self, device: f32) -> Option<(f64, f64)> {
        let units = (device as f64 - self.origin) / self.step - self.offset;
        let line = units.round();
        if (units - line).abs() >= GRID_TOLERANCE {
            return None;
        }
        let exact = self.origin + (line + self.offset) * self.step;
        let target = if self.center { exact.floor() + 0.5 } else { (exact + 0.5).floor() };
        Some((exact, target))
    }
}

struct AxisWarp {
    anchors: Vec<(f64, f64)>,
}

impl AxisWarp {
    fn new(grid: AxisGrid, edges: &[Edge]) -> Self {
        let mut on_grid: Vec<(f64, f64, Edge)> = edges
            .iter()
            .filter_map(|e| grid.anchor(e.at).map(|(exact, target)| (exact, target, *e)))
            .collect();
        on_grid.sort_by(|a, b| a.0.total_cmp(&b.0));
        let same = |a: f64, b: f64| (a - b).abs() < GRID_TOLERANCE * grid.step;
        let mut anchors: Vec<(f64, f64)> = Vec::new();
        for (exact, target, _) in &on_grid {
            if anchors.last().map_or(true, |a| !same(a.0, *exact)) {
                anchors.push((*exact, *target));
            }
        }
        let rounded: Vec<f64> = anchors.iter().map(|a| a.1).collect();
        let index = |anchors: &[(f64, f64)], exact: f64| anchors.iter().position(|a| same(a.0, exact));
        for (i, (exact, _, edge)) in on_grid.iter().enumerate() {
            if edge.side <= 0 {
                continue;
            }
            let partner = on_grid[i + 1..]
                .iter()
                .find(|(other, _, far)| far.side < 0 && !same(*other, *exact) && edge.overlaps(far));
            let Some((other, _, _)) = partner else {
                continue;
            };
            let (Some(first), Some(far)) = (index(&anchors, *exact), index(&anchors, *other)) else {
                continue;
            };
            let target = anchors[first].1 + (other - exact + 0.5).floor().max(1.0);
            let keeps_before = target - anchors[far - 1].1 >= (rounded[far] - rounded[far - 1]).min(1.0);
            let keeps_after =
                far + 1 == anchors.len() || anchors[far + 1].1 - target >= (rounded[far + 1] - rounded[far]).min(1.0);
            if keeps_before && keeps_after && (target - other).abs() <= 1.0 {
                anchors[far].1 = target;
            }
        }
        AxisWarp { anchors }
    }

    fn map(&self, device: f32) -> f32 {
        let (Some(first), Some(last)) = (self.anchors.first(), self.anchors.last()) else {
            return device;
        };
        let v = device as f64;
        let next = self.anchors.partition_point(|a| a.0 <= v);
        let mapped = if next == 0 {
            v + first.1 - first.0
        } else if next == self.anchors.len() {
            v + last.1 - last.0
        } else {
            let (low, high) = (self.anchors[next - 1], self.anchors[next]);
            low.1 + (v - low.0) * (high.1 - low.1) / (high.0 - low.0)
        };
        mapped as f32
    }
}

fn straight_edges(path: &Path, fill: Option<FillRule>) -> (Vec<Edge>, Vec<Edge>) {
    let outline = fill.map(|rule| Outline::new(path, rule));
    let filled = fill.is_some();
    let (mut xs, mut ys) = (Vec::new(), Vec::new());
    let (mut start, mut current) = (Point::zero(), Point::zero());
    let mut edge = |from: Point, to: Point| {
        if (from.x - to.x).abs() < GRID_TOLERANCE as f32 && from.y != to.y {
            let mid = (from.y + to.y) / 2.0;
            let side = outline.as_ref().map_or(0, |o| {
                o.side(Point::from_xy(to.x - SIDE_PROBE, mid), Point::from_xy(to.x + SIDE_PROBE, mid))
            });
            xs.push(Edge { at: to.x, from: from.y.min(to.y), to: from.y.max(to.y), side });
        }
        if (from.y - to.y).abs() < GRID_TOLERANCE as f32 && from.x != to.x {
            let mid = (from.x + to.x) / 2.0;
            let side = outline.as_ref().map_or(0, |o| {
                o.side(Point::from_xy(mid, to.y - SIDE_PROBE), Point::from_xy(mid, to.y + SIDE_PROBE))
            });
            ys.push(Edge { at: to.y, from: from.x.min(to.x), to: from.x.max(to.x), side });
        }
    };
    for segment in path.segments() {
        match segment {
            PathSegment::MoveTo(p) => {
                if filled {
                    edge(current, start);
                }
                start = p;
                current = p;
            }
            PathSegment::LineTo(p) => {
                edge(current, p);
                current = p;
            }
            PathSegment::QuadTo(_, p) | PathSegment::CubicTo(_, _, p) => current = p,
            PathSegment::Close => {
                edge(current, start);
                current = start;
            }
        }
    }
    if filled {
        edge(current, start);
    }
    (xs, ys)
}

fn warped(path: &Path, x: &AxisWarp, y: &AxisWarp) -> Option<Path> {
    let at = |p: Point| Point::from_xy(x.map(p.x), y.map(p.y));
    let mut builder = PathBuilder::new();
    for segment in path.segments() {
        match segment {
            PathSegment::MoveTo(p) => {
                let p = at(p);
                builder.move_to(p.x, p.y);
            }
            PathSegment::LineTo(p) => {
                let p = at(p);
                builder.line_to(p.x, p.y);
            }
            PathSegment::QuadTo(c, p) => {
                let (c, p) = (at(c), at(p));
                builder.quad_to(c.x, c.y, p.x, p.y);
            }
            PathSegment::CubicTo(c1, c2, p) => {
                let (c1, c2, p) = (at(c1), at(c2), at(p));
                builder.cubic_to(c1.x, c1.y, c2.x, c2.y, p.x, p.y);
            }
            PathSegment::Close => builder.close(),
        }
    }
    builder.finish()
}

impl PixelGrid {
    pub fn from_root(transform: Transform) -> Option<Self> {
        if transform.kx != 0.0 || transform.ky != 0.0 || transform.sx < 1.0 || transform.sy < 1.0 {
            return None;
        }
        Some(PixelGrid {
            origin_x: transform.tx as f64,
            origin_y: transform.ty as f64,
            step_x: transform.sx as f64,
            step_y: transform.sy as f64,
        })
    }

    pub fn shifted(self, dx: i32, dy: i32) -> Self {
        PixelGrid {
            origin_x: self.origin_x + dx as f64,
            origin_y: self.origin_y + dy as f64,
            ..self
        }
    }

    fn axes(&self, offset: f64, center: bool) -> (AxisGrid, AxisGrid) {
        (
            AxisGrid { origin: self.origin_x, step: self.step_x, offset, center },
            AxisGrid { origin: self.origin_y, step: self.step_y, offset, center },
        )
    }

    fn fit(&self, path: &Path, transform: Transform, axes: (AxisGrid, AxisGrid), fill: Option<FillRule>) -> Option<Path> {
        let device = path.clone().transform(transform)?;
        let (xs, ys) = straight_edges(&device, fill);
        let (x, y) = (AxisWarp::new(axes.0, &xs), AxisWarp::new(axes.1, &ys));
        if x.anchors.is_empty() && y.anchors.is_empty() {
            return None;
        }
        warped(&device, &x, &y)
    }

    fn fit_stroke(
        &self,
        path: &Path,
        stroke: &usvg::Stroke,
        transform: Transform,
    ) -> Option<(Path, tiny_skia::Stroke)> {
        let uniform = transform.kx == 0.0 && transform.ky == 0.0 && transform.sx.abs() == transform.sy.abs();
        if !uniform || self.step_x != self.step_y {
            return None;
        }
        let scale = transform.sx.abs() as f64;
        let device_width = stroke.width().get() as f64 * scale;
        let grid_width = device_width / self.step_x;
        let whole = grid_width.round();
        let (axes, width) = if whole >= 1.0 && (grid_width - whole).abs() < GRID_TOLERANCE {
            let snapped = (whole * self.step_x + 0.5).floor().max(1.0);
            let offset = if whole as i64 % 2 == 1 { 0.5 } else { 0.0 };
            (self.axes(offset, snapped as i64 % 2 == 1), snapped)
        } else {
            (self.axes(0.0, false), device_width)
        };
        let fitted = self.fit(path, transform, axes, None)?;
        let mut device_stroke = stroke.to_tiny_skia();
        device_stroke.width = width as f32;
        device_stroke.dash = match stroke.dasharray() {
            Some(array) => Some(StrokeDash::new(
                array.iter().map(|v| (*v as f64 * scale) as f32).collect(),
                (stroke.dashoffset() as f64 * scale) as f32,
            )?),
            None => None,
        };
        Some((fitted, device_stroke))
    }
}

fn device_paint<'a>(paint: &Paint<'a>, transform: Transform) -> Paint<'a> {
    let mut device = paint.clone();
    device.shader.transform(transform);
    device
}

pub fn fill_path(
    grid: Option<PixelGrid>,
    pixmap: &mut PixmapMut,
    path: &Path,
    paint: &Paint,
    rule: FillRule,
    transform: Transform,
) {
    match grid.and_then(|g| g.fit(path, transform, g.axes(0.0, false), Some(rule))) {
        Some(fitted) => {
            pixmap.fill_path(&fitted, &device_paint(paint, transform), rule, Transform::identity(), None)
        }
        None => pixmap.fill_path(path, paint, rule, transform, None),
    }
}

pub fn stroke_path(
    grid: Option<PixelGrid>,
    pixmap: &mut PixmapMut,
    path: &Path,
    paint: &Paint,
    stroke: &usvg::Stroke,
    transform: Transform,
) {
    match grid.and_then(|g| g.fit_stroke(path, stroke, transform)) {
        Some((fitted, device_stroke)) => pixmap.stroke_path(
            &fitted,
            &device_paint(paint, transform),
            &device_stroke,
            Transform::identity(),
            None,
        ),
        None => pixmap.stroke_path(path, paint, &stroke.to_tiny_skia(), transform, None),
    }
}

pub fn fill_mask(
    grid: Option<PixelGrid>,
    mask: &mut Mask,
    path: &Path,
    rule: FillRule,
    anti_alias: bool,
    transform: Transform,
) {
    match grid.and_then(|g| g.fit(path, transform, g.axes(0.0, false), Some(rule))) {
        Some(fitted) => mask.fill_path(&fitted, rule, anti_alias, Transform::identity()),
        None => mask.fill_path(path, rule, anti_alias, transform),
    }
}
