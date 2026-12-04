//! Draws the intro's vector artwork as one textured egui mesh.
//!
//! The software renderer fills triangles with interpolated vertex colours and one texture, so the
//! colour ramps of the steel live in a small texture: each vertex looks up its place on a ramp,
//! which keeps multi-stop gradients exact per pixel, and its colour tints the ramp. Edges fade over
//! one physical pixel for antialiasing, and glows are rings of vertex colours.

use egui::{Color32, ColorImage, Mesh, Pos2, Rect, TextureId, Vec2, epaint::Vertex, pos2, vec2};
use std::f32::consts::TAU;

const RAMP_WIDTH: usize = 256;
/// Each ramp is repeated over three rows so that bilinear sampling never reaches its neighbours.
const ROW_HEIGHT: usize = 3;
/// Sub-rings added between two stops of a glow, eased so that the falloff has no visible kinks.
const GLOW_STEPS: usize = 4;

/// The colour ramps of the texture, one per row. `Solid` is plain white for vertex-coloured fills.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Ramp {
    Solid,
    Bevel,
    Depth,
    Tube,
    Blade,
    Face,
    Edge,
    Fade,
    Soft,
    Glint,
}

impl Ramp {
    pub const ALL: [Self; 10] = [
        Self::Solid,
        Self::Bevel,
        Self::Depth,
        Self::Tube,
        Self::Blade,
        Self::Face,
        Self::Edge,
        Self::Fade,
        Self::Soft,
        Self::Glint,
    ];

    fn uv(self, t: f32) -> Pos2 {
        let x = (0.5 + t.clamp(0., 1.) * (RAMP_WIDTH - 1) as f32) / RAMP_WIDTH as f32;
        let row = (self as usize * ROW_HEIGHT) as f32 + ROW_HEIGHT as f32 * 0.5;
        pos2(x, row / (Self::ALL.len() * ROW_HEIGHT) as f32)
    }
}

/// The ramp texture: `color` gives each ramp's premultiplied colour at a place from 0 to 1.
pub fn ramps(color: impl Fn(Ramp, f32) -> Color32) -> ColorImage {
    let mut pixels = Vec::with_capacity(RAMP_WIDTH * ROW_HEIGHT * Ramp::ALL.len());
    for ramp in Ramp::ALL {
        let row: Vec<_> = (0..RAMP_WIDTH)
            .map(|x| color(ramp, x as f32 / (RAMP_WIDTH - 1) as f32))
            .collect();
        for _ in 0..ROW_HEIGHT {
            pixels.extend_from_slice(&row);
        }
    }
    ColorImage::new([RAMP_WIDTH, ROW_HEIGHT * Ramp::ALL.len()], pixels)
}

/// The colour of a ramp with linear stops of `(place, colour)`.
pub fn stops(stops: &[(f32, Color32)], t: f32) -> Color32 {
    let next = stops
        .iter()
        .position(|&(at, _)| at >= t)
        .unwrap_or(stops.len() - 1);
    if next == 0 {
        return stops[0].1;
    }
    let (from, a) = stops[next - 1];
    let (to, b) = stops[next];
    lerp(
        a,
        b,
        if to > from {
            (t - from) / (to - from)
        } else {
            1.
        },
    )
}

/// Mixes two premultiplied colours.
pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0., 1.);
    let [a, b] = [a.to_array(), b.to_array()].map(|c| c.map(f32::from));
    let c: [u8; 4] = std::array::from_fn(|i| (a[i] + (b[i] - a[i]) * t).round() as u8);
    Color32::from_rgba_premultiplied(c[0], c[1], c[2], c[3])
}

/// A 2D affine map: `p ↦ x * p.x + y * p.y + offset`.
#[derive(Clone, Copy)]
pub struct Affine {
    x: Vec2,
    y: Vec2,
    offset: Vec2,
}

impl Affine {
    pub const IDENTITY: Self = Self {
        x: Vec2::X,
        y: Vec2::Y,
        offset: Vec2::ZERO,
    };

    /// Scales by `(sx, sy)` around `pivot`, then moves the pivot to `to`.
    pub fn place(pivot: Pos2, (sx, sy): (f32, f32), to: Pos2) -> Self {
        Self {
            x: vec2(sx, 0.),
            y: vec2(0., sy),
            offset: to.to_vec2() - vec2(pivot.x * sx, pivot.y * sy),
        }
    }

    pub fn apply(self, p: Pos2) -> Pos2 {
        (self.x * p.x + self.y * p.y + self.offset).to_pos2()
    }

    /// This map followed by `outer`.
    fn then(self, outer: Self) -> Self {
        Self {
            x: outer.x * self.x.x + outer.y * self.x.y,
            y: outer.x * self.y.x + outer.y * self.y.y,
            offset: outer.apply(self.offset.to_pos2()).to_vec2(),
        }
    }

    fn scale(self) -> f32 {
        (self.x.x * self.y.y - self.x.y * self.y.x).abs().sqrt()
    }
}

/// How a shape is coloured. Tints are premultiplied; a transparent tint skips the layer.
#[derive(Clone, Copy)]
pub enum Paint {
    Solid(Color32),
    /// A ramp along the line from `from` to `to`, in the coordinates of the shape.
    Linear {
        ramp: Ramp,
        from: Pos2,
        to: Pos2,
        tint: Color32,
    },
    /// A ramp across a stroke, from its left side to its right side.
    Across {
        ramp: Ramp,
        tint: Color32,
    },
    /// The glint stripe at `at` along the canvas' glint axis.
    Glint {
        at: f32,
        tint: Color32,
    },
}

impl Paint {
    fn tint(self) -> Color32 {
        match self {
            Self::Solid(tint)
            | Self::Linear { tint, .. }
            | Self::Across { tint, .. }
            | Self::Glint { tint, .. } => tint,
        }
    }

    fn uv(self, local: Pos2, screen: Pos2, across: f32, glint: &GlintAxis) -> Pos2 {
        match self {
            Self::Solid(_) => Ramp::Solid.uv(0.5),
            Self::Linear { ramp, from, to, .. } => {
                let axis = to - from;
                ramp.uv((local - from).dot(axis) / axis.length_sq().max(1e-6))
            }
            Self::Across { ramp, .. } => ramp.uv(across),
            Self::Glint { at, .. } => {
                Ramp::Glint.uv(((screen - glint.origin).dot(glint.axis) / glint.unit - at)
                    / glint.band
                    + 0.5)
            }
        }
    }
}

/// The diagonal along which the glint stripe travels, measured in mark units from `origin`.
pub struct GlintAxis {
    pub origin: Pos2,
    pub axis: Vec2,
    pub unit: f32,
    pub band: f32,
}

pub struct Canvas {
    mesh: Mesh,
    feather: f32,
    transform: Affine,
    pub glint: GlintAxis,
}

impl Canvas {
    pub fn new(texture: TextureId, pixels_per_point: f32) -> Self {
        Self {
            mesh: Mesh::with_texture(texture),
            feather: 1. / pixels_per_point.max(0.1),
            transform: Affine::IDENTITY,
            glint: GlintAxis {
                origin: Pos2::ZERO,
                axis: Vec2::X,
                unit: 1.,
                band: 1.,
            },
        }
    }

    pub fn into_mesh(self) -> Mesh {
        self.mesh
    }

    /// Draws with `transform` applied inside the current one.
    pub fn transformed(&mut self, transform: Affine, draw: impl FnOnce(&mut Self)) {
        let outer = self.transform;
        self.transform = transform.then(outer);
        draw(self);
        self.transform = outer;
    }

    fn push(&mut self, pos: Pos2, uv: Pos2, color: Color32) -> u32 {
        self.mesh.vertices.push(Vertex { pos, uv, color });
        self.mesh.vertices.len() as u32 - 1
    }

    fn quad(&mut self, a: u32, b: u32, c: u32, d: u32) {
        self.mesh.add_triangle(a, b, c);
        self.mesh.add_triangle(a, c, d);
    }

    /// Fills a convex polygon given in drawing coordinates, once per paint.
    pub fn fill(&mut self, points: &[Pos2], paints: &[Paint]) {
        let paints: Vec<_> = paints.iter().filter(|p| p.tint().a() > 0).collect();
        let mut points = points.to_vec();
        points.dedup_by(|a, b| a.distance(*b) < 1e-3);
        if points.len() > 1 && points[0].distance(points[points.len() - 1]) < 1e-3 {
            points.pop();
        }
        if points.len() < 3 || paints.is_empty() {
            return;
        }
        let screen: Vec<_> = points.iter().map(|&p| self.transform.apply(p)).collect();
        let count = screen.len();
        let centre = screen.iter().fold(Vec2::ZERO, |sum, p| sum + p.to_vec2()) / count as f32;
        let normals: Vec<_> = (0..count)
            .map(|i| {
                let (a, b) = (screen[i], screen[(i + 1) % count]);
                let normal = (b - a).rot90().normalized();
                if normal.dot((a + (b - a) * 0.5).to_vec2() - centre) < 0. {
                    -normal
                } else {
                    normal
                }
            })
            .collect();
        let half = self.feather * 0.5;
        let miters: Vec<_> = (0..count)
            .map(|i| miter(normals[(i + count - 1) % count], normals[i]) * half)
            .collect();
        for paint in paints {
            let base = self.mesh.vertices.len() as u32;
            for i in 0..count {
                let uv = paint.uv(points[i], screen[i], 0., &self.glint);
                self.push(screen[i] - miters[i], uv, paint.tint());
                self.push(screen[i] + miters[i], uv, Color32::TRANSPARENT);
            }
            for i in 1..count as u32 - 1 {
                self.mesh.add_triangle(base, base + 2 * i, base + 2 * i + 2);
            }
            for i in 0..count as u32 {
                let j = (i + 1) % count as u32;
                self.quad(
                    base + 2 * i,
                    base + 2 * i + 1,
                    base + 2 * j + 1,
                    base + 2 * j,
                );
            }
        }
    }

    /// Strokes a polyline of the given width in drawing units, once per paint.
    pub fn stroke(&mut self, points: &[Pos2], closed: bool, width: f32, paints: &[Paint]) {
        let paints: Vec<_> = paints.iter().filter(|p| p.tint().a() > 0).collect();
        let count = points.len();
        if count < 2 || paints.is_empty() {
            return;
        }
        let segments = if closed { count } else { count - 1 };
        let normals: Vec<_> = (0..segments)
            .map(|i| (points[(i + 1) % count] - points[i]).rot90().normalized())
            .collect();
        let mut sides = Vec::with_capacity(count);
        for i in 0..count {
            let normal = match (closed, i) {
                (false, 0) => normals[0],
                (false, i) if i == count - 1 => normals[segments - 1],
                _ => miter(
                    normals[(i + segments - 1) % segments],
                    normals[i % segments],
                ),
            };
            let left = points[i] - normal * width * 0.5;
            let right = points[i] + normal * width * 0.5;
            sides.push((left, right));
        }
        let half = self.feather * 0.5;
        // Each cross-section: outer left, inner left, inner right, outer right, with a strength
        // below one where the stroke is thinner than a pixel.
        let sections: Vec<_> = sides
            .iter()
            .map(|&(left, right)| {
                let (l, r) = (self.transform.apply(left), self.transform.apply(right));
                let span = (r - l).length();
                let across = if span > 1e-6 { (r - l) / span } else { Vec2::X };
                if span >= self.feather {
                    (
                        [
                            l - across * half,
                            l + across * half,
                            r - across * half,
                            r + across * half,
                        ],
                        1.,
                    )
                } else {
                    let mid = l + (r - l) * 0.5;
                    let reach = across * self.feather;
                    ([mid - reach, mid, mid, mid + reach], span / self.feather)
                }
            })
            .collect();
        let tangent = |from: usize, to: usize| {
            let (a, b) = (sections[from].0, sections[to].0);
            ((b[1] + (b[2] - b[1]) * 0.5) - (a[1] + (a[2] - a[1]) * 0.5)).normalized()
                * self.feather
        };
        let caps = (!closed).then(|| (tangent(1, 0), tangent(count - 2, count - 1)));
        for paint in paints {
            let base = self.mesh.vertices.len() as u32;
            for (i, (corners, strength)) in sections.iter().enumerate() {
                let (left, right) = sides[i];
                let uvs = [
                    paint.uv(left, corners[0], 0., &self.glint),
                    paint.uv(right, corners[3], 1., &self.glint),
                ];
                let tint = paint.tint().gamma_multiply(*strength);
                for (k, &pos) in corners.iter().enumerate() {
                    let color = if k == 0 || k == 3 {
                        Color32::TRANSPARENT
                    } else {
                        tint
                    };
                    self.push(pos, uvs[k / 2], color);
                }
            }
            for i in 0..segments as u32 {
                let a = base + 4 * i;
                let b = base + 4 * ((i + 1) % count as u32);
                for k in 0..3 {
                    self.quad(a + k, a + k + 1, b + k + 1, b + k);
                }
            }
            if let Some((start, end)) = caps {
                for (index, out) in [(0, start), (count - 1, end)] {
                    let at = base + 4 * index as u32;
                    let edge: [u32; 4] = std::array::from_fn(|k| {
                        let vertex = self.mesh.vertices[(at + k as u32) as usize];
                        self.push(vertex.pos + out, vertex.uv, Color32::TRANSPARENT)
                    });
                    for k in 0..3 {
                        self.quad(at + k, at + k + 1, edge[k as usize + 1], edge[k as usize]);
                    }
                }
            }
        }
    }

    /// A radial glow of vertex colours around `centre` with radii `radius`, from stops of
    /// `(place, premultiplied colour)` that start at place 0.
    pub fn glow(&mut self, centre: Pos2, radius: Vec2, stops: &[(f32, Color32)]) {
        if stops.iter().all(|(_, color)| color.a() == 0) || radius.min_elem() <= 0. {
            return;
        }
        let mut rings = vec![stops[0]];
        for pair in stops.windows(2) {
            let ((from, a), (to, b)) = (pair[0], pair[1]);
            for step in 1..=GLOW_STEPS {
                let s = step as f32 / GLOW_STEPS as f32;
                rings.push((from + (to - from) * s, lerp(a, b, s * s * (3. - 2. * s))));
            }
        }
        let reach = radius.max_elem() * self.transform.scale();
        let sides = (reach * 0.5).clamp(24., 160.) as u32;
        let centre_index = self.push(
            self.transform.apply(centre),
            Ramp::Solid.uv(0.5),
            rings[0].1,
        );
        let mut previous: Option<u32> = None;
        for &(place, color) in &rings[1..] {
            let first = self.mesh.vertices.len() as u32;
            for side in 0..sides {
                let angle = side as f32 * TAU / sides as f32;
                let point = centre + vec2(angle.cos() * radius.x, angle.sin() * radius.y) * place;
                self.push(self.transform.apply(point), Ramp::Solid.uv(0.5), color);
            }
            for side in 0..sides {
                let next = (side + 1) % sides;
                match previous {
                    None => self
                        .mesh
                        .add_triangle(centre_index, first + side, first + next),
                    Some(inner) => {
                        self.quad(inner + side, first + side, first + next, inner + next)
                    }
                }
            }
            previous = Some(first);
        }
    }

    /// Covers everything outside a clear circle of radius `clear` around `centre` (in screen
    /// points), fading in to solid `color` at radius `solid` and beyond, out to `far`.
    pub fn iris(&mut self, centre: Pos2, clear: f32, solid: f32, far: f32, color: Color32) {
        const SIDES: u32 = 160;
        let mut rings = Vec::new();
        for step in 0..=GLOW_STEPS * 2 {
            let s = step as f32 / (GLOW_STEPS * 2) as f32;
            rings.push((
                clear + (solid - clear) * s,
                color.gamma_multiply(s * s * (3. - 2. * s)),
            ));
        }
        rings.push((far.max(solid + 1.), color));
        let mut previous = None;
        for (radius, ring) in rings {
            let first = self.mesh.vertices.len() as u32;
            for side in 0..SIDES {
                let angle = side as f32 * TAU / SIDES as f32;
                self.push(
                    centre + Vec2::angled(angle) * radius,
                    Ramp::Solid.uv(0.5),
                    ring,
                );
            }
            if let Some(inner) = previous {
                for side in 0..SIDES {
                    let next = (side + 1) % SIDES;
                    self.quad(inner + side, first + side, first + next, inner + next);
                }
            }
            previous = Some(first);
        }
    }

    /// Fills a screen rectangle with one colour.
    pub fn cover(&mut self, rect: Rect, color: Color32) {
        let uv = Ramp::Solid.uv(0.5);
        let corners = [
            rect.left_top(),
            rect.right_top(),
            rect.right_bottom(),
            rect.left_bottom(),
        ]
        .map(|corner| self.push(corner, uv, color));
        self.quad(corners[0], corners[1], corners[2], corners[3]);
    }
}

/// The offset of a corner between two unit normals that keeps both edges one unit away.
fn miter(a: Vec2, b: Vec2) -> Vec2 {
    let sum = a + b;
    let cos = a.dot(b);
    if cos >= -0.6 {
        sum / (1. + cos)
    } else if sum.length() > 1e-4 {
        // A spike would reach far past a sharp corner; keep it short instead.
        sum.normalized() * 2.
    } else {
        a
    }
}

/// Points of a circle or an elliptic arc from `start` to `end` radians, clockwise on screen.
pub fn arc(centre: Pos2, radius: Vec2, start: f32, end: f32, points: usize) -> Vec<Pos2> {
    (0..=points)
        .map(|i| {
            let angle = start + (end - start) * i as f32 / points as f32;
            centre + vec2(angle.cos() * radius.x, angle.sin() * radius.y)
        })
        .collect()
}

/// The outline of a rounded rectangle.
pub fn rounded(rect: Rect, radius: f32) -> Vec<Pos2> {
    let r = radius.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let corners = [
        (pos2(rect.right() - r, rect.bottom() - r), 0.),
        (pos2(rect.left() + r, rect.bottom() - r), 0.25),
        (pos2(rect.left() + r, rect.top() + r), 0.5),
        (pos2(rect.right() - r, rect.top() + r), 0.75),
    ];
    corners
        .into_iter()
        .flat_map(|(centre, turn)| {
            let start = turn * TAU;
            arc(centre, Vec2::splat(r), start, start + TAU / 4., 8)
        })
        .collect()
}

/// Clips a convex polygon to the half plane `x >= at`.
pub fn clip_left(points: &[Pos2], at: f32) -> Vec<Pos2> {
    let mut clipped = Vec::with_capacity(points.len() + 2);
    for (i, &a) in points.iter().enumerate() {
        let b = points[(i + 1) % points.len()];
        if a.x >= at {
            clipped.push(a);
        }
        if (a.x >= at) != (b.x >= at) {
            let t = (at - a.x) / (b.x - a.x);
            clipped.push(a + (b - a) * t);
        }
    }
    clipped
}
