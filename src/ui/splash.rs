//! Paints the vault introduction on the desktop's software renderer.

use super::{App, Splash};
use egui::{
    Align2, Color32, CornerRadius, FontId, Id, LayerId, Order, Painter, Pos2, Rect, Shape, Stroke,
    TextureHandle, TextureOptions, Vec2, pos2, vec2,
};
use flate2::read::ZlibDecoder;
use std::{f32::consts::TAU, io::Read, sync::LazyLock};

const ART_SIZE: [usize; 2] = [768, 512];
const PALETTE_BYTES: usize = 256 * 3;
const HANDOFF_START: f32 = 0.78;

impl App {
    pub fn show_splash(&mut self, ctx: &egui::Context, kind: Splash, progress: f32) {
        if progress >= HANDOFF_START {
            self.show(ctx);
        }
        let canvas = ctx.content_rect();
        let opacity = 1. - phase(progress, HANDOFF_START, 1.);
        let painter = ctx.layer_painter(LayerId::new(Order::Foreground, Id::new("vault_intro")));
        painter.rect_filled(canvas, 0, ink([15, 20, 26], opacity));

        let nominal = vec2(ART_SIZE[0] as f32, ART_SIZE[1] as f32);
        let zoom = (canvas.width() / nominal.x).min(canvas.height() / nominal.y);
        let art = Rect::from_center_size(canvas.center(), nominal * zoom);
        let texture = art_texture(ctx);
        painter.image(
            texture.id(),
            art,
            Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
            ink([255, 255, 255], opacity),
        );

        let center = art.min + art.size() * vec2(0.679, 0.487);
        let radius = art.height() * 0.319;
        mechanism(&painter, center, radius, progress, opacity);
        let revealed = phase(progress, 0.57, 0.76);
        let credentials_center = center + vec2(0., radius * (0.25 - 0.18 * revealed));
        credential_cards(&painter, credentials_center, radius, revealed, opacity);
        let handoff = phase(progress, HANDOFF_START, 1.);
        let mark = (credentials_center + vec2(radius * 0.36, -radius * 0.11))
            .lerp(canvas.min + vec2(38., 33.), handoff);
        let mark_radius = radius * 0.08 * (1. - handoff) + 10. * handoff;
        seal(
            &painter,
            mark,
            mark_radius,
            opacity * phase(progress, 0.58, 0.77),
        );

        let left = art.left() + art.width() * 0.072;
        let top = art.top() + art.height() * 0.39;
        let type_scale = (art.width() / 1160.).clamp(0.7, 1.4);
        let caption = match kind {
            Splash::Launch => "starting",
            Splash::Tray => "opening",
        };
        painter.text(
            pos2(left, top),
            Align2::LEFT_TOP,
            "Passwords Keeper",
            FontId::proportional(44. * type_scale),
            ink([238, 242, 247], opacity),
        );
        painter.text(
            pos2(left, top + 60. * type_scale),
            Align2::LEFT_TOP,
            self.t(caption),
            FontId::proportional(18. * type_scale),
            ink([190, 202, 215], opacity),
        );
        painter.text(
            pos2(left, art.bottom() - 34. * type_scale),
            Align2::LEFT_BOTTOM,
            self.t("skip_splash"),
            FontId::proportional(13. * type_scale),
            ink([170, 183, 197], opacity),
        );
    }
}

fn art_texture(ctx: &egui::Context) -> TextureHandle {
    static ART: LazyLock<egui::ColorImage> = LazyLock::new(|| {
        // The build asset is an RGB palette followed by one palette index per pixel.
        // The bounded payload keeps image decoding off the animation's hot path.
        let compressed = include_bytes!("../../assets/splash-vault.rgb.z");
        let mut bytes = vec![0; PALETTE_BYTES + ART_SIZE[0] * ART_SIZE[1]];
        ZlibDecoder::new(compressed.as_slice())
            .read_exact(&mut bytes)
            .expect("decode the embedded vault backdrop");
        let (palette, indices) = bytes.split_at(PALETTE_BYTES);
        let colors = indices
            .iter()
            .map(|&index| {
                let i = usize::from(index) * 3;
                Color32::from_rgb(palette[i], palette[i + 1], palette[i + 2])
            })
            .collect();
        egui::ColorImage::new(ART_SIZE, colors)
    });
    let id = Id::new("vault_intro_backdrop");
    let cached = ctx.data(|data| data.get_temp::<TextureHandle>(id));
    cached.unwrap_or_else(|| {
        let texture = ctx.load_texture("vault intro backdrop", ART.clone(), TextureOptions::LINEAR);
        ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
        texture
    })
}

fn mechanism(p: &Painter, center: Pos2, r: f32, t: f32, opacity: f32) {
    let release = phase(t, 0.25, 0.55);
    let opening = phase(t, 0.36, 0.78);
    let mut well = egui::Mesh::default();
    well.colored_vertex(
        center,
        ink(
            [
                16 + (43. * opening) as u8,
                24 + (30. * opening) as u8,
                34 + (17. * opening) as u8,
            ],
            opacity,
        ),
    );
    for i in 0..=64 {
        let edge = center + Vec2::angled(i as f32 * TAU / 64.) * r;
        well.colored_vertex(edge, ink([12, 19, 28], opacity));
        if i > 0 {
            well.add_triangle(0, i, i + 1);
        }
    }
    p.add(Shape::mesh(well));
    let aperture = opening * r * 0.96;
    for side in [-1., 1.] {
        leaf(p, center, r, aperture, side, opacity);
    }
    let dial_alpha = opacity * (1. - phase(t, 0.38, 0.61));
    if dial_alpha > 0. {
        dial(
            p,
            center,
            r * (0.32 - opening * 0.14),
            phase(t, 0.02, 0.37),
            dial_alpha,
        );
    }
    for index in 0..6 {
        let angle = index as f32 * TAU / 6. - TAU / 4.;
        let direction = Vec2::angled(angle);
        let anchor = center + direction * r * (0.70 + 0.21 * release);
        let hot = phase(t, 0.15 + index as f32 * 0.035, 0.29 + index as f32 * 0.035);
        p.line_segment(
            [
                anchor - direction * r * 0.058,
                anchor + direction * r * 0.036,
            ],
            Stroke::new(
                r * 0.024,
                ink(
                    [
                        77 + (99. * hot) as u8,
                        91 + (45. * hot) as u8,
                        103 + (4. * hot) as u8,
                    ],
                    opacity,
                ),
            ),
        );
    }
}

fn leaf(p: &Painter, center: Pos2, radius: f32, gap: f32, side: f32, opacity: f32) {
    let limit = (gap / radius).clamp(0., 1.).acos();
    let points: Vec<_> = (0..=48)
        .map(|i| {
            let a = -limit + 2. * limit * i as f32 / 48.;
            center + vec2(side * a.cos(), a.sin()) * radius
        })
        .collect();
    let mut mesh = egui::Mesh::default();
    for &point in &points {
        let shade = (0.58 - (point.y - center.y) / (radius * 3.) - side * 0.06).clamp(0., 1.);
        let lift = (shade * 38.) as u8;
        mesh.colored_vertex(point, ink([23 + lift, 31 + lift, 40 + lift], opacity));
    }
    for i in 1..points.len() as u32 - 1 {
        mesh.add_triangle(0, i, i + 1);
    }
    p.add(Shape::mesh(mesh));
    let a = points[0];
    let b = points[points.len() - 1];
    p.line_segment([a, b], Stroke::new(2., ink([104, 119, 133], opacity * 0.8)));
    p.line_segment(
        [a + vec2(side * 4., 7.), b - vec2(-side * 4., 7.)],
        Stroke::new(1.2, ink([29, 38, 50], opacity)),
    );
}

fn dial(p: &Painter, c: Pos2, r: f32, rotation: f32, opacity: f32) {
    p.circle_filled(c, r * 1.07, ink([15, 20, 26], opacity));
    p.circle_filled(c, r, ink([39, 50, 62], opacity));
    p.circle_stroke(c, r, Stroke::new(2.5, ink([127, 147, 161], opacity)));
    p.circle_stroke(c, r * 0.56, Stroke::new(1.4, ink([86, 105, 121], opacity)));
    let turn = -0.5 + rotation * TAU * 0.72;
    for i in 0..40 {
        let angle = turn + i as f32 * TAU / 40.;
        let direction = Vec2::angled(angle);
        let long = i % 5 == 0;
        p.line_segment(
            [
                c + direction * r * if long { 0.67 } else { 0.79 },
                c + direction * r * 0.92,
            ],
            Stroke::new(if long { 2. } else { 1. }, ink([170, 184, 197], opacity)),
        );
    }
    p.circle_filled(c, r * 0.28, ink([58, 71, 84], opacity));
    p.circle_filled(
        c + Vec2::angled(turn) * r * 0.48,
        r * 0.045,
        ink([224, 184, 129], opacity),
    );
    p.line_segment(
        [c - vec2(0., r * 0.58), c - vec2(0., r * 0.88)],
        Stroke::new(3., ink([202, 161, 106], opacity)),
    );
}

fn credential_cards(p: &Painter, c: Pos2, r: f32, reveal: f32, opacity: f32) {
    let alpha = reveal * opacity;
    if alpha <= 0. {
        return;
    }
    let size = vec2(1.08, 0.47) * r;
    let corner = CornerRadius::same((r * 0.045) as u8);
    for (lift, width, color) in [
        (0.28, 0.76, [34, 41, 52]),
        (0.15, 0.88, [43, 53, 65]),
        (0., 1., [54, 65, 77]),
    ] {
        let position = c - vec2(0., lift * r * reveal);
        let card = Rect::from_center_size(position, vec2(size.x * width, size.y));
        p.rect_filled(card, corner, ink(color, alpha));
        p.rect_stroke(
            card,
            corner,
            Stroke::new(1.6, ink([140, 153, 165], alpha * 0.76)),
            egui::StrokeKind::Inside,
        );
    }
    let identity = c - vec2(r * 0.33, 0.);
    p.circle_filled(identity, r * 0.113, ink([33, 45, 59], alpha));
    p.circle_filled(
        identity - vec2(0., r * 0.035),
        r * 0.035,
        ink([177, 191, 204], alpha),
    );
    p.rect_filled(
        Rect::from_center_size(identity + vec2(0., r * 0.049), vec2(0.10, 0.046) * r),
        5,
        ink([177, 191, 204], alpha),
    );
    let fields = c + vec2(-0.15, -0.052) * r;
    p.line_segment(
        [fields, fields + vec2(r * 0.35, 0.)],
        Stroke::new(r * 0.020, ink([190, 201, 213], alpha)),
    );
    for i in 0..6 {
        p.circle_filled(
            fields + vec2(0.052 * i as f32, 0.112) * r,
            r * 0.014,
            ink([225, 190, 143], alpha),
        );
    }
}

fn seal(p: &Painter, c: Pos2, r: f32, opacity: f32) {
    if opacity <= 0. {
        return;
    }
    let brass = ink([224, 184, 129], opacity);
    p.circle_stroke(c, r, Stroke::new((r * 0.105).max(1.5), brass));
    p.circle_stroke(
        c,
        r * 1.47,
        Stroke::new(1.4, ink([173, 135, 96], opacity * 0.82)),
    );
    p.circle_filled(c - vec2(0., r * 0.13), r * 0.24, brass);
    p.rect_filled(
        Rect::from_center_size(c + vec2(0., r * 0.11), vec2(r * 0.25, r * 0.48)),
        CornerRadius::same((r * 0.12) as u8),
        brass,
    );
}

fn phase(t: f32, start: f32, end: f32) -> f32 {
    let u = ((t - start) / (end - start)).clamp(0., 1.);
    u * u * (3. - 2. * u)
}

fn ink([r, g, b]: [u8; 3], opacity: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(r, g, b, (255. * opacity.clamp(0., 1.)) as u8)
}
