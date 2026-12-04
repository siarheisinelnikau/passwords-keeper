//! Paints the startup intro on the desktop's software renderer: a steel padlock that a key opens.
//!
//! The padlock body rises and its shackle drops into place. A steel key slides into the keyhole
//! and turns a quarter turn; the shackle springs open, light floods the keyhole and the steel
//! takes the accent while two rings leave the keyhole. Under the name a row of password dots pops
//! in one by one and resolves into a check. The padlock then flies past the viewer while an iris
//! opens from the keyhole onto the app. A click, a key or a tap runs that ending at once.

mod canvas;

use super::{
    App,
    appearance::{accent_text, background, muted, text},
};
use canvas::{Affine, Canvas, Paint, Ramp, arc, clip_left, lerp, rounded};
use egui::{
    Color32, FontId, Id, LayerId, Order, Painter, Pos2, Rect, Shape, TextureHandle, TextureOptions,
    Vec2,
    emath::TSTransform,
    epaint::TextShape,
    pos2,
    text::{LayoutJob, TextFormat},
    vec2,
};
use std::{f32::consts::TAU, time::Duration};

// The timeline in milliseconds since the first frame.
const REVEAL_END: f32 = 300.;
const BODY_START: f32 = 40.;
const BODY_SETTLED: f32 = 440.;
const SHACKLE_START: f32 = 120.;
const SHACKLE_SETTLED: f32 = 520.;
const TITLE_START: f32 = 200.;
const TITLE_VISIBLE: f32 = 460.;
const KEY_START: f32 = 300.;
const KEY_INSERTED: f32 = 600.;
const GLINT_START: f32 = 380.;
const GLINT_END: f32 = 1080.;
const DOTS_START: f32 = 400.;
const DOT_STAGGER: f32 = 34.;
const CAPTION_START: f32 = 500.;
const CAPTION_VISIBLE: f32 = 760.;
/// The key turns a quarter turn, and the lock clicks open when it has.
const TURN_START: f32 = 600.;
const CLICK: f32 = 740.;
const SHACKLE_OPEN: f32 = 1000.;
const LIGHT_FULL: f32 = 840.;
const KEY_OUT_START: f32 = 800.;
const KEY_OUT_END: f32 = 980.;
const PULSES: [(f32, f32); 2] = [(780., 1.), (900., 0.7)];
const PULSE_LENGTH: f32 = 420.;
/// The dots close in on the middle of the rule, where a check draws itself.
const COLLAPSE_START: f32 = 780.;
const COLLAPSE_END: f32 = 900.;
const CHECK_START: f32 = 840.;
const CHECK_END: f32 = 1000.;
const WORDS_FADE_START: f32 = 1210.;
const EXIT_START: f32 = 1320.;
const EXIT_END: f32 = 1560.;
const OPEN_START: f32 = 1380.;
const END: f32 = 1720.;
/// A click, a key or a tap runs the ending over this time.
const DISMISS: f32 = 340.;

pub const DURATION: Duration = Duration::from_millis(END as u64);
pub const DISMISS_DURATION: Duration = Duration::from_millis(DISMISS as u64);

/// The share of the iris that is clear; the rest is its soft edge.
const IRIS_CLEAR: f32 = 0.68;
/// How much the padlock grows as it flies past the viewer.
const FLIGHT: f32 = 0.32;
/// How far the app steps back behind the intro, as a share of its size.
const CONTENT_DEPTH: f32 = 0.08;
const CHARGE_DEPTH: f32 = 0.82;
const WARM: Color32 = Color32::from_rgb(0xe1, 0xc9, 0x92);

// The padlock in its own units: the body centred on the origin and the keyhole just above it.
const MARK_TOP: f32 = -137.;
const MARK_BOTTOM: f32 = 52.;
const MARK_HEIGHT: f32 = MARK_BOTTOM - MARK_TOP;
const BODY: Rect = Rect::from_min_max(pos2(-54., -44.), pos2(54., 44.));
const BODY_RADIUS: f32 = 17.;
const DEPTH: f32 = 5.;
const FACE_INSET: f32 = 6.5;
const FOCUS: Pos2 = pos2(0., -2.);
const BOSS: f32 = 16.5;
const KEYHOLE: f32 = 5.6;
const SHACKLE_X: f32 = 35.;
const SHACKLE_ARC: f32 = -70.;
const SHACKLE_WIDTH: f32 = 13.;
const SHACKLE_DROP: f32 = 26.;
const SHACKLE_LIFT: f32 = 22.;
const LONG_LEG: f32 = -8.;
const SHORT_LEG: f32 = -36.;
/// The legs of the shackle stop just inside the body so that a fading body never shows them.
const LEG_HIDDEN: f32 = -40.;
// The key in its own units: the tip at the origin and the bow along +x.
const KEY_SCALE: f32 = 1.2;
const KEY_TRAVEL: f32 = 70.;
const KEY_DEPTH: f32 = 18.;
const KEYWAY: f32 = 2.2;
const BLADE: Rect = Rect::from_min_max(pos2(0., -3.6), pos2(44., 3.6));
const TEETH: [(f32, f32, f32); 4] = [
    (4., 8.5, 9.5),
    (8., 11.5, 6.6),
    (11., 15.5, 10.2),
    (15., 18.5, 7.2),
];
const COLLAR: Rect = Rect::from_min_max(pos2(41., -5.2), pos2(48., 5.2));
const BOW: Pos2 = pos2(60.5, 0.);
const BOW_RADIUS: f32 = 10.;
const BOW_WIDTH: f32 = 9.;
const TURNED: f32 = 0.3;

// The type block under the padlock, in points.
const TITLE_GAP: f32 = 22.;
const TITLE_SIZE: f32 = 25.;
const TITLE_HEIGHT: f32 = 31.;
const RULE_GAP: f32 = 17.;
const CAPTION_GAP: f32 = 17.;
const CAPTION_SIZE: f32 = 14.;
const CAPTION_HEIGHT: f32 = 18.;
const DOTS: usize = 8;
const DOT_SPACING: f32 = 12.;
const DOT_RADIUS: f32 = 2.9;
const WING_START: f32 = 56.;
const WING_END: f32 = 112.;

/// A point of the intro: the wall-clock time since its first frame and how far a dismissal has
/// run, so a late paint skips ahead instead of stretching the intro.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moment {
    millis: f32,
    dismissed: f32,
}

impl Moment {
    /// `dismissed` is the time since a click, a key or a tap asked to end the intro.
    pub fn new(elapsed: Duration, dismissed: Option<Duration>) -> Self {
        Self {
            millis: (elapsed.as_secs_f32() * 1000.).min(END),
            dismissed: dismissed.map_or(0., |time| (time.as_secs_f32() * 1000. / DISMISS).min(1.)),
        }
    }

    pub fn finished(self) -> bool {
        self.millis >= END || self.dismissed >= 1.
    }

    /// Whether the app shows through the iris.
    pub fn reveals(self) -> bool {
        self.opening() > 0.
    }

    fn opening(self) -> f32 {
        span(self.millis, OPEN_START, END).max(self.dismissed)
    }

    fn leaving(self) -> f32 {
        span(self.millis, EXIT_START, EXIT_END).max(self.dismissed)
    }

    fn words(self) -> f32 {
        (1. - ease(self.millis, WORDS_FADE_START, OPEN_START))
            * (1. - STANDARD.at((self.dismissed * 2.).min(1.)))
    }
}

impl App {
    pub fn show_splash(&mut self, ctx: &egui::Context, moment: Moment) {
        let scene = Scene::new(moment, ctx.content_rect());
        let layer = LayerId::new(Order::Foreground, Id::new("vault_intro"));
        if let Some((focus, scale)) = scene.content() {
            self.show(ctx);
            // The app steps forward from behind the keyhole while the iris opens.
            let transform = TSTransform::new(focus.to_vec2() * (1. - scale), scale);
            let layers: Vec<_> = ctx.memory(|memory| memory.layer_ids().collect());
            ctx.memory_mut(|memory| {
                for id in layers.into_iter().chain([LayerId::background()]) {
                    if id != layer {
                        memory.to_global.insert(id, transform);
                    }
                }
            });
            self.content_scaled = true;
        }
        let palette = Palette::new(self.prefs.dark);
        let texture = ramp_texture(ctx, &palette).id();
        let mut layers = [(); 5].map(|()| Canvas::new(texture, ctx.pixels_per_point()));
        scene.draw(&mut layers, &palette);
        let painter = ctx.layer_painter(layer);
        let viewport = ctx.content_rect();
        for (index, canvas) in layers.into_iter().enumerate() {
            // A clip rectangle of its own keeps each layer a primitive of its own.
            painter
                .with_clip_rect(viewport.shrink(index as f32 * 1e-3))
                .add(Shape::mesh(canvas.into_mesh()));
        }
        for shape in scene.words(&painter, &palette, &self.t("tagline")) {
            painter.add(shape);
        }
    }

    /// Undoes the step back of the app after an intro.
    pub(super) fn restore_content(&mut self, ctx: &egui::Context) {
        if std::mem::take(&mut self.content_scaled) {
            ctx.memory_mut(|memory| memory.to_global.clear());
        }
    }
}

struct Palette {
    dark: bool,
    window: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    /// The light that floods the keyhole when the lock opens.
    light: Color32,
    hole: Color32,
    shadow: f32,
    tones: [Color32; 3],
}

impl Palette {
    fn new(dark: bool) -> Self {
        let window = background(dark);
        let text = text(dark);
        let muted = muted(dark);
        let accent = accent_text(dark);
        let tones = if dark {
            let steel = mix(muted, Color32::from_rgb(43, 51, 60), 0.30);
            [
                mix(mix(steel, window, 0.78), accent, 0.12),
                mix(steel, window, 0.32),
                mix(steel, Color32::WHITE, 0.86),
            ]
        } else {
            [
                mix(text, accent, 0.25),
                mix(muted, accent, 0.30),
                mix(accent, window, 0.62),
            ]
        };
        Self {
            dark,
            window,
            text,
            muted,
            accent,
            light: mix(accent_text(true), Color32::WHITE, 0.3),
            hole: mix(tones[0], Color32::BLACK, if dark { 0.72 } else { 0.55 }),
            shadow: if dark { 0.65 } else { 0.22 },
            tones,
        }
    }

    /// The three-tone steel: level 0 is the deepest shadow and 1 the brightest edge.
    fn tone(&self, level: f32) -> Color32 {
        if level < 0.5 {
            mix(self.tones[0], self.tones[1], level * 2.)
        } else {
            mix(self.tones[1], self.tones[2], (level - 0.5) * 2.)
        }
    }

    fn ramp(&self, ramp: Ramp, t: f32) -> Color32 {
        let steel = |stops: &[(f32, f32)]| {
            let colors: Vec<_> = stops
                .iter()
                .map(|&(place, level)| (place, self.tone(level)))
                .collect();
            canvas::stops(&colors, t)
        };
        // A raised cosine, for stripes and soft shadows that end without an edge.
        let bell = (0.5 - 0.5 * (t * TAU).cos()).powi(2);
        match ramp {
            Ramp::Solid => Color32::WHITE,
            Ramp::Bevel => steel(&[
                (0., 1.),
                (0.38, 0.80),
                (0.57, 0.30),
                (0.72, 0.97),
                (1., 0.56),
            ]),
            Ramp::Depth => steel(&[(0., 0.95), (0.5, 0.), (1., 0.5)]).gamma_multiply(0.9),
            Ramp::Face => steel(&[(0., 0.34), (0.5, 0.56), (1., 0.80)]),
            Ramp::Tube => steel(&[
                (0., 0.24),
                (0.14, 0.56),
                (0.34, 1.),
                (0.5, 0.80),
                (0.72, 0.30),
                (0.9, 0.16),
                (1., 0.46),
            ]),
            Ramp::Blade => steel(&[(0., 1.), (0.2, 0.88), (0.44, 0.52), (0.7, 0.30), (1., 0.6)]),
            Ramp::Edge => steel(&[(0., 0.02), (1., 1.)]),
            Ramp::Fade => Color32::WHITE.gamma_multiply(1. - t),
            Ramp::Soft | Ramp::Glint => Color32::WHITE.gamma_multiply(bell),
        }
    }
}

fn ramp_texture(ctx: &egui::Context, palette: &Palette) -> TextureHandle {
    let id = Id::new(("vault_intro_ramps", palette.dark));
    ctx.data(|data| data.get_temp::<TextureHandle>(id))
        .unwrap_or_else(|| {
            let image = canvas::ramps(|ramp, t| palette.ramp(ramp, t));
            let texture = ctx.load_texture("vault_intro_ramps", image, TextureOptions::LINEAR);
            ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
            texture
        })
}

struct Scene {
    t: f32,
    viewport: Rect,
    /// How far the iris has opened and the padlock has left, each from 0 to 1.
    open: f32,
    leave: f32,
    /// The opacity of the padlock as it leaves, and of the type as it fades.
    out: f32,
    words: f32,
    /// Points per padlock unit.
    unit: f32,
    top: f32,
}

impl Scene {
    fn new(moment: Moment, viewport: Rect) -> Self {
        let unit =
            ((viewport.height() / 780.).min(viewport.width() / 1160.) * 1.15).clamp(0.6, 1.4);
        let block =
            MARK_HEIGHT * unit + TITLE_GAP + TITLE_HEIGHT + RULE_GAP + CAPTION_GAP + CAPTION_HEIGHT;
        let leave = moment.leaving();
        Self {
            t: moment.millis,
            viewport,
            open: moment.opening(),
            leave,
            out: (1. - STANDARD.at(leave)).powi(2),
            words: moment.words(),
            unit,
            top: viewport.top() + ((viewport.height() - block) * 0.5).max(0.),
        }
    }

    /// Where and how large the app shows through the iris, once it does.
    fn content(&self) -> Option<(Pos2, f32)> {
        (self.open > 0.).then(|| {
            (
                self.focus(),
                1. - CONTENT_DEPTH * (1. - DECELERATE.at(self.open)),
            )
        })
    }

    fn mark(&self) -> Affine {
        Affine::place(
            pos2(0., MARK_TOP),
            (self.unit, self.unit),
            pos2(self.viewport.center().x, self.top),
        )
    }

    fn focus(&self) -> Pos2 {
        self.mark().apply(FOCUS)
    }

    fn title_top(&self) -> f32 {
        self.top + MARK_HEIGHT * self.unit + TITLE_GAP
    }

    fn rule_y(&self) -> f32 {
        self.title_top() + TITLE_HEIGHT + RULE_GAP * 0.5
    }

    fn flight(&self) -> f32 {
        1. + FLIGHT * ACCELERATE.at(self.leave)
    }

    /// Paints the room, the halo, the padlock and the rule each on its own canvas, so that the
    /// renderer keeps the layers that do not change from one frame to the next.
    fn draw(&self, [room, veil, halo, mark, rule]: &mut [Canvas; 5], p: &Palette) {
        let open = STANDARD.at(self.open);
        self.backdrop(room, p.window, open);
        // The corner lights stay as they are and a veil of the backdrop fades them, which costs
        // the software renderer far less than repainting the lights.
        let lit = ease(self.t, 0., REVEAL_END) * (1. - ease(self.t, EXIT_START, OPEN_START));
        if open <= 0. {
            self.lights(room, p, 1.);
            if lit < 1. {
                veil.cover(self.viewport, alpha(p.window, 1. - lit));
            }
        } else if lit * (1. - open) > 0. {
            self.lights(room, p, lit * (1. - open));
        }
        if self.out <= 0. || open >= 1. {
            return;
        }
        let focus = self.focus();
        let flight = Affine::place(focus, (self.flight(), self.flight()), focus);
        let shown = ease(self.t, 0., REVEAL_END) * self.out;
        halo.transformed(flight, |canvas| {
            canvas.transformed(self.mark(), |canvas| {
                canvas.glow(
                    pos2(0., -40.),
                    Vec2::splat(MARK_HEIGHT * 1.1),
                    &[
                        (0., alpha(mix(p.window, p.accent, 0.30), shown)),
                        (0.5, alpha(mix(p.window, p.accent, 0.13), 0.64 * shown)),
                        (1., Color32::TRANSPARENT),
                    ],
                );
            });
        });
        mark.glint = canvas::GlintAxis {
            origin: focus,
            axis: vec2(30., -17.).normalized(),
            unit: self.unit,
            band: 30.,
        };
        mark.transformed(flight, |canvas| {
            canvas.transformed(self.mark(), |canvas| self.padlock(canvas, p));
        });
        rule.transformed(flight, |canvas| self.rule(canvas, p));
    }

    /// A cool light in the top right corner and a warm one in the bottom left.
    fn lights(&self, canvas: &mut Canvas, p: &Palette, shown: f32) {
        let viewport = self.viewport;
        let edge = viewport.width().min(viewport.height());
        canvas.glow(
            viewport.min + viewport.size() * vec2(0.94, 0.06),
            Vec2::splat(edge * 1.1),
            &[
                (0., alpha(p.accent, 0.09 * shown)),
                (0.5, alpha(p.accent, 0.025 * shown)),
                (1., Color32::TRANSPARENT),
            ],
        );
        canvas.glow(
            viewport.min + viewport.size() * vec2(0.03, 0.98),
            Vec2::splat(edge * 0.85),
            &[(0., alpha(WARM, 0.035 * shown)), (1., Color32::TRANSPARENT)],
        );
    }

    fn backdrop(&self, canvas: &mut Canvas, color: Color32, open: f32) {
        if open <= 0. {
            canvas.cover(self.viewport, color);
        } else if open < 1. {
            let focus = self.focus();
            let reach = [
                self.viewport.left_top(),
                self.viewport.right_top(),
                self.viewport.left_bottom(),
                self.viewport.right_bottom(),
            ]
            .into_iter()
            .map(|corner| corner.distance(focus))
            .fold(0., f32::max);
            let solid = (reach * open / IRIS_CLEAR).max(1.);
            canvas.iris(focus, reach * open, solid, solid + reach, color);
        }
    }

    fn padlock(&self, canvas: &mut Canvas, p: &Palette) {
        let t = self.t;
        let out = self.out;
        let charge = charge(t) * out;
        let light = ease(t, CLICK - 20., LIGHT_FULL) * out;

        if charge > 0. {
            canvas.glow(
                FOCUS,
                Vec2::splat(MARK_HEIGHT * 0.85),
                &[
                    (0., alpha(p.accent, 0.42 * charge)),
                    (0.45, alpha(p.accent, 0.12 * charge)),
                    (1., Color32::TRANSPARENT),
                ],
            );
        }

        let body = ease(t, BODY_START, BODY_START + 180.) * out;
        let settle = SPRING.at(span(t, BODY_START, BODY_SETTLED));
        canvas.glow(
            pos2(0., BODY.bottom() + DEPTH + 2.),
            vec2(66., 7.5),
            &[
                (0., alpha(Color32::BLACK, p.shadow * body)),
                (1., Color32::TRANSPARENT),
            ],
        );
        // The lock clicks open with a small beat of the whole padlock.
        let beat = 1. + 0.025 * bump(span(t, CLICK, CLICK + 200.));
        let steel = Steel::new(t, p, charge);
        canvas.transformed(Affine::place(FOCUS, (beat, beat), FOCUS), |canvas| {
            self.shackle(canvas, p, &steel);
            let grow = 0.92 + 0.08 * settle;
            let rise = pos2(FOCUS.x, FOCUS.y + 9. * (1. - settle));
            canvas.transformed(Affine::place(FOCUS, (grow, grow), rise), |canvas| {
                draw_body(canvas, p, &steel, body, light);
                self.key(canvas, p, &steel);
                canvas.glow(
                    FOCUS,
                    Vec2::splat(38.),
                    &[
                        (0., alpha(p.light, 0.7 * light)),
                        (0.35, alpha(p.light, 0.22 * light)),
                        (1., Color32::TRANSPARENT),
                    ],
                );
            });
        });
        for (start, brightness) in PULSES {
            let pulse = span(t, start, start + PULSE_LENGTH);
            if pulse > 0. && pulse < 1. {
                let radius = BOSS + 150. * STANDARD.at(pulse);
                canvas.stroke(
                    &circle(FOCUS, radius, 120),
                    true,
                    1.5 / self.unit,
                    &[Paint::Solid(alpha(
                        p.accent,
                        0.5 * (1. - pulse).powi(2) * brightness * out,
                    ))],
                );
            }
        }
    }

    fn shackle(&self, canvas: &mut Canvas, p: &Palette, steel: &Steel) {
        let t = self.t;
        let opacity = ease(t, SHACKLE_START, SHACKLE_START + 140.) * self.out;
        if opacity <= 0. {
            return;
        }
        let drop = SHACKLE_DROP * (1. - SPRING.at(span(t, SHACKLE_START, SHACKLE_SETTLED)));
        let lift = drop + SHACKLE_LIFT * BACK.at(span(t, CLICK, SHACKLE_OPEN));
        let top = SHACKLE_ARC - lift;
        let mut path = vec![pos2(-SHACKLE_X, (LONG_LEG - lift).min(LEG_HIDDEN))];
        path.extend(arc(
            pos2(0., top),
            Vec2::splat(SHACKLE_X),
            TAU / 2.,
            TAU,
            40,
        ));
        path.push(pos2(SHACKLE_X, (SHORT_LEG - lift).min(LEG_HIDDEN)));
        canvas.stroke(
            &path,
            false,
            SHACKLE_WIDTH,
            &steel.across(Ramp::Tube, opacity),
        );
        // The legs darken where they go into the body.
        canvas.stroke(
            &path,
            false,
            SHACKLE_WIDTH,
            &[Paint::Linear {
                ramp: Ramp::Fade,
                from: pos2(0., BODY.top() + 2.),
                to: pos2(0., BODY.top() - 30.),
                tint: alpha(Color32::BLACK, 0.5 * opacity),
            }],
        );
        canvas.stroke(
            &arc(
                pos2(0., top),
                Vec2::splat(SHACKLE_X + SHACKLE_WIDTH * 0.5 - 0.3),
                TAU * 0.56,
                TAU * 0.94,
                30,
            ),
            false,
            0.5,
            &[Paint::Solid(alpha(p.tone(1.), 0.45 * opacity))],
        );
    }

    fn key(&self, canvas: &mut Canvas, p: &Palette, steel: &Steel) {
        let t = self.t;
        let opacity = ease(t, KEY_START, KEY_START + 120.)
            * (1. - ease(t, KEY_OUT_START, KEY_OUT_END))
            * self.out;
        if opacity <= 0. {
            return;
        }
        let slide = KEY_TRAVEL * (1. - DECELERATE.at(span(t, KEY_START, KEY_INSERTED))) - KEY_DEPTH
            + 10. * STANDARD.at(span(t, KEY_OUT_START, KEY_OUT_END));
        let turn = BACK.at(span(t, TURN_START, CLICK));
        let squash = 1. - (1. - TURNED) * turn;
        // Everything left of the keyway is inside the lock.
        let hidden = (KEYWAY - slide) / KEY_SCALE;
        let tip = pos2(FOCUS.x + slide, FOCUS.y);
        let flash = 0.45 * bump(span(t, TURN_START, CLICK + 40.));

        canvas.transformed(
            Affine::place(
                Pos2::ZERO,
                (KEY_SCALE, KEY_SCALE * squash),
                tip + vec2(1.6, 3.6),
            ),
            |canvas| {
                let shadow = alpha(Color32::BLACK, 0.34 * opacity);
                let soft = Paint::Across {
                    ramp: Ramp::Soft,
                    tint: shadow,
                };
                canvas.stroke(
                    &[pos2(hidden.max(0.) + 2., 0.), pos2(COLLAR.right(), 0.)],
                    false,
                    11.,
                    &[soft],
                );
                canvas.stroke(&circle(BOW, BOW_RADIUS, 48), true, BOW_WIDTH + 6., &[soft]);
            },
        );
        let placed = Affine::place(Pos2::ZERO, (KEY_SCALE, KEY_SCALE * squash), tip);
        canvas.transformed(placed, |canvas| {
            let blade_from = pos2(0., BLADE.top());
            let blade_to = pos2(
                0.,
                TEETH.iter().fold(0., |deepest, tooth| tooth.2.max(deepest)),
            );
            let teeth = TEETH.map(|(from, to, depth)| {
                rounded(
                    Rect::from_min_max(pos2(from, 1.), pos2(to + 0.4, depth)),
                    0.8,
                )
            });
            for part in [rounded(BLADE, 1.2)].iter().chain(&teeth) {
                let part = clip_left(part, hidden);
                canvas.fill(
                    &part,
                    &steel.linear(Ramp::Blade, blade_from, blade_to, opacity),
                );
                canvas.fill(
                    &part,
                    &[Paint::Solid(alpha(Color32::WHITE, flash * opacity))],
                );
            }
            // The blade darkens where it goes into the keyhole.
            canvas.fill(
                &clip_left(&rounded(BLADE, 1.2), hidden),
                &[Paint::Linear {
                    ramp: Ramp::Fade,
                    from: pos2(hidden, 0.),
                    to: pos2(hidden + 7., 0.),
                    tint: alpha(p.hole, 0.85 * opacity),
                }],
            );
            canvas.stroke(
                &[
                    pos2(hidden.max(0.) + 0.5, BLADE.top() + 0.4),
                    pos2(COLLAR.left(), BLADE.top() + 0.4),
                ],
                false,
                0.5,
                &[Paint::Solid(alpha(p.tone(1.), 0.6 * opacity))],
            );
            let collar = rounded(COLLAR, 1.6);
            canvas.fill(
                &collar,
                &steel.linear(
                    Ramp::Tube,
                    pos2(0., COLLAR.top()),
                    pos2(0., COLLAR.bottom()),
                    opacity,
                ),
            );
            canvas.fill(
                &collar,
                &[Paint::Solid(alpha(Color32::WHITE, flash * opacity))],
            );
            let bow = circle(BOW, BOW_RADIUS, 64);
            canvas.stroke(&bow, true, BOW_WIDTH, &steel.across(Ramp::Tube, opacity));
            canvas.stroke(
                &bow,
                true,
                BOW_WIDTH,
                &[
                    Paint::Linear {
                        ramp: Ramp::Fade,
                        from: BOW + vec2(13., 13.),
                        to: BOW - vec2(6., 6.),
                        tint: alpha(Color32::BLACK, 0.4 * opacity),
                    },
                    Paint::Solid(alpha(Color32::WHITE, flash * opacity)),
                ],
            );
            canvas.stroke(
                &circle(BOW, BOW_RADIUS + BOW_WIDTH * 0.5 - 0.25, 64),
                true,
                0.5,
                &[Paint::Solid(alpha(p.tone(0.98), 0.5 * opacity))],
            );
        });
    }

    /// The row of password dots under the name that resolves into a check.
    fn rule(&self, canvas: &mut Canvas, p: &Palette) {
        let t = self.t;
        let words = self.words;
        if words <= 0. {
            return;
        }
        let charge = charge(t);
        let centre = self.viewport.center().x;
        let y = self.rule_y();
        let collapse = STANDARD.at(span(t, COLLAPSE_START, COLLAPSE_END));
        let ink = mix(p.text, p.accent, 0.45 + 0.55 * charge);
        for index in 0..DOTS {
            let start = DOTS_START + index as f32 * DOT_STAGGER;
            let shown = ease(t, start, start + 120.) * (1. - collapse) * words;
            let size = DOT_RADIUS * BACK.at(span(t, start, start + 220.)) * (1. - 0.6 * collapse);
            if shown <= 0. || size <= 0. {
                continue;
            }
            let x =
                centre + (index as f32 - (DOTS - 1) as f32 * 0.5) * DOT_SPACING * (1. - collapse);
            canvas.fill(
                &circle(pos2(x, y), size, 20),
                &[Paint::Solid(alpha(ink, shown))],
            );
        }

        let drawn = ease(t, DOTS_START + 20., DOTS_START + 300.);
        let inner =
            WING_START + (16. - WING_START) * STANDARD.at(span(t, COLLAPSE_START, CHECK_END - 60.));
        let reach = inner + (WING_END - inner) * drawn;
        let tint = alpha(p.accent, (0.55 + 0.45 * charge) * drawn * words);
        for side in [-1., 1.] {
            let from = pos2(centre + side * inner, y);
            let to = pos2(centre + side * reach, y);
            canvas.stroke(
                &[from, to],
                false,
                1.3,
                &[Paint::Linear {
                    ramp: Ramp::Fade,
                    from,
                    to: pos2(centre + side * WING_END, y),
                    tint,
                }],
            );
        }

        let check = STANDARD.at(span(t, CHECK_START, CHECK_END));
        if check > 0. {
            canvas.glow(
                pos2(centre, y),
                Vec2::splat(16.),
                &[
                    (0., alpha(p.accent, 0.35 * charge * words)),
                    (1., Color32::TRANSPARENT),
                ],
            );
            let corners = [pos2(-7., 0.), pos2(-2.2, 4.8), pos2(7.5, -5.2)]
                .map(|corner| pos2(centre, y) + corner.to_vec2());
            canvas.stroke(
                &partial(&corners, check),
                false,
                2.3,
                &[Paint::Solid(alpha(
                    mix(p.accent, p.text, 0.2 * (1. - charge)),
                    words,
                ))],
            );
        }
    }

    /// The name and the tagline, which fly with the padlock.
    fn words(&self, painter: &Painter, p: &Palette, caption: &str) -> Vec<Shape> {
        let t = self.t;
        let words = self.words * self.out.max(0.);
        if words <= 0. {
            return Vec::new();
        }
        let centre = self.viewport.center().x;
        let charge = charge(t);
        let title = ease(t, TITLE_START, TITLE_VISIBLE) * words;
        let caption_shown = ease(t, CAPTION_START, CAPTION_VISIBLE) * words;
        let mut shapes = Vec::new();
        let mut line = |text: &str,
                        size: f32,
                        spacing: f32,
                        color: Color32,
                        top: f32,
                        shown: f32,
                        weight: &[f32]| {
            if shown <= 0. {
                return;
            }
            let galley = painter.layout_job(LayoutJob::single_section(
                text.to_owned(),
                TextFormat {
                    font_id: FontId::proportional(size),
                    extra_letter_spacing: spacing,
                    color,
                    ..Default::default()
                },
            ));
            let pos = pos2(centre - galley.size().x * 0.5, top + 6. * (1. - shown));
            for &dx in weight {
                shapes.push(Shape::Text(
                    TextShape::new(pos + vec2(dx, 0.), galley.clone(), color)
                        .with_opacity_factor(shown),
                ));
            }
        };
        line(
            "Passwords Keeper",
            TITLE_SIZE,
            0.6,
            mix(p.text, p.accent, charge * 0.85),
            self.title_top(),
            title,
            &[0., 0.5],
        );
        line(
            caption,
            CAPTION_SIZE,
            0.3,
            p.muted,
            self.rule_y() + CAPTION_GAP * 0.5 + 3.,
            caption_shown,
            &[0.],
        );
        let flight = self.flight();
        let focus = self.focus();
        for shape in &mut shapes {
            shape.transform(TSTransform::new(focus.to_vec2() * (1. - flight), flight));
        }
        shapes
    }
}

fn draw_body(canvas: &mut Canvas, p: &Palette, steel: &Steel, opacity: f32, light: f32) {
    if opacity <= 0. {
        return;
    }
    let outline = rounded(BODY, BODY_RADIUS);
    canvas.fill(
        &rounded(BODY.translate(vec2(0., DEPTH)), BODY_RADIUS),
        &steel.linear(
            Ramp::Depth,
            BODY.left_top(),
            BODY.right_bottom() + vec2(0., DEPTH),
            opacity,
        ),
    );
    canvas.fill(
        &outline,
        &steel.linear(Ramp::Bevel, pos2(-40., -52.), pos2(40., 52.), opacity),
    );
    let face = BODY.shrink(FACE_INSET);
    let panel = rounded(face, BODY_RADIUS - FACE_INSET);
    canvas.fill(
        &panel,
        &steel.linear(
            Ramp::Face,
            pos2(0., face.top()),
            pos2(0., face.bottom()),
            opacity,
        ),
    );
    canvas.stroke(
        &panel,
        true,
        0.9,
        &[Paint::Linear {
            ramp: Ramp::Edge,
            from: pos2(0., face.top()),
            to: pos2(0., face.bottom()),
            tint: alpha(Color32::WHITE, 0.9 * opacity),
        }],
    );
    canvas.stroke(
        &outline,
        true,
        0.7,
        &[Paint::Solid(alpha(p.tone(0.98), 0.55 * opacity))],
    );

    // The keyhole sits in a raised round boss.
    let boss = circle(FOCUS, BOSS, 64);
    canvas.fill(
        &boss,
        &steel.linear(
            Ramp::Bevel,
            FOCUS - Vec2::splat(BOSS),
            FOCUS + Vec2::splat(BOSS),
            opacity,
        ),
    );
    canvas.stroke(
        &boss,
        true,
        1.,
        &[Paint::Linear {
            ramp: Ramp::Edge,
            from: FOCUS + Vec2::splat(BOSS),
            to: FOCUS - Vec2::splat(BOSS),
            tint: alpha(Color32::WHITE, opacity),
        }],
    );
    let hole = lerp(p.hole, p.light, light);
    let lip = alpha(p.tone(0.95), 0.55 * opacity * (1. - light));
    let slot = [
        FOCUS + vec2(-2.4, 2.),
        FOCUS + vec2(2.4, 2.),
        FOCUS + vec2(4.1, 13.5),
        FOCUS + vec2(-4.1, 13.5),
    ];
    for shape in [circle(FOCUS, KEYHOLE, 32), slot.to_vec()] {
        canvas.fill(&shape, &[Paint::Solid(alpha(hole, opacity))]);
    }
    canvas.stroke(
        &[slot[3] + vec2(0.3, 0.6), slot[2] + vec2(-0.3, 0.6)],
        false,
        0.6,
        &[Paint::Solid(lip)],
    );
}

/// The paints of polished steel: the ramp, the accent multiplied in at the charge and the glint.
struct Steel {
    charge: f32,
    accent: Color32,
    glint: Option<(f32, Color32)>,
}

impl Steel {
    fn new(t: f32, p: &Palette, charge: f32) -> Self {
        let glint = (GLINT_START..=GLINT_END).contains(&t).then(|| {
            (
                -100. + 200. * span(t, GLINT_START, GLINT_END),
                alpha(mix(Color32::WHITE, p.accent, 0.10), 0.66 - 0.30 * charge),
            )
        });
        Self {
            charge,
            // On the light backdrop a full multiply by the dark accent would blacken the steel.
            accent: if p.dark {
                p.accent
            } else {
                mix(p.accent, Color32::WHITE, 0.5)
            },
            glint,
        }
    }

    fn paints(&self, paint: impl Fn(Color32) -> Paint, opacity: f32) -> Vec<Paint> {
        let mut paints = vec![
            paint(alpha(Color32::WHITE, opacity)),
            paint(alpha(self.accent, opacity * self.charge * CHARGE_DEPTH)),
        ];
        if let Some((at, shine)) = self.glint {
            paints.push(Paint::Glint {
                at,
                tint: shine.gamma_multiply(opacity),
            });
        }
        paints
    }

    fn linear(&self, ramp: Ramp, from: Pos2, to: Pos2, opacity: f32) -> Vec<Paint> {
        self.paints(
            |tint| Paint::Linear {
                ramp,
                from,
                to,
                tint,
            },
            opacity,
        )
    }

    fn across(&self, ramp: Ramp, opacity: f32) -> Vec<Paint> {
        self.paints(|tint| Paint::Across { ramp, tint }, opacity)
    }
}

/// The points of a closed circle, without repeating the first.
fn circle(centre: Pos2, radius: f32, sides: usize) -> Vec<Pos2> {
    let mut points = arc(centre, Vec2::splat(radius), 0., TAU, sides);
    points.pop();
    points
}

/// The start of a polyline up to `share` of its length.
fn partial(points: &[Pos2], share: f32) -> Vec<Pos2> {
    let total: f32 = points
        .windows(2)
        .map(|pair| pair[0].distance(pair[1]))
        .sum();
    let mut left = total * share;
    let mut result = vec![points[0]];
    for pair in points.windows(2) {
        let length = pair[0].distance(pair[1]);
        if left >= length {
            result.push(pair[1]);
            left -= length;
        } else {
            if left > 0. {
                result.push(pair[0] + (pair[1] - pair[0]) * (left / length));
            }
            break;
        }
    }
    if result.len() < 2 {
        result.push(points[0]);
    }
    result
}

const STANDARD: Curve = Curve(0.4, 0., 0.2, 1.);
const DECELERATE: Curve = Curve(0., 0., 0.2, 1.);
const ACCELERATE: Curve = Curve(0.4, 0., 1., 1.);
const SPRING: Curve = Curve(0.22, 1.18, 0.36, 1.);
const BACK: Curve = Curve(0.34, 1.56, 0.64, 1.);

/// A cubic Bézier easing curve through (0, 0) and (1, 1) with these control points.
#[derive(Clone, Copy)]
struct Curve(f32, f32, f32, f32);

impl Curve {
    fn at(self, x: f32) -> f32 {
        if x <= 0. || x >= 1. {
            return x.clamp(0., 1.);
        }
        let value = |t: f32, p: f32, q: f32| {
            let u = 1. - t;
            3. * u * u * t * p + 3. * u * t * t * q + t * t * t
        };
        let (mut lo, mut hi) = (0., 1.);
        for _ in 0..18 {
            let mid = (lo + hi) * 0.5;
            if value(mid, self.0, self.2) < x {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        value((lo + hi) * 0.5, self.1, self.3)
    }
}

fn span(t: f32, from: f32, to: f32) -> f32 {
    ((t - from) / (to - from)).clamp(0., 1.)
}

fn ease(t: f32, from: f32, to: f32) -> f32 {
    STANDARD.at(span(t, from, to))
}

/// The accent charge of the steel when the lock opens.
fn charge(t: f32) -> f32 {
    ease(t, CLICK + 20., CLICK + 140.) * (1. - ease(t, CLICK + 220., CLICK + 400.))
}

/// A quick rise and a slower fall over 0..1, for a beat.
fn bump(x: f32) -> f32 {
    if x <= 0. || x >= 1. {
        0.
    } else if x < 0.3 {
        STANDARD.at(x / 0.3)
    } else {
        ((1. - x) / 0.7).powi(2)
    }
}

/// Mixes two opaque colours.
fn mix(from: Color32, to: Color32, fraction: f32) -> Color32 {
    lerp(from, to, fraction)
}

fn alpha(color: Color32, opacity: f32) -> Color32 {
    color.gamma_multiply(opacity.clamp(0., 1.))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::harness;

    fn at(millis: f32) -> Moment {
        Moment::new(Duration::from_secs_f32(millis / 1000.), None)
    }

    #[test]
    fn the_app_stays_hidden_until_the_iris_opens_from_the_keyhole() {
        for size in [vec2(1160., 780.), vec2(980., 640.), vec2(1600., 900.)] {
            let viewport = Rect::from_min_size(Pos2::ZERO, size);
            for millis in [0., 16., 120., 600., 900., 1200., OPEN_START] {
                assert!(Scene::new(at(millis), viewport).content().is_none());
            }
            let (focus, scale) = Scene::new(at(1550.), viewport).content().unwrap();
            assert!((0.92..1.).contains(&scale));
            assert_eq!(focus.x, size.x * 0.5);
            let (_, scale) = Scene::new(at(END), viewport).content().unwrap();
            assert_eq!(scale, 1.);
            let scene = Scene::new(at(1000.), viewport);
            assert!(scene.top >= 0. && scene.top + MARK_HEIGHT * scene.unit < scene.title_top());
            assert!(scene.rule_y() + CAPTION_GAP + CAPTION_HEIGHT <= size.y);
        }
    }

    #[test]
    fn a_late_paint_skips_ahead_instead_of_stretching_the_intro() {
        assert_eq!(at(250.).millis, 250.);
        assert!(!at(END - 1.).finished());
        let late = Moment::new(Duration::from_secs(3), None);
        assert_eq!(late.millis, END);
        assert!(late.finished());
        assert_eq!(DURATION, Duration::from_millis(1720));
    }

    #[test]
    fn dismissing_runs_the_ending_at_once() {
        let early = Duration::from_millis(300);
        let skipped = Moment::new(early, Some(Duration::ZERO));
        assert!(!skipped.reveals() && !skipped.finished());
        let halfway = Moment::new(early, Some(DISMISS_DURATION / 2));
        assert!(halfway.reveals() && !halfway.finished());
        assert!(halfway.words() < 0.1);
        let viewport = Rect::from_min_size(Pos2::ZERO, vec2(1160., 780.));
        let (_, scale) = Scene::new(halfway, viewport).content().unwrap();
        assert!((0.92..1.).contains(&scale));
        assert!(Moment::new(early, Some(DISMISS_DURATION)).finished());
    }

    #[test]
    fn the_painted_intro_shows_the_vault_screen_only_through_the_iris() {
        for dark in [true, false] {
            let (mut app, _, ctx) = harness();
            app.prefs.dark = dark;
            let heading = app.t("vaults");
            for (millis, revealed) in [
                (0., false),
                (700., false),
                (1100., false),
                (1500., true),
                (1700., true),
            ] {
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1160., 780.))),
                        ..Default::default()
                    },
                    |ctx| app.show_splash(ctx, at(millis)),
                );
                let texts: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|clipped| match &clipped.shape {
                        Shape::Text(text) => Some(text.galley.job.text.clone()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(texts.contains(&heading), revealed, "{millis} ms");
                assert!(output.shapes.iter().any(|clipped| matches!(&clipped.shape, Shape::Mesh(mesh) if !mesh.indices.is_empty())));
            }
            let _ = ctx.run(Default::default(), |ctx| app.show(ctx));
            assert!(ctx.memory(|memory| memory.to_global.is_empty()));
        }
    }
}
