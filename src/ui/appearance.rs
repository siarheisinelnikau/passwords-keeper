//! Shares colors, typography and app artwork across desktop views.

use egui::{Color32, Vec2};

pub(super) fn apply_style(ctx: &egui::Context, dark: bool, reduced_motion: bool) {
    let mut style = (*ctx.style()).clone();
    style.visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    style.visuals.panel_fill = background(dark);
    style.visuals.window_fill = surface(dark);
    style.visuals.extreme_bg_color = if dark {
        Color32::from_rgb(28, 48, 45)
    } else {
        Color32::from_rgb(249, 251, 248)
    };
    style.visuals.faint_bg_color = surface(dark);
    style.visuals.override_text_color = Some(if dark {
        Color32::from_rgb(231, 239, 235)
    } else {
        Color32::from_rgb(30, 49, 44)
    });
    style.visuals.selection.bg_fill = if dark {
        Color32::from_rgb(40, 82, 70)
    } else {
        Color32::from_rgb(195, 228, 213)
    };
    style.visuals.widgets.inactive.bg_fill = if dark {
        Color32::from_rgb(31, 51, 49)
    } else {
        Color32::from_rgb(232, 241, 235)
    };
    style.visuals.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(43, 69, 64)
    } else {
        Color32::from_rgb(216, 234, 224)
    };
    style.visuals.widgets.active.bg_fill = style.visuals.selection.bg_fill;
    style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(
        1.,
        if dark {
            Color32::from_rgb(74, 103, 94)
        } else {
            Color32::from_rgb(148, 173, 159)
        },
    );
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
    ] {
        widget.weak_bg_fill = widget.bg_fill;
        widget.corner_radius = egui::CornerRadius::same(7);
    }
    style.visuals.window_corner_radius = egui::CornerRadius::same(12);
    style.visuals.window_highlight_topmost = false;
    style.spacing.item_spacing = Vec2::new(8., 8.);
    style.spacing.button_padding = Vec2::new(12., 8.);
    style.spacing.interact_size = Vec2::new(36., 34.);
    style.spacing.window_margin = egui::Margin::same(22);
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(15.));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(14.));
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(12.));
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(26.));
    style.visuals.text_cursor.blink = false;
    style.animation_time = if reduced_motion { 0. } else { 0.14 };
    ctx.set_style(style);
}

pub(super) fn background(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(16, 28, 27)
    } else {
        Color32::from_rgb(249, 251, 248)
    }
}
pub(super) fn surface(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(23, 39, 36)
    } else {
        Color32::from_rgb(237, 245, 239)
    }
}
pub(super) fn accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(35, 91, 71)
    } else {
        Color32::from_rgb(176, 229, 200)
    }
}
pub(super) fn accent_text(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(168, 240, 204)
    } else {
        Color32::from_rgb(31, 98, 70)
    }
}
pub(super) fn muted(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(158, 183, 174)
    } else {
        Color32::from_rgb(80, 109, 96)
    }
}
pub(super) fn draw_mark(ui: &egui::Ui, rect: egui::Rect) {
    let ctx = ui.ctx();
    let id = egui::Id::new("application_icon");
    let existing = ctx.data(|data| data.get_temp::<egui::TextureHandle>(id));
    let texture = existing.unwrap_or_else(|| {
        let image = egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON_RGBA);
        let texture = ctx.load_texture("application_icon", image, egui::TextureOptions::LINEAR);
        ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
        texture
    });
    let uv = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.));
    ui.painter().image(texture.id(), rect, uv, Color32::WHITE);
}

pub(crate) const ICON_RGBA: &[u8] = include_bytes!("../../assets/icon.rgba");
