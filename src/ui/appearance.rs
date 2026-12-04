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
        Color32::from_rgb(43, 51, 60)
    } else {
        Color32::from_rgb(249, 250, 252)
    };
    style.visuals.faint_bg_color = surface(dark);
    style.visuals.override_text_color = Some(text(dark));
    style.visuals.selection.bg_fill = if dark {
        Color32::from_rgb(55, 74, 86)
    } else {
        Color32::from_rgb(215, 225, 233)
    };
    style.visuals.widgets.inactive.bg_fill = if dark {
        Color32::from_rgb(45, 54, 64)
    } else {
        Color32::from_rgb(230, 235, 240)
    };
    style.visuals.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(55, 66, 78)
    } else {
        Color32::from_rgb(217, 226, 234)
    };
    style.visuals.widgets.active.bg_fill = style.visuals.selection.bg_fill;
    style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(
        1_f32,
        if dark {
            Color32::from_rgb(90, 105, 121)
        } else {
            Color32::from_rgb(147, 161, 175)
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
        Color32::from_rgb(24, 28, 33)
    } else {
        Color32::from_rgb(249, 250, 252)
    }
}
pub(super) fn surface(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(32, 38, 45)
    } else {
        Color32::from_rgb(239, 242, 246)
    }
}
pub(super) fn text(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(232, 236, 241)
    } else {
        Color32::from_rgb(35, 44, 54)
    }
}
pub(super) fn accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(62, 89, 81)
    } else {
        Color32::from_rgb(216, 230, 224)
    }
}
pub(super) fn accent_text(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(178, 204, 191)
    } else {
        Color32::from_rgb(55, 86, 74)
    }
}
pub(super) fn muted(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(173, 185, 196)
    } else {
        Color32::from_rgb(82, 99, 114)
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
