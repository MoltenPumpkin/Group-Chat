//! Visual theme.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};

pub const RAIL: Color32 = Color32::from_rgb(0x0f, 0x12, 0x17);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x16, 0x1a, 0x21);
pub const MAIN: Color32 = Color32::from_rgb(0x1c, 0x21, 0x29);
pub const HEADER: Color32 = Color32::from_rgb(0x1a, 0x1e, 0x26);
pub const INPUT: Color32 = Color32::from_rgb(0x26, 0x2c, 0x36);
pub const HOVER: Color32 = Color32::from_rgb(0x24, 0x2a, 0x34);
pub const SELECTED: Color32 = Color32::from_rgb(0x2b, 0x33, 0x40);
pub const ACCENT: Color32 = Color32::from_rgb(0x2b, 0xb3, 0xa3);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x1e, 0x7d, 0x72);
pub const TEXT: Color32 = Color32::from_rgb(0xe4, 0xe8, 0xee);
pub const MUTED: Color32 = Color32::from_rgb(0x8a, 0x94, 0xa3);
pub const ONLINE: Color32 = Color32::from_rgb(0x3d, 0xd6, 0x8c);
pub const OFFLINE: Color32 = Color32::from_rgb(0x5a, 0x63, 0x70);
pub const WARN: Color32 = Color32::from_rgb(0xf0, 0xb4, 0x4c);
pub const DANGER: Color32 = Color32::from_rgb(0xec, 0x5f, 0x67);

pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::new(20.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(13.5, FontFamily::Monospace)),
        (TextStyle::Button, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size.y = 30.0;

    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = MAIN;
    v.window_fill = SIDEBAR;
    v.window_stroke = Stroke::new(1.0f32, SELECTED);
    v.window_corner_radius = CornerRadius::same(12);
    v.extreme_bg_color = INPUT;
    v.faint_bg_color = HOVER;
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0f32, TEXT);
    v.hyperlink_color = ACCENT;
    let r = CornerRadius::same(6);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0f32, SELECTED);
    v.widgets.noninteractive.corner_radius = r;
    v.widgets.inactive.bg_fill = SELECTED;
    v.widgets.inactive.weak_bg_fill = SELECTED;
    v.widgets.inactive.corner_radius = r;
    v.widgets.hovered.bg_fill = HOVER;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x34, 0x3d, 0x4c);
    v.widgets.hovered.corner_radius = r;
    v.widgets.active.bg_fill = ACCENT_DIM;
    v.widgets.active.weak_bg_fill = ACCENT_DIM;
    v.widgets.active.corner_radius = r;
    v.widgets.open.corner_radius = r;
    ctx.set_style(style);
}

/// A filled accent-coloured button.
pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.to_string()).color(Color32::WHITE).strong())
        .fill(ACCENT_DIM)
        .corner_radius(CornerRadius::same(6))
}
