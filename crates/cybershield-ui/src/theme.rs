use chrono::{DateTime, Local, Utc};
use cybershield_common::models::Severity;
use egui::{
    Align2, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, Response, RichText, Sense,
    Stroke, Ui, Vec2, Visuals,
};

// Modern high-contrast dark palette (WCAG AA >= 4.5:1)
pub const BG_DARK: Color32 = Color32::from_rgb(0x0B, 0x11, 0x20);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(0x0E, 0x16, 0x28);
pub const BG_CARD: Color32 = Color32::from_rgb(0x13, 0x1C, 0x31);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(0x18, 0x24, 0x3D);
pub const BG_INPUT: Color32 = Color32::from_rgb(0x0D, 0x15, 0x26);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x24, 0x32, 0x4D);
pub const BORDER_FOCUS: Color32 = Color32::from_rgb(0x22, 0xD3, 0xEE);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
pub const TEXT_ON_ACCENT: Color32 = Color32::from_rgb(0x08, 0x10, 0x1E);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(0x06, 0xB6, 0xD4);
pub const ACCENT_CYAN_SOFT: Color32 = Color32::from_rgb(0x10, 0x33, 0x46);
pub const SUCCESS_GREEN: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const SUCCESS_SOFT: Color32 = Color32::from_rgb(0x0D, 0x33, 0x29);
pub const WARNING_AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const WARNING_SOFT: Color32 = Color32::from_rgb(0x3B, 0x29, 0x0D);
pub const DANGER_RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(0x3B, 0x14, 0x1A);

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();

    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = BG_DARK;
    visuals.window_fill = BG_CARD;
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.code_bg_color = BG_INPUT;

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x06, 0xB6, 0xD4, 70);
    visuals.selection.stroke = Stroke::new(1.5_f32, BORDER_FOCUS);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.weak_bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x1E, 0x2D, 0x4A);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x1E, 0x2D, 0x4A);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, ACCENT_CYAN);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgb(0x23, 0x35, 0x56);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0x23, 0x35, 0x56);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, BORDER_FOCUS);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.widgets.open.bg_fill = BG_CARD_ALT;
    visuals.widgets.open.bg_stroke = Stroke::new(1.2_f32, ACCENT_CYAN);
    visuals.widgets.open.corner_radius = CornerRadius::same(8);

    visuals.hyperlink_color = ACCENT_CYAN;
    visuals.warn_fg_color = WARNING_AMBER;
    visuals.error_fg_color = DANGER_RED;

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.interact_size = Vec2::new(40.0, 32.0);
    style.interaction.tooltip_delay = 0.25;

    ctx.set_style(style);
}

pub fn card_frame() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
}

pub fn tinted_card_frame(bg: Color32, border: Color32) -> Frame {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.2_f32, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

pub fn modal_frame() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.5_f32, ACCENT_CYAN))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(20))
}

pub fn section_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.label(RichText::new(title).size(22.0).strong().color(TEXT_PRIMARY));
        if !subtitle.is_empty() {
            ui.label(RichText::new(subtitle).size(13.0).color(TEXT_SECONDARY));
        }
    });
    ui.add_space(6.0);
}

pub fn status_badge(ui: &mut Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(color));
        });
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Low => ACCENT_CYAN,
        Severity::Medium => WARNING_AMBER,
        Severity::High => Color32::from_rgb(0xFB, 0x92, 0x3C),
        Severity::Critical => DANGER_RED,
    }
}

pub fn severity_badge(ui: &mut Ui, severity: Severity) {
    status_badge(ui, severity.label_fr(), severity_color(severity));
}

pub fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).strong().color(TEXT_ON_ACCENT))
        .fill(ACCENT_CYAN)
        .stroke(Stroke::new(1.0_f32, BORDER_FOCUS))
        .corner_radius(CornerRadius::same(8))
}

pub fn success_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).strong().color(TEXT_ON_ACCENT))
        .fill(SUCCESS_GREEN)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x34, 0xD3, 0x99)))
        .corner_radius(CornerRadius::same(8))
}

pub fn warning_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).strong().color(TEXT_ON_ACCENT))
        .fill(WARNING_AMBER)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xFB, 0xBF, 0x24)))
        .corner_radius(CornerRadius::same(8))
}

pub fn danger_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).strong().color(Color32::WHITE))
        .fill(DANGER_RED)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xF8, 0x71, 0x71)))
        .corner_radius(CornerRadius::same(8))
}

pub fn secondary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(TEXT_PRIMARY))
        .fill(BG_CARD_ALT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
}

/// Accessible modern pill toggle switch with keyboard focus and smooth animation.
pub fn toggle_switch(ui: &mut Ui, on: bool, active_color: Color32, enabled: bool) -> Response {
    let desired_size = Vec2::new(46.0, 24.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired_size, sense);

    let how_on = ui.ctx().animate_bool_responsive(response.id, on);
    let radius = 0.5 * rect.height();

    let bg_off = Color32::from_rgb(0x28, 0x35, 0x4F);
    let mut bg = egui::lerp(
        egui::Rgba::from(bg_off)..=egui::Rgba::from(active_color),
        how_on,
    );
    if !enabled {
        bg = egui::Rgba::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 0.45);
    }

    let stroke = if response.has_focus() {
        Stroke::new(2.0_f32, BORDER_FOCUS)
    } else if response.hovered() && enabled {
        Stroke::new(1.2_f32, TEXT_PRIMARY)
    } else {
        Stroke::new(1.0_f32, BORDER_SUBTLE)
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(radius as u8),
        Color32::from(bg),
        stroke,
        egui::StrokeKind::Outside,
    );

    let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let center = Pos2::new(circle_x, rect.center().y);
    let knob_color = if enabled {
        Color32::WHITE
    } else {
        TEXT_SECONDARY
    };
    painter.circle_filled(center, radius - 3.5, knob_color);

    response
}

/// Paints a clean vector shield status emblem (no external font glyph dependency).
pub fn draw_shield_emblem(ui: &mut Ui, size: f32, color: Color32, label: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 32);
    let center = rect.center();
    let r = size * 0.46;

    painter.circle(
        center,
        r,
        bg,
        Stroke::new(2.2_f32, color),
    );
    painter.circle_stroke(
        center,
        r * 0.78,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90)),
    );
    painter.text(
        center,
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(size * 0.34),
        color,
    );
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} Go", b / GB)
    } else if b >= MB {
        format!("{:.1} Mo", b / MB)
    } else if b >= KB {
        format!("{:.1} Ko", b / KB)
    } else {
        format!("{} o", bytes)
    }
}

pub fn format_datetime_local(dt: DateTime<Utc>) -> String {
    let local: DateTime<Local> = dt.with_timezone(&Local);
    local.format("%d/%m/%Y %H:%M:%S").to_string()
}

pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars < 10 {
        return s.to_string();
    }
    let keep_left = (max_chars - 3) / 2;
    let keep_right = max_chars - 3 - keep_left;
    let left: String = s.chars().take(keep_left).collect();
    let right: String = s.chars().skip(count - keep_right).collect();
    format!("{}...{}", left, right)
}

pub fn kpi_box(ui: &mut Ui, title: &str, value: &str, subtitle: &str, accent: Color32) {
    Frame::new()
        .fill(BG_CARD_ALT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(155.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.label(RichText::new(title).size(11.5).color(TEXT_SECONDARY));
                ui.label(RichText::new(value).size(19.0).strong().color(accent));
                if !subtitle.is_empty() {
                    ui.label(RichText::new(subtitle).size(11.0).color(TEXT_SECONDARY));
                }
            });
        });
}

#[allow(dead_code)]
pub fn progress_bar_rect(ui: &mut Ui, fraction: Option<f32>, color: Color32) {
    let height = 10.0;
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(5), BG_INPUT);
    painter.rect_stroke(
        rect,
        CornerRadius::same(5),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        egui::StrokeKind::Inside,
    );

    if let Some(f) = fraction {
        let clamped = f.clamp(0.0, 1.0);
        let fill_rect = Rect::from_min_max(
            rect.min,
            Pos2::new(rect.min.x + rect.width() * clamped, rect.max.y),
        );
        painter.rect_filled(fill_rect, CornerRadius::same(5), color);
    } else {
        // Animated indeterminate pulse
        let t = (ui.input(|i| i.time) * 0.75) % 1.0;
        let seg_w = rect.width() * 0.28;
        let x0 = rect.min.x + (rect.width() + seg_w) * (t as f32) - seg_w;
        let x1 = x0 + seg_w;
        let fill_rect = Rect::from_min_max(
            Pos2::new(x0.max(rect.min.x), rect.min.y),
            Pos2::new(x1.min(rect.max.x), rect.max.y),
        );
        if fill_rect.width() > 1.0 {
            painter.rect_filled(fill_rect, CornerRadius::same(5), color);
        }
        ui.ctx().request_repaint();
    }
}
