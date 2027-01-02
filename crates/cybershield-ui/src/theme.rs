use chrono::{DateTime, Local, Utc};
use cybershield_common::models::Severity;
use egui::{
    Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, Response, RichText, Sense, Shape,
    Stroke, Ui, Vec2, Visuals,
};

// Modern dark-slate security palette (Windows 11 Security / Malwarebytes / Bitdefender inspired)
pub const BG_DARK: Color32 = Color32::from_rgb(0x0D, 0x11, 0x17);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(0x11, 0x16, 0x1F);
pub const BG_CARD: Color32 = Color32::from_rgb(0x16, 0x1C, 0x26);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x1C, 0x24, 0x32);
pub const BG_CARD_ALT: Color32 = BG_ELEVATED;
pub const BG_INPUT: Color32 = Color32::from_rgb(0x0B, 0x0F, 0x15);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x26, 0x30, 0x42);
pub const BORDER_FOCUS: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
pub const TEXT_ON_ACCENT: Color32 = Color32::from_rgb(0x08, 0x10, 0x18);

pub const PRIMARY_SKY: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);
pub const ACCENT_CYAN: Color32 = PRIMARY_SKY;
pub const ACCENT_CYAN_SOFT: Color32 = Color32::from_rgb(0x11, 0x24, 0x34);
pub const SUCCESS_GREEN: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const SUCCESS_SOFT: Color32 = Color32::from_rgb(0x0D, 0x2B, 0x23);
pub const WARNING_AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const WARNING_SOFT: Color32 = Color32::from_rgb(0x2E, 0x21, 0x0C);
pub const DANGER_RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(0x31, 0x14, 0x19);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldState {
    Protected,
    Paused,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavIcon {
    Shield,
    Scan,
    Lock,
    Activity,
    Sparkle,
    Clock,
    Sliders,
}

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();

    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = BG_DARK;
    visuals.window_fill = BG_CARD;
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_ELEVATED;
    visuals.code_bg_color = BG_INPUT;

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x38, 0xBD, 0xF8, 56);
    visuals.selection.stroke = Stroke::new(1.2_f32, PRIMARY_SKY);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x23, 0x2D, 0x3F);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x23, 0x2D, 0x3F);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, PRIMARY_SKY);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgb(0x29, 0x36, 0x4C);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0x29, 0x36, 0x4C);
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, PRIMARY_SKY);
    visuals.widgets.active.fg_stroke = Stroke::new(1.2_f32, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.widgets.open.bg_fill = BG_ELEVATED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, PRIMARY_SKY);
    visuals.widgets.open.corner_radius = CornerRadius::same(8);

    visuals.hyperlink_color = PRIMARY_SKY;
    visuals.warn_fg_color = WARNING_AMBER;
    visuals.error_fg_color = DANGER_RED;

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.window_margin = Margin::same(16);
    style.spacing.interact_size = Vec2::new(36.0, 30.0);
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

pub fn elevated_card_frame() -> Frame {
    Frame::new()
        .fill(BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

pub fn section_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        add_contents(ui);
    });
}

pub fn tinted_card_frame(bg: Color32, border: Color32) -> Frame {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

pub fn modal_frame() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.2_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(22))
}

pub fn section_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.label(RichText::new(title).size(21.0).strong().color(TEXT_PRIMARY));
        if !subtitle.is_empty() {
            ui.label(RichText::new(subtitle).size(12.5).color(TEXT_SECONDARY));
        }
    });
    ui.add_space(6.0);
}

/// Clean rounded status pill with subtle tinted background, hairline border and dot.
pub fn status_pill(ui: &mut Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 24);
    let border = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 95);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.0, color);
                ui.label(RichText::new(text).size(11.0).strong().color(color));
            });
        });
}

pub fn status_badge(ui: &mut Ui, text: &str, color: Color32) {
    status_pill(ui, text, color);
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Low => PRIMARY_SKY,
        Severity::Medium => WARNING_AMBER,
        Severity::High => Color32::from_rgb(0xFB, 0x92, 0x3C),
        Severity::Critical => DANGER_RED,
    }
}

pub fn severity_badge(ui: &mut Ui, severity: Severity) {
    status_pill(ui, severity.label_fr(), severity_color(severity));
}

pub fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.5).strong().color(TEXT_ON_ACCENT))
        .fill(PRIMARY_SKY)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x7D, 0xD3, 0xFC)))
        .corner_radius(CornerRadius::same(8))
}

pub fn success_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.5).strong().color(TEXT_ON_ACCENT))
        .fill(SUCCESS_GREEN)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x34, 0xD3, 0x99)))
        .corner_radius(CornerRadius::same(8))
}

pub fn warning_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.5).strong().color(TEXT_ON_ACCENT))
        .fill(WARNING_AMBER)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xFB, 0xBF, 0x24)))
        .corner_radius(CornerRadius::same(8))
}

pub fn danger_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.5).strong().color(Color32::WHITE))
        .fill(DANGER_RED)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xF8, 0x71, 0x71)))
        .corner_radius(CornerRadius::same(8))
}

pub fn secondary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).size(12.5).color(TEXT_PRIMARY))
        .fill(BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
}

/// Sleek iOS / Windows 11 style pill toggle switch mutating `on` directly.
pub fn modern_toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let enabled = ui.is_enabled();
    let mut resp = toggle_switch(ui, *on, SUCCESS_GREEN, enabled);
    if enabled && resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    resp
}

/// Sleek iOS / Windows 11 style pill toggle switch with explicit active color & enabled state.
pub fn toggle_switch(ui: &mut Ui, on: bool, active_color: Color32, enabled: bool) -> Response {
    let desired_size = Vec2::new(42.0, 22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired_size, sense);

    let how_on = ui.ctx().animate_bool_responsive(response.id, on);
    let radius = 0.5 * rect.height();

    let bg_off = Color32::from_rgb(0x28, 0x33, 0x47);
    let mut bg = egui::lerp(
        egui::Rgba::from(bg_off)..=egui::Rgba::from(active_color),
        how_on,
    );
    if !enabled {
        bg = egui::Rgba::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 0.40);
    }

    let stroke = if response.has_focus() {
        Stroke::new(1.8_f32, BORDER_FOCUS)
    } else if response.hovered() && enabled {
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0xF1, 0xF5, 0xF9, 140))
    } else {
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0xFF, 0xFF, 0xFF, 22))
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(radius as u8),
        Color32::from(bg),
        stroke,
        egui::StrokeKind::Inside,
    );

    let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let center = Pos2::new(circle_x, rect.center().y);
    let knob_r = radius - 3.0;
    let knob_color = if enabled {
        Color32::WHITE
    } else {
        TEXT_SECONDARY
    };
    painter.circle_filled(center, knob_r, knob_color);

    response
}

/// Draws a crisp geometric vector antivirus shield with checkmark, pause bars, or alert symbol.
pub fn draw_shield_icon(ui: &mut Ui, size: f32, color: Color32, state: ShieldState) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let c = rect.center();
    let s = size;

    // Subtle outer radial glow
    painter.circle_filled(
        c,
        s * 0.48,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 16),
    );

    let pt = |dx: f32, dy: f32| Pos2::new(c.x + dx * s, c.y + dy * s);

    // Symmetrical 8-point convex shield polygon
    let shield_pts = vec![
        pt(0.00, -0.43),
        pt(0.35, -0.31),
        pt(0.35, 0.02),
        pt(0.23, 0.27),
        pt(0.00, 0.44),
        pt(-0.23, 0.27),
        pt(-0.35, 0.02),
        pt(-0.35, -0.31),
    ];

    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    let border_w = (s * 0.048).clamp(1.6, 3.0);
    painter.add(Shape::convex_polygon(
        shield_pts,
        fill,
        Stroke::new(border_w, color),
    ));

    // Inner glyph
    let glyph_w = (s * 0.075).clamp(1.8, 4.2);
    match state {
        ShieldState::Protected => {
            let p1 = pt(-0.15, 0.02);
            let p2 = pt(-0.04, 0.14);
            let p3 = pt(0.18, -0.12);
            painter.line_segment([p1, p2], Stroke::new(glyph_w, color));
            painter.line_segment([p2, p3], Stroke::new(glyph_w, color));
            painter.circle_filled(p2, glyph_w * 0.48, color);
        }
        ShieldState::Paused => {
            let bar_w = (s * 0.095).clamp(2.4, 7.0);
            let bar_h = s * 0.30;
            let gap = s * 0.085;
            let left_bar = Rect::from_center_size(
                Pos2::new(c.x - gap - bar_w * 0.5, c.y + s * 0.01),
                Vec2::new(bar_w, bar_h),
            );
            let right_bar = Rect::from_center_size(
                Pos2::new(c.x + gap + bar_w * 0.5, c.y + s * 0.01),
                Vec2::new(bar_w, bar_h),
            );
            let r = (bar_w * 0.45) as u8;
            painter.rect_filled(left_bar, CornerRadius::same(r), color);
            painter.rect_filled(right_bar, CornerRadius::same(r), color);
        }
        ShieldState::Alert => {
            let bar_w = (s * 0.085).clamp(2.2, 6.0);
            let bar = Rect::from_center_size(
                Pos2::new(c.x, c.y - s * 0.06),
                Vec2::new(bar_w, s * 0.24),
            );
            painter.rect_filled(bar, CornerRadius::same((bar_w * 0.45) as u8), color);
            painter.circle_filled(
                Pos2::new(c.x, c.y + s * 0.15),
                (bar_w * 0.58).max(1.8),
                color,
            );
        }
    }
}

/// Clean sidebar navigation button with left accent indicator, vector icon, label and optional badge.
pub fn sidebar_nav_button(
    ui: &mut Ui,
    label: &str,
    icon_kind: NavIcon,
    selected: bool,
    badge: Option<(usize, Color32)>,
) -> Response {
    let desired = Vec2::new(ui.available_width(), 36.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let hovered = response.hovered();
    let painter = ui.painter();

    let bg = if selected {
        BG_ELEVATED
    } else if hovered {
        Color32::from_rgb(0x16, 0x1E, 0x2B)
    } else {
        Color32::TRANSPARENT
    };

    if bg != Color32::TRANSPARENT {
        let stroke = if selected {
            Stroke::new(1.0_f32, BORDER_SUBTLE)
        } else {
            Stroke::NONE
        };
        painter.rect(
            rect,
            CornerRadius::same(8),
            bg,
            stroke,
            egui::StrokeKind::Inside,
        );
    }

    // Subtle left accent bar when selected
    if selected {
        let accent_bar = Rect::from_min_size(
            Pos2::new(rect.left() + 2.0, rect.top() + 7.0),
            Vec2::new(3.0, rect.height() - 14.0),
        );
        painter.rect_filled(accent_bar, CornerRadius::same(2), PRIMARY_SKY);
    }

    let icon_color = if selected {
        PRIMARY_SKY
    } else if hovered {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let text_color = if selected || hovered {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };

    // Draw 16x16 minimal geometric icon
    let icon_center = Pos2::new(rect.left() + 20.0, rect.center().y);
    draw_nav_icon(painter, icon_center, 15.0, icon_kind, icon_color);

    // Draw label
    let text_pos = Pos2::new(rect.left() + 36.0, rect.center().y);
    painter.text(
        text_pos,
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        text_color,
    );

    // Optional compact count badge on the right
    if let Some((count, col)) = badge {
        let count_str = if count > 99 {
            "99+".to_string()
        } else {
            count.to_string()
        };
        let badge_w = if count_str.len() >= 3 { 28.0 } else { 22.0 };
        let badge_rect = Rect::from_center_size(
            Pos2::new(rect.right() - 10.0 - badge_w * 0.5, rect.center().y),
            Vec2::new(badge_w, 18.0),
        );
        painter.rect(
            badge_rect,
            CornerRadius::same(9),
            Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 34),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 110)),
            egui::StrokeKind::Inside,
        );
        painter.text(
            badge_rect.center(),
            egui::Align2::CENTER_CENTER,
            count_str,
            FontId::proportional(10.5),
            col,
        );
    }

    response
}

fn draw_nav_icon(painter: &egui::Painter, c: Pos2, size: f32, kind: NavIcon, color: Color32) {
    let r = size * 0.45;
    let stroke = Stroke::new(1.5_f32, color);
    let pt = |dx: f32, dy: f32| Pos2::new(c.x + dx * r, c.y + dy * r);

    match kind {
        NavIcon::Shield => {
            let pts = vec![
                pt(0.0, -0.95),
                pt(0.82, -0.62),
                pt(0.82, 0.08),
                pt(0.48, 0.65),
                pt(0.0, 0.98),
                pt(-0.48, 0.65),
                pt(-0.82, 0.08),
                pt(-0.82, -0.62),
            ];
            painter.add(Shape::convex_polygon(pts, Color32::TRANSPARENT, stroke));
        }
        NavIcon::Scan => {
            painter.circle_stroke(c, r * 0.78, stroke);
            painter.circle_filled(c, 1.8, color);
            painter.line_segment([pt(0.0, -1.05), pt(0.0, -0.55)], stroke);
            painter.line_segment([pt(0.0, 0.55), pt(0.0, 1.05)], stroke);
            painter.line_segment([pt(-1.05, 0.0), pt(-0.55, 0.0)], stroke);
            painter.line_segment([pt(0.55, 0.0), pt(1.05, 0.0)], stroke);
        }
        NavIcon::Lock => {
            let body = Rect::from_min_max(pt(-0.72, -0.10), pt(0.72, 0.92));
            painter.rect_stroke(body, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
            // Shackle
            painter.line_segment([pt(-0.42, -0.10), pt(-0.42, -0.58)], stroke);
            painter.line_segment([pt(0.42, -0.10), pt(0.42, -0.58)], stroke);
            painter.line_segment([pt(-0.42, -0.58), pt(0.0, -0.88)], stroke);
            painter.line_segment([pt(0.0, -0.88), pt(0.42, -0.58)], stroke);
            painter.circle_filled(pt(0.0, 0.40), 1.4, color);
        }
        NavIcon::Activity => {
            let pts = [
                pt(-1.0, 0.05),
                pt(-0.55, 0.05),
                pt(-0.25, -0.78),
                pt(0.18, 0.78),
                pt(0.52, -0.18),
                pt(1.0, -0.18),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        NavIcon::Sparkle => {
            let outer = [
                pt(0.0, -1.0),
                pt(0.28, -0.28),
                pt(1.0, 0.0),
                pt(0.28, 0.28),
                pt(0.0, 1.0),
                pt(-0.28, 0.28),
                pt(-1.0, 0.0),
                pt(-0.28, -0.28),
                pt(0.0, -1.0),
            ];
            for w in outer.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        NavIcon::Clock => {
            painter.circle_stroke(c, r * 0.9, stroke);
            painter.line_segment([c, pt(0.0, -0.52)], stroke);
            painter.line_segment([c, pt(0.45, 0.22)], stroke);
        }
        NavIcon::Sliders => {
            for (y, knob_x) in [(-0.62, -0.30), (0.0, 0.35), (0.62, -0.15)] {
                painter.line_segment([pt(-0.95, y), pt(0.95, y)], stroke);
                painter.circle_filled(pt(knob_x, y), 2.3, color);
            }
        }
    }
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
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(RichText::new(title).size(11.5).color(TEXT_SECONDARY));
                ui.label(RichText::new(value).size(18.0).strong().color(accent));
                if !subtitle.is_empty() {
                    ui.label(RichText::new(subtitle).size(11.0).color(TEXT_MUTED));
                }
            });
        });
}

pub fn progress_bar_rect(ui: &mut Ui, fraction: Option<f32>, color: Color32) {
    let height = 8.0;
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(4), BG_INPUT);
    painter.rect_stroke(
        rect,
        CornerRadius::same(4),
        Stroke::new(1.0_f32, BORDER_SUBTLE),
        egui::StrokeKind::Inside,
    );

    if let Some(f) = fraction {
        let clamped = f.clamp(0.0, 1.0);
        let fill_rect = Rect::from_min_max(
            rect.min,
            Pos2::new(rect.min.x + rect.width() * clamped, rect.max.y),
        );
        if fill_rect.width() > 1.0 {
            painter.rect_filled(fill_rect, CornerRadius::same(4), color);
        }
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
            painter.rect_filled(fill_rect, CornerRadius::same(4), color);
        }
        ui.ctx().request_repaint();
    }
}
