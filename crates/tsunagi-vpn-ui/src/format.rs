//! Formatting and small shared widgets: humanized ages, byte sizes and rates,
//! a fixed-size sparkline, and a click-to-copy field with a green-flash feedback.

pub use tsunagi_ui_kit::widgets::{copy_field, short};

use crate::stats::{Series, Unit};

/// Sparkline accent.
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x2f, 0x80, 0xd8);
/// Display units for the whole range of the agent's 64-bit byte counters.
pub(crate) const BYTE_UNITS: [&str; 7] = ["B", "kB", "MB", "GB", "TB", "PB", "EB"];

/// A byte count in binary units.
pub fn bytes(n: f64) -> String {
    let mut value = n.max(0.0);
    let mut unit = 0;
    while value >= 1024.0 && unit < BYTE_UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", value as u64)
    } else {
        format!("{value:.1} {}", BYTE_UNITS[unit])
    }
}

/// A cumulative amount in the selected unit.
pub(crate) fn amount(value: u64, unit: Unit) -> String {
    match unit {
        Unit::Bytes => bytes(value as f64),
        Unit::Packets => value.to_string(),
    }
}

/// A rate in the chosen unit, per second.
pub fn rate(value: f32, unit: Unit) -> String {
    match unit {
        Unit::Packets => {
            if value >= 1000.0 {
                format!("{:.1}k pkt/s", value / 1000.0)
            } else {
                format!("{value:.0} pkt/s")
            }
        }
        Unit::Bytes => format!("{}/s", bytes(f64::from(value))),
    }
}

/// The current rate of a series as a string, or a dash when unsampled.
pub fn series_rate(series: Option<&Series>, unit: Unit) -> String {
    series.map_or_else(|| "—".to_string(), |s| rate(s.rate(unit), unit))
}

/// Small unlabelled trace painted in an existing network or table row.
pub(crate) fn mini_traffic(
    painter: &egui::Painter,
    rect: egui::Rect,
    series: Option<&Series>,
    unit: Unit,
    idle: egui::Color32,
    active: bool,
) {
    let baseline = rect.bottom() - 1.;
    let history = series.map(|s| s.history(unit));
    if active && let Some(history) = history {
        let n = history.len().min(24);
        let samples = history.iter().skip(history.len() - n);
        let peak = samples.clone().copied().fold(0_f32, f32::max);
        if n >= 2 && peak > 0. {
            let points = samples
                .enumerate()
                .map(|(i, s)| {
                    egui::pos2(
                        rect.left() + rect.width() * i as f32 / (n - 1) as f32,
                        baseline - (rect.height() - 2.) * s / peak,
                    )
                })
                .collect();
            painter.add(egui::Shape::line(
                points,
                egui::Stroke::new(1.5_f32, ACCENT),
            ));
            return;
        }
    }
    painter.hline(rect.x_range(), baseline, egui::Stroke::new(1_f32, idle));
}

/// A fixed-height sparkline of a series' recent rate, with the peak (top-left)
/// and current value (bottom-right) overlaid. The space is always reserved —
/// even with no data — so the layout never jumps when data arrives.
pub fn sparkline(ui: &mut egui::Ui, series: Option<&Series>, unit: Unit, height: f32) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let visuals = ui.visuals();
    if width < 84.0 {
        mini_traffic(
            &painter,
            rect.shrink2(egui::vec2(1., 3.)),
            series,
            unit,
            visuals.weak_text_color(),
            true,
        );
        return;
    }
    painter.rect_filled(rect, 2.0, visuals.extreme_bg_color);

    let Some(series) = series else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "no data yet",
            egui::FontId::proportional(10.0),
            visuals.weak_text_color(),
        );
        return;
    };

    let history = series.history(unit);
    let peak = history.iter().copied().fold(1.0_f32, f32::max);
    if history.len() >= 2 {
        let count = history.len();
        let points: Vec<egui::Pos2> = history
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let x = rect.left() + rect.width() * (i as f32 / (count - 1) as f32);
                let y = rect.bottom() - 2.0 - (rect.height() - 12.0) * (value / peak);
                egui::pos2(x, y)
            })
            .collect();
        painter.add(egui::Shape::line(
            points,
            egui::Stroke::new(1.5_f32, ACCENT),
        ));
    }

    painter.text(
        rect.left_top() + egui::vec2(4.0, 2.0),
        egui::Align2::LEFT_TOP,
        format!("peak {}", rate(peak, unit)),
        egui::FontId::proportional(9.0),
        visuals.weak_text_color(),
    );
    painter.text(
        rect.right_bottom() + egui::vec2(-4.0, -2.0),
        egui::Align2::RIGHT_BOTTOM,
        rate(series.rate(unit), unit),
        egui::FontId::proportional(10.0),
        visuals.strong_text_color(),
    );
}
