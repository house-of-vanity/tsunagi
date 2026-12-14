//! Icons with the same meaning and input behavior across both clients.
mod identity;
pub use identity::{copy_field, short};

use egui::{Response, Sense, Ui, WidgetInfo, WidgetType};
use egui_phosphor::regular as icon;

/// A centered desktop question. Escape and a click outside dismiss it.
/// Returns the decision only after the user acts.
pub fn confirm_dialog(
    ctx: &egui::Context,
    id: egui::Id,
    title: &str,
    detail: &str,
    cancel: &str,
    accept: &str,
) -> Option<bool> {
    let response = egui::Modal::new(id).show(ctx, |ui| {
        ui.set_width((ctx.screen_rect().width() - 48.).clamp(140., 300.));
        ui.heading(title);
        ui.label(detail);
        ui.add_space(ui.spacing().item_spacing.y);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button(accept).clicked() {
                Some(true)
            } else if ui.button(cancel).clicked() {
                Some(false)
            } else {
                None
            }
        })
        .inner
    });
    response
        .inner
        .or_else(|| response.should_close().then_some(false))
}

/// Supplied by Android so the soft keyboard never looks like an orientation change.
pub fn set_landscape(ctx: &egui::Context, landscape: bool) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("window landscape"), landscape));
}

/// Whether this viewport has a landscape layout.
pub fn landscape(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp(egui::Id::new("window landscape")))
        .unwrap_or_else(|| ctx.screen_rect().width() > ctx.screen_rect().height())
}

/// A tooltip for mouse hover, keyboard focus or a deliberate long press.
pub fn hint(response: Response, description: &str) -> Response {
    let ctx = &response.ctx;
    let touch = ctx.os() == egui::os::OperatingSystem::Android;
    let now = ctx.input(|i| i.time);
    let key = egui::Id::new(("touch explanation", ctx.viewport_id()));
    if response.long_touched() {
        ctx.data_mut(|d| d.insert_temp(key, (response.id, now + 2.5)));
        ctx.request_repaint();
    }
    let held = ctx
        .data(|d| d.get_temp::<(egui::Id, f64)>(key))
        .filter(|(id, until)| touch && *id == response.id && now < *until);
    let contents = |ui: &mut Ui| {
        let padding = egui::Frame::popup(ui.style()).total_margin().sum().x;
        let available = (ui.ctx().screen_rect().width() - padding).max(1.);
        ui.set_max_width(ui.spacing().tooltip_width.min(available));
        ui.add(egui::Label::new(description).wrap());
    };
    if held.is_some() || (!touch && response.has_focus()) {
        egui::show_tooltip_for(
            ctx,
            response.layer_id,
            response.id,
            &response.rect,
            contents,
        );
        if let Some((_, until)) = held {
            ctx.request_repaint_after_secs((until - now) as f32);
        }
        response
    } else {
        response
            .on_hover_ui(contents)
            .on_disabled_hover_ui(contents)
    }
}

/// A compact help button. Tapping reveals the same detail as desktop hover.
/// Display a help icon.
pub fn info(ui: &mut Ui, description: &str) {
    let r = ui.link(icon::INFO);
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, description));
    if r.clicked() && ui.ctx().os() == egui::os::OperatingSystem::Android {
        let until = ui.input(|i| i.time) + 2.5;
        let key = egui::Id::new(("touch explanation", ui.ctx().viewport_id()));
        ui.ctx().data_mut(|d| d.insert_temp(key, (r.id, until)));
    }
    hint(r, description);
}

/// A glyph-only button with its action exposed to assistive technology.
pub fn icon_button(ui: &mut Ui, glyph: &str, description: &str) -> Response {
    let r = ui.button(glyph);
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, r.enabled(), description));
    hint(r, description)
}

/// Main-window entry to Airs, with a larger touch target on Android.
pub fn airs_launcher(ui: &mut Ui, unavailable: Option<&str>) -> Response {
    let height = if ui.ctx().os() == egui::os::OperatingSystem::Android {
        36.
    } else {
        28.
    };
    let label = egui::RichText::new(format!("{}  Airs", icon::CHAT_CIRCLE_TEXT));
    let button = ui
        .add_enabled_ui(unavailable.is_none(), |ui| {
            ui.add_sized([ui.available_width(), height], egui::Button::new(label))
        })
        .inner;
    button.widget_info(|| {
        WidgetInfo::labeled(WidgetType::Button, button.enabled(), "Open Airs chat")
    });
    hint(button, unavailable.unwrap_or("Open Airs chat"))
}

/// One full-width menu row. Reserve the trailing actions first, then give the
/// leading content the remaining width, even for long names and input fields.
pub fn menu_row(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    let size = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
    ui.allocate_ui_with_layout(
        size,
        egui::Layout::right_to_left(egui::Align::Center),
        contents,
    );
}

/// Render the leading part of a menu row from its left edge.
pub fn row_start(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), contents);
}

/// A quiet square action with a pointer, touch and accessibility description.
pub fn menu_icon(ui: &mut Ui, glyph: &str, description: &str) -> Response {
    let side = ui.spacing().interact_size.y;
    let r = ui.add_sized([side, side], egui::Button::new(glyph).frame(false));
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, r.enabled(), description));
    hint(r, description)
}

/// A full-width, left-aligned menu choice with a check beside the active name.
pub fn menu_choice(ui: &mut Ui, label: &str, selected: bool) -> Response {
    let size = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
    let (rect, r) = ui.allocate_exact_size(size, Sense::click());
    r.widget_info(|| {
        WidgetInfo::selected(WidgetType::SelectableLabel, r.enabled(), selected, label)
    });
    let visuals = ui.style().interact_selectable(&r, selected);
    if r.hovered() || r.has_focus() || selected {
        ui.painter().rect_filled(rect, 3., visuals.weak_bg_fill);
    }
    let ink = visuals.fg_stroke.color;
    let font = egui::TextStyle::Body.resolve(ui.style());
    if selected {
        ui.painter().text(
            rect.left_center() + egui::vec2(9., 0.),
            egui::Align2::CENTER_CENTER,
            icon::CHECK,
            font.clone(),
            ink,
        );
    }
    let mut name = rect.shrink2(egui::vec2(3., 0.));
    name.min.x += 17.;
    single_line(ui.painter(), name, egui::Align::Min, label, font, ink);
    r
}

/// A field caption, or just its icon when the adjacent value is self-explanatory.
/// Display a labeled field.
pub fn field(ui: &mut Ui, glyph: &str, caption: &str, description: &str) {
    let label = if caption.is_empty() {
        glyph.to_string()
    } else {
        format!("{glyph}  {caption}")
    };
    let r = ui.add(egui::Label::new(egui::RichText::new(label).weak()).sense(Sense::click()));
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Label, r.enabled(), description));
    hint(r, description);
}

/// Display the network identity field label.
pub fn network_id(ui: &mut Ui) {
    field(ui, icon::HASH, "", "Network ID");
}
/// Display the address range field label.
pub fn range(ui: &mut Ui) {
    field(ui, icon::TREE_STRUCTURE, "", "Network range (CIDR)");
}
/// Display the device address label.
pub fn device_address(ui: &mut Ui) {
    let glyph = if ui.ctx().os() == egui::os::OperatingSystem::Android {
        icon::DEVICE_MOBILE
    } else {
        icon::LAPTOP
    };
    field(ui, glyph, "", "This device’s IPv4 address");
}

/// Paint a bounded line in a fixed cell, with an ellipsis for long hostnames.
/// Display an editable single-line field.
pub fn single_line(
    painter: &egui::Painter,
    cell: egui::Rect,
    align: egui::Align,
    value: &str,
    font: egui::FontId,
    ink: egui::Color32,
) {
    if !cell.is_positive() {
        return;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(value.into(), font, ink);
    job.wrap.max_width = cell.width();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let text = painter.layout_job(job);
    let bounds =
        egui::Align2([align, egui::Align::Center]).align_size_within_rect(text.size(), cell);
    painter.galley(bounds.min, text, ink);
}
