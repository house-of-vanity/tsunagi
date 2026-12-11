//! Shared presentation for the egui clients.
pub mod about;
pub mod ai;
pub mod chat;
pub mod client;
pub mod devices;
mod exit;
pub mod format;
pub mod home;
pub mod listeners;
pub mod monitor;
pub mod notifications;
pub mod pairing;
#[cfg(test)]
mod presentation_tests;
pub mod profiles;
pub mod stats;
mod table;
pub mod vip;
mod vip_status;
pub mod widgets;

/// Bundled text fallbacks, icons and bold titles shared by desktop and Android.
/// No system fonts or runtime downloads are needed.
pub fn app_fonts() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    for (name, data) in [
        (
            "Noto Sans",
            include_bytes!("../fonts/NotoSans-Regular.ttf").as_slice(),
        ),
        (
            "Noto Sans CJK JP",
            include_bytes!("../fonts/NotoSansCJKjp-Regular.otf").as_slice(),
        ),
        (
            "Noto Sans Armenian",
            include_bytes!("../fonts/NotoSansArmenian-Regular.ttf").as_slice(),
        ),
        (
            "Noto Sans Georgian",
            include_bytes!("../fonts/NotoSansGeorgian-Regular.ttf").as_slice(),
        ),
        (
            "Noto Symbols",
            include_bytes!("../fonts/NotoSansSymbols2-Regular.ttf").as_slice(),
        ),
        (
            "Noto Emoji",
            include_bytes!("../fonts/NotoEmoji.ttf").as_slice(),
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_static(data).into());
        for family in fonts.families.values_mut() {
            family.push(name.into());
        }
    }
    // The bundled monospace face also contains common arrows and math symbols.
    fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default()
        .push("Hack".into());
    let mut bold = fonts.families[&egui::FontFamily::Proportional].clone();
    bold.insert(0, "Source Sans Pro Bold".into());
    fonts.font_data.insert(
        "Source Sans Pro Bold".into(),
        egui::FontData::from_static(include_bytes!("../fonts/SourceSansPro-Bold.ttf")).into(),
    );
    fonts
        .families
        .insert(egui::FontFamily::Name("Bold".into()), bold);
    fonts
}
