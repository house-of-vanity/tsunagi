//! Local, compiled-in UI extensions. Tiles share a host layout. Secondary
//! screens get a native viewport or the phone's content area.
use egui::{Context, Id, Ui};

/// Render one installed extension. IDs are stable across frames and releases.
pub trait PluginUi {
    /// Namespace for tiles, screen routes and widget state.
    fn id(&self) -> &'static str;
    /// Contribute zero or more resource tiles.
    fn home(&mut self, tiles: &mut Tiles<'_>);
    /// Return false to keep a screen open while the plugin confirms closing.
    fn can_close(&mut self, _screen: &Screen) -> bool {
        true
    }
    /// Draw one full plugin-owned screen. Return false to close it.
    fn screen(&mut self, ctx: &Context, screen: &Screen) -> bool;
}

/// One command offered in the shell's compact toolbar.
pub struct Tool {
    /// Icon glyph from the shared font.
    pub icon: &'static str,
    /// Accessible label and window title.
    pub title: &'static str,
    /// Screen type in the plugin namespace.
    pub screen: &'static str,
    /// Initial size on desktop.
    pub size: [f32; 2],
}
/// Stable identity, user-facing name and toolbar contributions.
pub struct Manifest {
    /// Same namespace as the renderer.
    pub id: &'static str,
    /// Name in the Plugins menu.
    pub name: &'static str,
    /// One sentence describing what this plugin adds to a device.
    pub description: &'static str,
    /// Commands, in presentation order.
    pub tools: &'static [Tool],
}
/// An extension-local screen route. Resource IDs distinguish namesake devices and networks.
#[derive(Clone)]
pub struct Screen {
    /// Plugin-local screen type.
    pub kind: &'static str,
    /// Stable resource ID, empty for a singleton.
    pub resource: String,
    /// Human-readable window title.
    pub title: String,
    /// Preferred desktop viewport size.
    pub size: [f32; 2],
}
impl Screen {
    /// Describe a screen using a local route and its initial geometry.
    pub fn new(
        kind: &'static str,
        resource: impl Into<String>,
        title: impl Into<String>,
        size: [f32; 2],
    ) -> Self {
        Self {
            kind,
            resource: resource.into(),
            title: title.into(),
            size,
        }
    }
}

/// Scoped tile surface. Extensions supply content and events, the host owns layout.
pub struct Tiles<'a> {
    ui: &'a mut Ui,
    deck: &'a mut Deck,
    plugin: &'static str,
}
impl Tiles<'_> {
    /// Platform orientation as reported by the host.
    pub fn landscape(&self) -> bool {
        crate::widgets::landscape(self.ui.ctx())
    }
    /// Give one resource a full-width card with a stable egui namespace.
    pub fn tile<R>(&mut self, resource: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
        self.ui
            .push_id((self.plugin, resource), |ui| {
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::symmetric(6, 3))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        content(ui)
                    })
                    .inner
            })
            .inner
    }
    /// Whether a resource already owns a window. An editor can preserve drafts across frames.
    pub fn is_open(&self, kind: &str, resource: &str) -> bool {
        self.deck
            .open
            .iter()
            .any(|(id, s)| *id == self.plugin && s.kind == kind && s.resource == resource)
    }
    /// Route an action back to the same plugin's screen renderer.
    pub fn open(&mut self, screen: Screen) {
        self.deck.open(self.plugin, screen);
    }
}

#[derive(Default)]
/// Navigation state owned by one instance of the shell.
pub struct Deck {
    open: Vec<(&'static str, Screen)>,
}
impl Deck {
    /// Open or focus a resource. Repeated activation never duplicates the window.
    pub fn open(&mut self, plugin: &'static str, screen: Screen) {
        self.open.retain(|(p, s)| {
            !(*p == plugin && s.kind == screen.kind && s.resource == screen.resource)
        });
        self.open.push((plugin, screen));
    }
    /// Whether a plugin has an open screen of this kind.
    pub fn contains(&self, plugin: &str, kind: &str) -> bool {
        self.open
            .iter()
            .any(|(id, s)| *id == plugin && s.kind == kind)
    }
    /// True while the phone should reserve its central panel for a plugin.
    pub fn active(&self) -> Option<(&'static str, &Screen)> {
        self.open.last().map(|(p, s)| (*p, s))
    }
    /// Close the last active screen.
    pub fn back(&mut self) -> bool {
        self.open.pop().is_some()
    }
    /// Draw toolbar contributions from one enabled plugin.
    pub fn toolbar(&mut self, ui: &mut Ui, manifest: &Manifest) {
        for tool in manifest.tools {
            if crate::widgets::icon_button(ui, tool.icon, tool.title).clicked() {
                self.open(
                    manifest.id,
                    Screen::new(tool.screen, "", tool.title, tool.size),
                );
            }
        }
    }
    /// Paint registered, enabled plugins in registration order.
    pub fn home(&mut self, ui: &mut Ui, plugins: &mut [&mut dyn PluginUi]) {
        if plugins.is_empty() {
            ui.weak("Enable a plugin in the Plugins menu.");
        }
        for plugin in plugins {
            let id = plugin.id();
            plugin.home(&mut Tiles {
                ui,
                deck: self,
                plugin: id,
            });
        }
    }
    /// Draw native viewports on desktop, or the foremost screen inline on mobile.
    pub fn windows(&mut self, ctx: &Context, mobile: bool, plugins: &mut [&mut dyn PluginUi]) {
        self.open
            .retain(|(id, _)| plugins.iter().any(|p| p.id() == *id));
        let active = self.open.len().saturating_sub(1);
        let mut index = 0;
        self.open.retain(|(id, screen)| {
            let foreground = index == active;
            index += 1;
            let Some(plugin) = plugins.iter_mut().find(|p| p.id() == *id) else {
                return false;
            };
            if mobile {
                return !foreground || plugin.screen(ctx, screen);
            }
            let viewport = egui::ViewportId(Id::new((id, screen.kind, &screen.resource)));
            let mut builder = egui::ViewportBuilder::default().with_title(&screen.title);
            if !ctx.input(|i| i.raw.viewports.contains_key(&viewport)) {
                let size = egui::vec2(screen.size[0], screen.size[1]);
                let size = ctx
                    .input(|i| i.viewport().monitor_size)
                    .map_or(size, |monitor| {
                        size.min((monitor - egui::vec2(48., 80.)).max(egui::vec2(240., 160.)))
                    });
                builder = builder.with_inner_size(size);
            }
            ctx.show_viewport_immediate(viewport, builder, |ctx, _| {
                if ctx.input(|i| i.viewport().close_requested()) {
                    if plugin.can_close(screen) {
                        return false;
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }
                plugin.screen(ctx, screen)
            })
        })
    }
}
#[cfg(test)]
mod tests;
